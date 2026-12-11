from __future__ import annotations

import asyncio
import threading
import time

from typing import Tuple, TYPE_CHECKING

from cyst.api.environment.control import EnvironmentState, EnvironmentControl, AuxiliaryInfo, TerminationDetail
from cyst.api.environment.message import ComponentState

from cyst.core.environment.run_loop import Stop, StopKind
from cyst.core.environment.stats import StatisticsImpl
from cyst.core.environment.external_resources import ExternalResourcesImpl

if TYPE_CHECKING:
    from cyst.core.environment.environment import _Environment


class EnvironmentControlImpl(EnvironmentControl):
    def __init__(self, env: _Environment):
        self._env = env

    @property
    def state(self) -> EnvironmentState:
        return _state(self._env)

    def init(self) -> Tuple[bool, EnvironmentState, AuxiliaryInfo]:
        return _init(self._env)

    def commit(self) -> None:
        return _commit(self._env)

    def run(self) -> Tuple[bool, EnvironmentState, AuxiliaryInfo]:
        return _run(self._env)

    def pause(self) -> Tuple[bool, EnvironmentState, AuxiliaryInfo]:
        return _pause(self._env)

    def cancel(self) -> Tuple[bool, EnvironmentState, AuxiliaryInfo]:
        return _cancel(self._env)

    def cleanup(self, force: bool = False) -> Tuple[bool, EnvironmentState, AuxiliaryInfo]:
        return _cleanup(self._env, force)

    def add_pause_on_request(self, id: str) -> None:
        return _add_pause_on_request(self._env, id)

    def remove_pause_on_request(self, id: str) -> None:
        return _remove_pause_on_request(self._env, id)

    def add_pause_on_response(self, id: str) -> None:
        return _add_pause_on_response(self._env, id)

    def remove_pause_on_response(self, id: str) -> None:
        return _remove_pause_on_response(self._env, id)


# ----------------------------------------------------------------------------------------------------------------------
# Free function implementations of the above class. It is being done this way to shut up the type checking and to
# overcome python's limitation on having a class implemented in multiple files.
TERMINAL_STATES = (EnvironmentState.COMPLETED, EnvironmentState.LIMIT_EXCEEDED, EnvironmentState.TERMINATED,
                   EnvironmentState.CANCELLED)


def _state(self: _Environment) -> EnvironmentState:
    return self._state


def _refused(self: _Environment) -> Tuple[bool, EnvironmentState, AuxiliaryInfo]:
    """A call the current state doesn't permit: nothing changes."""
    return False, self._state, AuxiliaryInfo()


def _init(self: _Environment) -> Tuple[bool, EnvironmentState, AuxiliaryInfo]:
    if self._state == EnvironmentState.INIT:
        return True, self._state, AuxiliaryInfo()

    if self._state != EnvironmentState.CREATED:
        return _refused(self)

    self._stop = None
    self._fault = None
    self._state = EnvironmentState.INIT

    # Set basic statistics
    s = StatisticsImpl.cast_from(self.infrastructure.statistics)
    s.configuration_id = self._runtime_configuration.config_id
    s.start_time_real = time.time()

    # Initialize the platform, if needed
    if self._platform:
        self._platform.init()
        self._clock_origin = self._platform.clock.current_time()

    self._initialized = True

    return True, self._state, AuxiliaryInfo()


def _run(self: _Environment) -> Tuple[bool, EnvironmentState, AuxiliaryInfo]:
    with self._lifecycle_lock:
        # Only from INIT, or from PAUSED to resume.
        if not self._initialized or self._state not in (EnvironmentState.INIT, EnvironmentState.PAUSED):
            return _refused(self)

        # Resuming clears the pause; a terminal stop recorded while paused ends the run without processing anything.
        if self._stop and not self._stop.terminal:
            self._stop = None

        self._state = EnvironmentState.RUNNING
        self._in_run = True

    try:
        if not self._stop:
            self._loop_thread = threading.get_ident()
            self._run_started = time.monotonic()
            try:
                self._loop.run_until_complete(self._pump())
            finally:
                self._real_time_used += time.monotonic() - self._run_started
                self._run_started = None
                self._loop_thread = None

        if not self._stop.terminal:
            self._state = EnvironmentState.PAUSED
            return True, self._state, AuxiliaryInfo()

        return _end_run(self)
    finally:
        with self._lifecycle_lock:
            self._in_run = False


def _outcome(self: _Environment) -> Tuple[EnvironmentState, AuxiliaryInfo]:
    """The run's outcome: a fault before the stop dominates whatever stopped the run."""
    if self._fault:
        return EnvironmentState.TERMINATED, AuxiliaryInfo(TerminationDetail(exception=self._fault.exception))
    if self._stop.kind == StopKind.LIMIT:
        return EnvironmentState.LIMIT_EXCEEDED, AuxiliaryInfo(TerminationDetail(limit=self._stop.limit))
    if self._stop.kind == StopKind.CANCEL:
        return EnvironmentState.CANCELLED, AuxiliaryInfo()
    return EnvironmentState.COMPLETED, AuxiliaryInfo()


# The state an end signal carries, by the run's outcome
_END_SIGNAL_STATES = {
    EnvironmentState.COMPLETED: ComponentState.FINISHED,
    EnvironmentState.LIMIT_EXCEEDED: ComponentState.LIMIT_EXCEEDED,
    EnvironmentState.TERMINATED: ComponentState.TERMINATED,
    EnvironmentState.CANCELLED: ComponentState.CANCELLED,
}


def _end_run(self: _Environment) -> Tuple[bool, EnvironmentState, AuxiliaryInfo]:
    """The end of a run."""
    # Exceptions nobody retrieved, in tasks that failed before the stop, are faults; a fault dominates the outcome.
    before, after = self._tasks.sweep()
    for exception in before:
        self._record_stop(Stop(StopKind.FAULT, f"An unhandled exception in a task: {repr(exception)}.", exception),
                          before_stop=True)
    for exception in after:
        self._system_log.error(f"An exception after the run's end, not changing its outcome: {repr(exception)}.")

    self._ending = True
    self._tasks.stopped = True

    # A forced cleanup already decided the outcome and released the run's resources: the services get no end signal.
    if self._forced:
        _cancel_pending(self)
        self._ending = False
        self._ended = True
        return True, self._state, AuxiliaryInfo()

    state, info = _outcome(self)
    outcome = self._fault or self._stop

    # Every service whose run() returned gets the end signal once. Its reactions run until they finish or block; what
    # they send isn't delivered, nothing is processed any more.
    parameters = {}
    if info.termination and info.termination.limit:
        parameters["limit"] = info.termination.limit
    if info.termination and info.termination.exception:
        parameters["exception"] = info.termination.exception
    end_signal = self.messaging.create_signal(signal_origin="__environment", state=_END_SIGNAL_STATES[state],
                                              effect_origin="__environment", effect_description=outcome.reason,
                                              effect_parameters=parameters)
    self._data_store.add_signal(end_signal)

    # A wrapped service gets it from its wrapper.
    reactions = [self._spawn(service.process_message(end_signal), self._log_end_fault)
                 for service in self._service_store.get_active_services()
                 if id(service) in self._returned_services and not self._service_store.wrapper_of(service)]
    self._loop.run_until_complete(self._tasks.settle(reactions))

    # Whatever is left is cancelled.
    _cancel_pending(self)

    self._state = state
    self._ending = False
    self._ended = True
    return True, self._state, info


def _cancel_pending(self: _Environment) -> None:
    """Cancels every task left on the event loop, if the loop can be run here."""
    if self._loop.is_closed() or self._loop.is_running():
        return
    pending = [task for task in asyncio.all_tasks(self._loop) if not task.done()]
    for task in pending:
        task.cancel()
    if pending:
        self._loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
    self._tasks.sweep()


def _pause(self: _Environment) -> Tuple[bool, EnvironmentState, AuxiliaryInfo]:

    if self._state != EnvironmentState.RUNNING:
        return _refused(self)

    # A signal: the run gets there without unnecessary delay.
    self.request_stop(Stop(StopKind.PAUSE, "Direct call to environment pause method."))
    return True, self._state, AuxiliaryInfo()


def _cancel(self: _Environment) -> Tuple[bool, EnvironmentState, AuxiliaryInfo]:

    if self._state not in (EnvironmentState.RUNNING, EnvironmentState.PAUSED):
        return _refused(self)

    self.request_stop(Stop(StopKind.CANCEL, "Direct call to environment cancel method."))

    if self._platform:
        self._platform.terminate()

    # A paused run has no run() in progress to end it, so it ends here, and the outcome is reported here.
    if self._state == EnvironmentState.PAUSED:
        return _end_run(self)

    return True, self._state, AuxiliaryInfo()


def _cleanup(self: _Environment, force: bool) -> Tuple[bool, EnvironmentState, AuxiliaryInfo]:
    with self._lifecycle_lock:
        # A run() in progress, from another thread, owns the event loop until it returns
        in_run = self._in_run
        if self._state not in TERMINAL_STATES:
            if not force:
                return _refused(self)
            # A forced cleanup cancels the run first, without the end signal. A run() in progress gets a stop like any
            # other: it ends at the next step, keeping this outcome. The outcome is set before the stop is requested,
            # because the run() may end and report its state before this thread continues.
            self._forced = True
            self._state = EnvironmentState.CANCELLED
            self.request_stop(Stop(StopKind.CANCEL, "Forced cleanup."))
            if not in_run:
                self._ended = True
                _cancel_pending(self)

    _release(self, loop_in_use=in_run)

    # The run's event loop is not needed any more, unless a run() is still in progress (which a forced cleanup
    # mustn't be called during).
    if not in_run and not self._loop.is_closed() and not self._loop.is_running():
        self._loop.close()

    return True, self._state, AuxiliaryInfo()


def _release(self: _Environment, loop_in_use: bool = False) -> None:
    """Releases the run's external resources, at most once, waiting for them at most for the cleanup timeout."""
    if self._released:
        return
    self._released = True

    # The run's event loop, if it can be used here; it may be closed, or used by a run() in another thread.
    usable = not loop_in_use and not self._loop.is_closed() and not self._loop.is_running()
    loop = self._loop if usable else asyncio.new_event_loop()
    timeout = self._runtime_configuration.cleanup_timeout
    try:
        loop.run_until_complete(asyncio.wait_for(_release_resources(self), timeout))
    except asyncio.TimeoutError:
        self._system_log.error(f"The release of the run's resources didn't finish within {timeout} seconds.")
    finally:
        if not usable:
            loop.close()


async def _release_resources(self: _Environment) -> None:
    """What the run acquired outside the environment: the external resources left open, what deployment hooks
    deployed, then the hooks themselves."""
    await ExternalResourcesImpl.cast_from(self.resources.external).release()
    await self._deployments.release(self._runtime_configuration.run_id)


def _commit(self: _Environment) -> None:
    if self._state not in TERMINAL_STATES:
        raise RuntimeError(f"A run can be committed only in a terminal state, not in {self._state.name}.")

    s = StatisticsImpl.cast_from(self.infrastructure.statistics)
    s.end_time_real = time.time()
    s.end_time_virtual = self._platform.clock.current_time() - self._clock_origin if self._platform else 0

    self._data_store.add_statistics(self.infrastructure.statistics)

    # TODO: What?
    if self._platform:
        self._platform.terminate()

    if self._runtime_configuration.data_batch_storage and self._runtime_configuration.data_backend != "memory":
        memory = self._data_store.memory

        self._data_store_batch.add_signal(*memory["signals"])
        self._data_store_batch.add_statistics(memory["statistics"])
        self._data_store_batch.add_action(*memory["actions"])
        self._data_store_batch.add_message(*memory["messages"])
        for entries in memory["tracked"].values():
            self._data_store_batch.add_tracked(*entries)


def _add_pause_on_request(self: _Environment, id: str) -> None:
    self._pause_on_request.append(id)


def _remove_pause_on_request(self: _Environment, id: str) -> None:
    self._pause_on_request = [x for x in self._pause_on_request if x != id]


def _add_pause_on_response(self: _Environment, id: str) -> None:
    self._pause_on_response.append(id)


def _remove_pause_on_response(self: _Environment, id: str) -> None:
    self._pause_on_response = [x for x in self._pause_on_response if x != id]
