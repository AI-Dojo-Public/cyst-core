from __future__ import annotations

import asyncio
import threading
import uuid
import time

from typing import Tuple, TYPE_CHECKING

from cyst.api.environment.control import EnvironmentState, EnvironmentControl
from cyst.api.environment.message import ComponentState
from cyst.api.environment.platform_specification import PlatformType
from cyst.api.environment.stats import Statistics
from cyst.api.host.service import ServiceState

from cyst.core.environment.run_loop import Stop, StopKind
from cyst.core.environment.serialization import Serializer
from cyst.core.environment.stats import StatisticsImpl

if TYPE_CHECKING:
    from cyst.core.environment.environment import _Environment


class EnvironmentControlImpl(EnvironmentControl):
    def __init__(self, env: _Environment):
        self._env = env

    @property
    def state(self) -> EnvironmentState:
        return _state(self._env)

    def init(self) -> Tuple[bool, EnvironmentState]:
        return _init(self._env)

    def commit(self) -> None:
        return _commit(self._env)

    def reset(self, run_id: str = str(uuid.uuid4())) -> Tuple[bool, EnvironmentState]:
        return _reset(self._env, run_id)

    def run(self) -> Tuple[bool, EnvironmentState]:
        return _run(self._env)

    def pause(self) -> Tuple[bool, EnvironmentState]:
        return _pause(self._env)

    def terminate(self) -> Tuple[bool, EnvironmentState]:
        return _terminate(self._env)

    def add_pause_on_request(self, id: str) -> None:
        return _add_pause_on_request(self._env, id)

    def remove_pause_on_request(self, id: str) -> None:
        return _remove_pause_on_request(self._env, id)

    def add_pause_on_response(self, id: str) -> None:
        return _add_pause_on_response(self._env, id)

    def remove_pause_on_response(self, id: str) -> None:
        return _remove_pause_on_response(self._env, id)

    def snapshot_save(self) -> str:
        return _snapshot_save(self._env)

    def snapshot_load(self, state: str) -> None:
        return _snapshot_load(self._env, state)

    def transaction_start(self) -> Tuple[int, int, str]:
        return _transaction_start(self._env)

    def transaction_commit(self, transaction_id: int) -> Tuple[bool, str]:
        return _transaction_commit(self._env, transaction_id)

    def transaction_rollback(self, transaction_id: int) -> Tuple[bool, str]:
        return _transaction_rollback(self._env, transaction_id)


# ----------------------------------------------------------------------------------------------------------------------
# Free function implementations of the above class. It is being done this way to shut up the type checking and to
# overcome python's limitation on having a class implemented in multiple files.
def _state(self: _Environment) -> EnvironmentState:
    return self._state


def _init(self: _Environment) -> Tuple[bool, EnvironmentState]:
    if self._initialized:
        return True, self._state

    if self._state == EnvironmentState.RUNNING or self._state == EnvironmentState.PAUSED:
        return False, self._state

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

    return True, self._state


def _reset(self: _Environment, run_id: str = str(uuid.uuid4())) -> Tuple[bool, EnvironmentState]:
    if self._state != EnvironmentState.FINISHED and self._state != EnvironmentState.TERMINATED:
        return False, self._state

    self._network.reset()
    self._time = 0
    self._start_time = time.localtime()
    self._message_queue.clear()
    self._stop = None
    self._fault = None
    self._run_id = run_id
    self._state = EnvironmentState.INIT

    return True, self._state

def _run(self: _Environment) -> Tuple[bool, EnvironmentState]:
    # Only from INIT, or from PAUSED to resume.
    if not self._initialized or self._state not in (EnvironmentState.INIT, EnvironmentState.PAUSED):
        return False, self._state

    # Resuming clears the pause; a terminal stop recorded while paused ends the run without processing anything.
    if self._stop and not self._stop.terminal:
        self._stop = None

    self._state = EnvironmentState.RUNNING
    if not self._stop:
        self._loop_thread = threading.get_ident()
        try:
            self._loop.run_until_complete(self._pump())
        finally:
            self._loop_thread = None

    if not self._stop.terminal:
        self._state = EnvironmentState.PAUSED
        return True, self._state

    _end_run(self)
    return True, self._state


def _end_run(self: _Environment) -> None:
    """The end of a run."""
    # Exceptions nobody retrieved, in tasks that failed before the stop, are faults; a fault dominates the outcome.
    before, after = self._tasks.sweep()
    for exception in before:
        self._record_stop(Stop(StopKind.FAULT, f"An unhandled exception in a task: {repr(exception)}.", exception))
    for exception in after:
        self._system_log.error(f"An exception after the run's end, not changing its outcome: {repr(exception)}.")

    outcome = self._fault or self._stop
    terminated = self._fault is not None or self._stop.kind == StopKind.TERMINATE

    self._ending = True
    self._tasks.stopped = True

    # Every service whose run() returned gets the end signal once. Its reactions run until they finish or block; what
    # they send isn't delivered, nothing is processed any more.
    end_signal = self.messaging.create_signal(signal_origin="__environment",
                                              state=ComponentState.TERMINATED if terminated else ComponentState.FINISHED,
                                              effect_origin="__environment",
                                              effect_description=outcome.reason)
    self._data_store.add_signal(end_signal)

    reactions = [self._spawn(service.process_message(end_signal), self._log_end_fault)
                 for service in self._service_store.get_active_services()
                 if id(service) in self._returned_services]
    self._loop.run_until_complete(self._tasks.settle(reactions))

    # Whatever is left is cancelled.
    pending = [task for task in asyncio.all_tasks(self._loop) if not task.done()]
    for task in pending:
        task.cancel()
    if pending:
        self._loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
    self._tasks.sweep()

    self._state = EnvironmentState.TERMINATED if terminated else EnvironmentState.FINISHED
    self._ending = False


def _pause(self: _Environment) -> Tuple[bool, EnvironmentState]:

    if self._state != EnvironmentState.RUNNING:
        return False, self._state

    # A signal: the run gets there without unnecessary delay.
    self.request_stop(Stop(StopKind.PAUSE, "Direct call to environment pause method."))
    return True, self._state


def _terminate(self: _Environment) -> Tuple[bool, EnvironmentState]:

    if self._state not in (EnvironmentState.RUNNING, EnvironmentState.PAUSED):
        return False, self._state

    self.request_stop(Stop(StopKind.TERMINATE, "Direct call to environment terminate method."))

    if self._platform:
        self._platform.terminate()

    return True, self._state


def _commit(self: _Environment) -> None:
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


def _snapshot_save(self: _Environment) -> str:
    return Serializer.serialize(self)


def _snapshot_load(self: _Environment, state: str) -> None:
    self._replace(Serializer.deserialize(state))


def _transaction_start(self: _Environment) -> Tuple[int, int, str]:
    return (0, 0, "")


def _transaction_commit(self: _Environment, transaction_id: int) -> Tuple[bool, str]:
    return (True, "")


def _transaction_rollback(self: _Environment, transaction_id: int) -> Tuple[bool, str]:
    return (True, "")
