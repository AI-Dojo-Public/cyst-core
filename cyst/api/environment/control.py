from abc import ABC, abstractmethod
from dataclasses import dataclass
from deprecated.sphinx import versionadded, versionchanged
from enum import Enum
from typing import Optional, Tuple


@versionchanged(version="0.7.0", reason="FINISHED split into COMPLETED and LIMIT_EXCEEDED. TERMINATED only for faults. "
                                        "Added CANCELLED.")
class EnvironmentState(Enum):
    """
    State of the environment.

    State transition diagram:

    ::

                                               pause()
        CREATED ──init()─► INIT ──run()─► RUNNING ◄───────► PAUSED
                                             │        run()     │
                                             │                  │
                       run() ends: COMPLETED, LIMIT_EXCEEDED,   │ cancel(), cleanup(force=True)
                       TERMINATED, or CANCELLED after cancel()  ▼
                                                              CANCELLED

    Only the run's own execution, inside run(), produces COMPLETED, LIMIT_EXCEEDED, and TERMINATED. Only cancel() and
    cleanup(force=True) produce CANCELLED; a cleanup(force=True) produces it from any non-terminal state.

    Possible values:
        :CREATED: The environment was just created.
        :INIT: The environment was initialized and is ready to run.
        :RUNNING: The environment is running a simulation.
        :PAUSED: The run is paused and can be resumed by run().
        :COMPLETED: The run reached its natural end: nothing is left to do.
        :LIMIT_EXCEEDED: The run stopped because an execution limit was exceeded. The limit is named in the
            AuxiliaryInfo that run() returns.
        :TERMINATED: The run stopped because of a fault in its own execution, or of an OS signal caught by the
            environment's own handler. The exception is in the AuxiliaryInfo that run() returns.
        :CANCELLED: The run was cancelled by cancel(), or by cleanup(force=True).

    COMPLETED, LIMIT_EXCEEDED, TERMINATED, and CANCELLED are terminal: the environment can't be run again.
    """
    CREATED = -1
    INIT = 0
    RUNNING = 1
    PAUSED = 2
    COMPLETED = 3
    LIMIT_EXCEEDED = 4
    TERMINATED = 5
    CANCELLED = 6


@versionadded(version="0.7.0")
@dataclass
class TerminationDetail:
    """
    Why a run ended, for the outcomes that have a cause to tell.

    :param limit: The name of the exceeded execution limit, i.e., the name of its field in RuntimeConfiguration, such
        as "max_running_time" or "max_action_count". Set only for LIMIT_EXCEEDED. The set of limits isn't closed.
    :type limit: Optional[str]

    :param exception: The exception that ended the run. Set only for TERMINATED.
    :type exception: Optional[BaseException]
    """
    limit: Optional[str] = None
    exception: Optional[BaseException] = None


@versionadded(version="0.7.0")
@dataclass
class AuxiliaryInfo:
    """
    Details that the lifecycle calls of EnvironmentControl return alongside the state. New fields may be added, always
    with a default value.

    :param termination: Why the run ended. Set only when run() returns LIMIT_EXCEEDED or TERMINATED. None for every
        other return, including a refused call.
    :type termination: Optional[TerminationDetail]
    """
    termination: Optional[TerminationDetail] = None


class EnvironmentControl(ABC):
    """
    EnvironmentControl provides mechanisms to control the execution of actions within the simulation environment.

    The lifecycle calls return a tuple: whether the call was accepted, the state of the environment, and details. A
    call that the current state doesn't permit is refused: it changes nothing and returns (False, <current state>,
    AuxiliaryInfo()).

    Availability:
        :Available: creator
        :Hidden:  agents, models
    """

    @property
    @abstractmethod
    def state(self) -> EnvironmentState:
        """ Provides the current state of the environment.

        :return: State of the environment
        """

    @versionchanged(version="0.7.0", reason="Returns AuxiliaryInfo. Refused outside CREATED and INIT.")
    @abstractmethod
    def init(self) -> Tuple[bool, EnvironmentState, AuxiliaryInfo]:
        """ Initializes the environment, moving it from CREATED to INIT. In INIT, it changes nothing and succeeds. In
        any other state, it is refused.

        :return: Whether the call was accepted, the state of the environment, and empty details.
        """

    @versionchanged(version="0.7.0", reason="Accepted only in a terminal state.")
    @abstractmethod
    def commit(self) -> None:
        """ Stores the information of the finished run into the data store. It is accepted only in a terminal state:
        COMPLETED, LIMIT_EXCEEDED, TERMINATED, or CANCELLED.

        :raises RuntimeError: If the environment isn't in a terminal state.

        :return: None
        """

    @versionchanged(version="0.7.0", reason="Returns AuxiliaryInfo, and the new terminal states.")
    @abstractmethod
    def run(self) -> Tuple[bool, EnvironmentState, AuxiliaryInfo]:
        """ Starts or resumes the message processing. It is accepted in INIT and PAUSED, and refused in any other state.
        It blocks until the run reaches a terminal state, or is paused.

        The returned state is the authoritative outcome of the run, even when cancel() was called concurrently. A fault
        in the run's own execution that happened before the run stopped makes the outcome TERMINATED, whatever stopped
        the run. No exception escapes run() by design: a fault becomes the TERMINATED outcome.

        :return: Whether the call was accepted, the state of the environment, and details: the exceeded limit for
            LIMIT_EXCEEDED, the exception for TERMINATED, none otherwise.
        """

    @versionchanged(version="0.7.0", reason="Returns AuxiliaryInfo.")
    @abstractmethod
    def pause(self) -> Tuple[bool, EnvironmentState, AuxiliaryInfo]:
        """ Requests a pause of the message processing. It is accepted only in RUNNING; the run() in progress then
        returns PAUSED, from which run() resumes.

        :return: Whether the call was accepted, the state of the environment, and empty details.
        """

    @versionadded(version="0.7.0", reason="Replaces terminate().")
    @abstractmethod
    def cancel(self) -> Tuple[bool, EnvironmentState, AuxiliaryInfo]:
        """ Cancels the run. It is accepted in RUNNING and PAUSED, and refused in any other state. A cancellation in
        RUNNING is a request: the run() in progress returns CANCELLED once the cancellation takes effect, unless the run
        ends otherwise first. A cancellation in PAUSED ends the run at once, and cancel() returns its outcome, as run()
        would. cancel() can be called from any thread and from a signal handler.

        A fault that happened before the cancellation took effect decides the outcome, which is then TERMINATED. It
        may be found only when the run ends, e.g., an exception nobody retrieved from a task that failed before a
        pause. It is the fault that ends the run as TERMINATED; the cancellation only makes it visible.

        :return: Whether the call was accepted, the state of the environment, and the details of the outcome if the
            run ended.
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def cleanup(self, force: bool = False) -> Tuple[bool, EnvironmentState, AuxiliaryInfo]:
        """ Releases the external resources the run acquired, e.g., through deployment hooks. The release happens at
        most once per run; later calls release nothing. It waits for the resources at most for the cleanup timeout of
        the runtime configuration. It doesn't need a usable event loop.

        Without force, it is accepted only in a terminal state, which it keeps. With force, it is accepted in any state:
        in a non-terminal state, it first moves the environment to CANCELLED, without delivering the terminal signal to
        services. A forced cleanup must not be called while the caller's own run() is still executing.

        An environment registers a forced cleanup to happen at the normal exit of the interpreter.

        :param force: Whether to cancel a run that hasn't ended.
        :type force: bool

        :return: Whether the call was accepted, the state of the environment, and empty details.
        """

    @abstractmethod
    def add_pause_on_request(self, id: str) -> None:
        """ Adds an explicit interrupt to message processing, whenever a service sends a request. Transitions the
        environment into the PAUSED state. Used mainly in tests to break from the run().

        :param id: A fully qualified id of a service, i.e., also containing the node id.

        :return: None
        """

    @abstractmethod
    def remove_pause_on_request(self, id: str) -> None:
        """ Removes an explicit interrupt to message processing, whenever a service sends a request.

        :param id: A fully qualified id of a service, i.e., also containing the node id.

        :return: None
        """

    @abstractmethod
    def add_pause_on_response(self, id: str) -> None:
        """ Adds an explicit interrupt to message processing, whenever a service receives a response. Transitions the
        environment into the PAUSED state. Used mainly in tests to break from the run().

        :param id: A fully qualified id of a service, i.e., also containing the node id.

        :return: None
        """

    @abstractmethod
    def remove_pause_on_response(self, id: str) -> None:
        """ Removes an explicit interrupt to message processing, whenever a service sends a request.

        :param id: A fully qualified id of a service, i.e., also containing the node id.

        :return: None
        """
