from abc import ABC, abstractmethod
from dataclasses import dataclass
from deprecated.sphinx import versionadded, versionchanged
from enum import Enum, auto
from flags import Flags
from netaddr import IPAddress
from typing import Any, Optional, Dict, List, Type, TypeVar, Union

from cyst.api.network.session import Session
from cyst.api.logic.action import Action
from cyst.api.logic.metadata import Metadata
from cyst.api.utils.duration import Duration


@versionchanged(version="0.7.0", reason="RESOURCE removed: external resources return their results to the caller.")
class MessageType(Enum):
    """ The type of the message.

    Possible values:

        :TIMEOUT: The message is an information about expiration of a timeout.
        :REQUEST: The message is a request.
        :RESPONSE: The message is a response.
        :SIGNAL: The message is a signaling between the environment and components

    """
    TIMEOUT = 0
    REQUEST = 1
    RESPONSE = 2
    SIGNAL = 4


@versionchanged(version="0.7.0", reason="RESOURCE removed, with the resource messages.")
class StatusOrigin(Enum):
    """ Indicates the origin of the status of the response.

    Possible values:

        :NETWORK: The original request was processed and evaluated at the network or router level.
        :NODE: The original request was processed and evaluated at the node level, without reaching a specific service.
        :SERVICE: The original request was processed and evaluated at the service level.
        :SYSTEM: The original request couldn't be evaluated in the environment context. This indicates a system error.

    """
    NETWORK = 0
    NODE = 1
    SERVICE = 2
    SYSTEM = 99


class StatusValue(Enum):
    """ Indicates the general result of the response.

    Possible values:

        :SUCCESS: The action intended in the original request was successfully carried out.
        :FAILURE: The action intended in the original request was not successful due to wrong parameter combination or
            values.
        :ERROR: The action intended in the original request was not successful because of missing parameters or because
            the action could not be evaluated.
        :PARTIAL: The action intended in the original request was partially successful and another response should be
            expected to arrive soon.

    """
    SUCCESS = 0
    FAILURE = 1
    ERROR = 2
    PARTIAL = 3


@versionchanged(version="0.7.0", reason="Added SESSION_CLOSED, ACTION_LIMIT_EXCEEDED, DATA_NOT_EXISTING, "
                                        "DATA_ACCESS_DENIED, and DATA_KEY_INVALID.")
class StatusDetail(Flags):
    """ Status detail provides another introspection mechanism to active services into the nature of failures and
    errors. Status detail follows unified naming convention WHAT_WHY, where WHY is one of the following:

    * NOT_PROVIDED: WHAT was not passed as a parameter, even though it is required

    * NOT_EXISTING: WHAT does not exist within the context of current simulation run (e.g., service name, user name,
      etc.)

    * NOT_APPLICABLE: WHAT cannot be used (e.g., wrong authorization, wrong exploit parameters, etc.)

    * NOT_SUPPORTED: WHAT exists as a valid concept, but the target does not support it (e.g., attempting to open a
      session to a service that does not support it)

    * NEXT: WHAT was a correct step towards success, but another WHAT is required

    General:
        :UNKNOWN: There is no additional detail to be provided.

    NETWORK.FAILURE:
        :RESPONSE_NOT_RECEIVED: The request or its response was dropped on the way, and no response came.
        :SESSION_CLOSED: The request was sent in a closed session, or the session it or its response traveled in was
            closed on the way.

    NODE.FAILURE:
        :PRIVILEGES_NOT_APPLICABLE: A wrong authentication/authorization used.

    NODE.ERROR:
        :SERVICE_NOT_PROVIDED: No service was specified.
        :SERVICE_NOT_EXISTING: A service does not exist at the node.
        :SESSION_NOT_PROVIDED: A session was required but not provided.
        :SESSION_NOT_APPLICABLE: A wrong session was provided.

    SERVICE.FAILURE:
        :SESSION_CREATION_NOT_SUPPORTED: A session cannot be created with this service.
        :EXPLOIT_NOT_PROVIDED: An action required an exploit, but it was not provided.
        :EXPLOIT_NOT_APPLICABLE: An exploit could not be used in combination with an action to affect the service.
        :EXPLOIT_CATEGORY_NOT_APPLICABLE: Wrong exploit category was used (e.g., data manipulation exploit for privilege
            escalation)
        :EXPLOIT_LOCALITY_NOT_APPLICABLE: Wrong exploit locality was used (e.g., local exploit for remote action)
        :EXPLOIT_PARAMETER_NOT_PROVIDED: A required exploit parameter was missing.
        :EXPLOIT_PARAMETER_NOT_APPLICABLE: A provided parameter in exploit could not be used to affect the service.
        :AUTHORIZATION_NOT_PROVIDED: The request isn't performed under an identity the service accepts, e.g., there was
            no login.
        :AUTHORIZATION_NOT_APPLICABLE: The identity the request is performed under may not access the service.
        :AUTHENTICATION_NOT_PROVIDED: A login was missing its identity or proofs.
        :AUTHENTICATION_NOT_APPLICABLE: No access scheme of the service accepted the login's identity and proofs.
        :AUTHENTICATION_NEXT: A previous step in multi-factor authentication step was successful, another step must
            be undertaken.
        :DATA_NOT_EXISTING: There is no data at the path, or no mount covers it.
        :DATA_ACCESS_DENIED: The identity the request is performed under has no right to the data, or the mount is
            read-only.
        :DATA_KEY_INVALID: The key given doesn't open the sealed data, as a failed decryption.

    SYSTEM.FAILURE:
        :ACTION_LIMIT_EXCEEDED: The request was refused, because its sender exceeded its limit on actions.

    SYSTEM.ERROR:
        :ACTION_NOT_EXISTING: There is no interpreter able to interpret the given action.

    """
    UNKNOWN = ()
    # NODE.FAILURE
    PRIVILEGES_NOT_APPLICABLE = ()

    # NODE.ERROR
    SERVICE_NOT_PROVIDED = ()
    SERVICE_NOT_EXISTING = ()
    SESSION_NOT_PROVIDED = ()
    SESSION_NOT_APPLICABLE = ()

    # SERVICE.FAILURE
    SESSION_CREATION_NOT_SUPPORTED = ()
    EXPLOIT_NOT_PROVIDED = ()
    EXPLOIT_NOT_APPLICABLE = ()
    EXPLOIT_CATEGORY_NOT_APPLICABLE = ()
    EXPLOIT_LOCALITY_NOT_APPLICABLE = ()
    EXPLOIT_PARAMETER_NOT_PROVIDED = ()
    EXPLOIT_PARAMETER_NOT_APPLICABLE = ()
    AUTHORIZATION_NOT_PROVIDED = ()
    AUTHORIZATION_NOT_APPLICABLE = ()
    AUTHENTICATION_NOT_PROVIDED = ()
    AUTHENTICATION_NOT_APPLICABLE = ()
    AUTHENTICATION_NEXT = ()
    ACTION_PARAMETER_NOT_PROVIDED = ()
    ACTION_PARAMETER_NOT_APPLICABLE = ()

    # SERVICE.ERROR

    # SYSTEM.FAILURE

    # SYSTEM.ERROR
    ACTION_NOT_EXISTING = ()

    # NETWORK.FAILURE
    RESPONSE_NOT_RECEIVED = ()
    SESSION_CLOSED = ()

    # SYSTEM.FAILURE (added after the others, so that their values don't change)
    ACTION_LIMIT_EXCEEDED = ()

    # SERVICE.FAILURE (added after the others, so that their values don't change)
    DATA_NOT_EXISTING = ()
    DATA_ACCESS_DENIED = ()
    DATA_KEY_INVALID = ()


@dataclass
class Status:
    """ Status is bound to responses, as it informs about the result of request processing.

    :param origin: The origin of the status.
    :type origin: StatusOrigin

    :param value: The value of the status.
    :type value: StatusValue

    :param detail: Additional specification of the status value.
    :type detail: StatusDetail
    """
    origin: StatusOrigin
    value: StatusValue
    detail: StatusDetail = StatusDetail.UNKNOWN

    def __str__(self) -> str:
        if self.detail != StatusDetail.UNKNOWN:
            result = "({}, {}, {})".format(self.origin.name, self.value.name, self.detail.name)
        else:
            result = "({}, {})".format(self.origin.name, self.value.name)
        return result


T = TypeVar('T', bound=Union['Request', 'Response', 'Timeout', 'Signal'])


@versionchanged(version="0.7.0", reason="Keeps only the ID, the type and the cast; the network layers are in "
                                        "NetworkMessage. platform_specific and ttl removed.")
class Message(ABC):
    """
    Anything delivered to a service: a request, a response, a timeout, or a signal (see
    :func:`cyst.api.host.service.ActiveService.process_message`). Requests and responses travel the network (see
    :class:`NetworkMessage`); timeouts and signals don't.
    """

    @property
    @abstractmethod
    def id(self) -> int:
        """
        The ID of the message, unique within a run. A request and its response share it, to pair them.

        :return: The ID.
        """

    @property
    @abstractmethod
    def type(self) -> MessageType:
        """
        The type of the message.

        :return: The type.
        """

    @abstractmethod
    def cast_to(self, type: Type[T]) -> T:
        """
        Casts the message to one of the derived types: Request, Response, Timeout, or Signal. Python doesn't need it,
        but it states the intent and checks that the message is of the type.

        :param type: The type to cast the message to.
        :type type: Type[T]

        :return: The message, as the type. Raises ValueError if it isn't of the type.
        """


@versionadded(version="0.7.0")
class NetworkMessage(Message, ABC):
    """
    A message that travels the network: a request or a response. Its layers are its addressing, i.e., where it goes,
    from where, and in which session; its security, the tokens it presents or issues (see :class:`Request` and
    :class:`Response`); its payload, an action or a result; and its metadata, what is observable about it.

    The objects services, behavioral models and metadata providers get are views of the message: they show its
    layers, but not what the environment keeps about it (see
    :class:`cyst.api.environment.platform_interface.MessageRecord`).
    """

    @property
    @abstractmethod
    def src_ip(self) -> Optional[IPAddress]:
        """
        The address the message was sent from. None until it is sent.

        :return: The address.
        """

    @property
    @abstractmethod
    def dst_ip(self) -> Optional[IPAddress]:
        """
        The address the message is sent to.

        :return: The address.
        """

    @property
    @abstractmethod
    def src_service(self) -> Optional[str]:
        """
        The name of the service that sent the message. Empty for messages without a service, e.g., replies from routers
        on the path.

        :return: The name.
        """

    @property
    @abstractmethod
    def dst_service(self) -> str:
        """
        The name of the service the message is for.

        :return: The name.
        """

    @property
    @abstractmethod
    def session(self) -> Optional[Session]:
        """
        The session the message travels in, if any.

        :return: The session.
        """

    @property
    @abstractmethod
    def metadata(self) -> Metadata:
        """
        What is observable about the message. Metadata are attached when the message is created and are never replaced;
        only the values of their extensions change. Values are set by agents, by metadata providers (see
        :class:`cyst.api.environment.metadata_provider.MetadataProvider`) and by the platform.

        Metadata are for observers and for evaluation, not for agents to act on: an agent may read the observables of
        the messages it sends and receives, and set labels and hidden values on its requests, but its behaviour should
        not depend on them. Logic that observes traffic, e.g., an IDS, is a traffic processor (see
        :class:`cyst.api.network.traffic.TrafficProcessor`).

        :return: The metadata.
        """


@versionchanged(version="0.7.0", reason="A NetworkMessage. Carries the tokens it presents.")
class Request(NetworkMessage, ABC):
    """
    A message asking for an action at its destination.
    """

    @property
    @abstractmethod
    def action(self) -> Action:
        """
        The action the request asks for: its intent, which the behavioral model at the destination evaluates.

        :return: The action.
        """

    @versionadded(version="0.7.0", reason="Replaces auth.")
    @property
    @abstractmethod
    def presented_tokens(self) -> List[str]:
        """
        The authentication tokens the request presents, by their content, e.g., a session cookie or a ticket, whether
        issued to its sender or stolen.

        :return: The tokens.
        """


@versionadded(version="0.7.0")
class ModelRequest(Request, ABC):
    """
    A request as the behavioral model at its destination sees it. Models are as close to the core as possible:
    besides what the request carries, a model sees where it truly came from, which may differ from the source it claims
    (:attr:`src_ip`, :attr:`src_service`), e.g., when the source is spoofed.
    """

    @property
    @abstractmethod
    def origin_ip(self) -> IPAddress:
        """
        The address the request truly left from.

        :return: The address.
        """

    @property
    @abstractmethod
    def origin_service(self) -> str:
        """
        The name of the service the request truly came from, on the node it left from. Empty for requests no service
        sent.

        :return: The name.
        """


@versionchanged(version="0.7.0", reason="A NetworkMessage. Carries the tokens it issues.")
class Response(NetworkMessage, ABC):
    """
    A message with the result of a request, going back to the request's sender.
    """

    @versionadded(version="0.6.0")
    @property
    @abstractmethod
    def action(self) -> Action:
        """
        The action of the request the response answers.

        :return: The action.
        """

    @property
    @abstractmethod
    def status(self) -> Status:
        """
        The result of the request.

        :return: The status.
        """

    @property
    @abstractmethod
    def content(self) -> Optional[Any]:
        """
        What the destination answered, if anything: data for the request's sender.

        :return: The content.
        """

    @versionadded(version="0.7.0", reason="Replaces auth.")
    @property
    @abstractmethod
    def issued_tokens(self) -> List[str]:
        """
        The authentication tokens the destination issued, by their content, e.g., on a login. A response doesn't send
        back the tokens its request presented.

        :return: The tokens.
        """


@versionchanged(version="0.7.0", reason="No network fields and no metadata: a timeout doesn't travel.")
class Timeout(Message, ABC):
    """
    A message delivered when a timeout requested through the :class:`cyst.api.environment.clock.Clock` interface
    expires.
    """
    @property
    @abstractmethod
    def start_time(self) -> float:
        """
        The platform's time when the timeout was requested.

        :return: The time of the request.
        """

    @versionchanged(version="0.7.0", reason="Returns a Duration.")
    @property
    @abstractmethod
    def duration(self) -> Duration:
        """
        A duration of the timeout in the platform's time.

        :return: The duration of the timeout.
        """

    @property
    @abstractmethod
    def parameter(self) -> Any:
        """
        The parameter given when the timeout was requested.

        :return: The parameter.
        """


@versionchanged(version="0.7.0", reason="Added LIMIT_EXCEEDED and CANCELLED.")
class ComponentState(Flags):
    """
    Component state represents an abstract state of a particular component within simulation. The state is expressed
    as a flag, so, multiple states can be expressed at once.

    States related to the component lifetime:
        :CREATED: A component was just created.
        :INIT: A component was successfully initialized.
        :RUNNING: A component is running in a nominal fashion.
        :PAUSED: An execution of component's functions was paused.
        :STOPPED: An execution of component's functions was stopped.
        :FINISHED: A component stopped its operation in a normal way.
        :TERMINATED: A component stopped its operation through some external factor.
        :LIMIT_EXCEEDED: A component stopped its operation, because it exceeded an execution limit.
        :CANCELLED: A component's operation was cancelled.

    The end of a run is announced by a signal from "__environment" to every active service, with one of the states:
    FINISHED for a run that completed, LIMIT_EXCEEDED for a run that exceeded an execution limit (named in
    effect_parameters["limit"]), TERMINATED for a run ended by a fault (the exception in
    effect_parameters["exception"]), CANCELLED for a cancelled run. A service that exceeded a limit for each actor, while
    the run goes on, gets a LIMIT_EXCEEDED signal too, with the limit in effect_parameters["limit"].

    States related to action effects:
        :UNDER_ATTACK: A component is a subject to hostile activity. Note that there is no state indicating that attack has ended.
        :UNDER_CONTROL: A component was subject to hostile activity that resulted in access or control from the origin of activity.
        :RESTORED: A component is no longer UNDER_CONTROL.
        :DETECTED: A component was marked as doing malicious activities.
        :BLOCKED: A component was blocked by a prevention system.
        :UNBLOCKED: A component is no longer blocked.

    States related to goal pursuit:
        :GOAL_REACHED: A component reached its stated goal.
        :GOAL_UNREACHABLE: A component is unable to reach its goal.

    States related to the iteration or repeated state occurrence:
        :FIRST_OCCURRENCE: The state appeared for the first time (can also be the first occurRence after some major change)
        :REPEATED_OCCURRENCE: The state apeeared multiple times (details can be provided by Signal.effect_parameters)

    An example of a state evolution of a service under a successful attack:

        ComponentState.UNDER_ATTACK
        ComponentState.UNDER_CONTROL
        ComponentState.TERMINATED

    An example of a state evolution of a service that was attacked and cleaned afterward:

        ComponentState.UNDER_ATTACK
        ComponentState.UNDER_CONTROL
        ComponentState.STOPPED
        ComponentState.RUNNING | ComponentState.RESTORED

    An example of a attacker being detected and blocked (the state is reported by IPS, not the agent):

        ComponentState.DETECTED
        ComponentState.BLOCKED | ComponentState.FIRST_OCCURRENCE
        ... attacker continues with attack
        ComponentState.BLOCKED | ComponentState.REPEATED_OCCURRENCE
        ... attacker stops with an attack
        ComponentState.UNBLOCKED
        ... attacker attacks again
        ComponentState.BLOCKED | ComponentState.FIRST_OCCURRENCE

    An attacker signalling that it reached its goal and do not wish to continue the run:

        ComponentState.FINISHED | ComponentState.GOAL_REACHED

    """
    CREATED = ()
    INIT = ()
    RUNNING = ()
    PAUSED = ()
    STOPPED = ()
    FINISHED = ()
    TERMINATED = ()
    # Action-related state
    UNDER_ATTACK = ()
    UNDER_CONTROL = ()
    RESTORED = ()
    DETECTED = ()
    BLOCKED = ()
    UNBLOCKED = ()
    # Occurence
    FIRST_OCCURRENCE = ()
    REPEATED_OCCURRENCE = ()
    # Goal-related state
    GOAL_REACHED =()
    GOAL_UNREACHABLE = ()
    # Lifetime states added after the others, so that their values don't change
    LIMIT_EXCEEDED = ()
    CANCELLED = ()


@versionchanged(version="0.7.0", reason="No network fields and no metadata: a signal doesn't travel.")
class Signal(Message, ABC):
    """
    A message about a state change of a component of the simulation, sent by the environment to the components.
    """
    @property
    @abstractmethod
    def signal_origin(self) -> str:
        """
        An identification of a source of the signal. This will usually be the ID of a component, or "__environment" if
        the signal is coming from within CYST.

        :rtype: str
        """

    @property
    @abstractmethod
    def state(self) -> ComponentState:
        """
        A new state that the component entered.

        :rtype: ComponentState
        """

    @property
    @abstractmethod
    def effect_origin(self) -> str:
        """
        An identification of a source of the state change that prompted the signal emission.

        :rtype: str
        """

    @property
    @abstractmethod
    def effect_message(self) -> Optional[int]:
        """
        An ID of a message that caused the state change. In case of environment signals, there does not have to be any
        related message (such as the environment termination).

        :rtype: Optional[int]
        """

    @property
    @abstractmethod
    def effect_description(self) -> str:
        """
        A description of an effect used mainly for later analysis. For example "Maximum number of actions reached",
        or "Successful execution of an action x:y". This is not expected to be machine-processable .

        :rtype: str
        """

    @property
    @abstractmethod
    def effect_parameters(self) -> Dict[str, Any]:
        """
        Additional information related to the state change. For example, an agent may use this to signal its perceived
        reward, or some important training/execution parameters.

        :rtype: Dict[str, Any]
        """
