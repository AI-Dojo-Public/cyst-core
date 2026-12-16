from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from deprecated.sphinx import versionadded, versionchanged
from typing import Any, Dict, List, Mapping, Optional, Type, Union

from netaddr import IPAddress

from cyst.api.environment.message import Message, MessageType, Status, Timeout, Signal, ComponentState
from cyst.api.logic.action import Action
from cyst.api.network.session import Session, SessionKind
from cyst.api.host.service import Service
from cyst.api.logic.metadata import Depth, Metadata, T
from cyst.api.network.node import Node
from cyst.api.utils.duration import Duration, secs


class PlatformMetadata(Metadata):
    """
    The platform's view of message metadata: full read and write access to extensions of both visibilities. Platforms
    get it from :func:`PlatformInterface.create_metadata`. Other code can reach it with :func:`cast_from`, which is a
    deliberate step outside the API meant for agents and models, akin to casting messages to their implementation.

    Platforms set values, but they cannot change which extensions a message carries. That is decided by the core.
    """

    @abstractmethod
    def get_any(self, extension: Union[str, Type[T]]) -> Optional[T]:
        """
        Gets the value of an extension of any visibility.

        :param extension: The name or the schema type of the extension.
        :type extension: Union[str, Type[T]]

        :return: The value, or None if it has not been set or the extension is not enabled. It is the stored object
            itself, not a copy: the platform may change it in place.
        """

    @abstractmethod
    def set_any(self, extension: Union[str, Type[T]], value: Optional[T]) -> None:
        """
        Sets the value of an extension of any visibility. A copy of the value is stored, so changing the object
        afterwards does not affect the metadata. Setting None removes the value. If the extension is not enabled in the
        current run, nothing happens.

        :param extension: The name or the schema type of the extension.
        :type extension: Union[str, Type[T]]

        :param value: The new value. It must be an instance of the extension's schema type.
        :type value: Optional[T]

        :raises TypeError: If the value does not match the schema of an enabled extension.
        """

    @abstractmethod
    def values(self) -> Mapping[str, Any]:
        """
        Gets all values that have been set.

        :return: The values of both visibilities, keyed by the extension's name.
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def name_of(self, extension: Union[str, Type[T]]) -> Optional[str]:
        """
        The name of an extension given by its name or its schema type.

        :param extension: The name or the schema type of the extension.
        :type extension: Union[str, Type[T]]

        :return: The name, or None if the extension is not enabled.
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def depth_of(self, extension: Union[str, Type[T]]) -> Optional[Depth]:
        """
        The depth from which an observable extension can be seen, e.g., for a platform giving a traffic processor what
        it sees (see :class:`cyst.api.network.traffic.ProcessedMessage`).

        :param extension: The name or the schema type of the extension.
        :type extension: Union[str, Type[T]]

        :return: The depth, or None if the extension is hidden or not enabled.
        """

    @abstractmethod
    def seal(self) -> None:
        """
        Seals the metadata: :func:`cyst.api.logic.metadata.Metadata.set` fails from now on. The core seals the metadata
        of a message when it sends it, after the metadata providers. A platform seals the metadata of messages it sends
        itself, e.g., responses it creates. Sealing sealed metadata does nothing. The functions of this interface are not
        affected.

        :return: None
        """

    @abstractmethod
    def set_observable(self, extension: Union[str, Type[T]], value: Optional[T]) -> None:
        """
        Sets the value of an extension on behalf of a component on the message's path, e.g., a traffic processor (see
        :func:`cyst.api.network.traffic.TrafficControl.set_metadata`). Only observable extensions outside the `cyst:`
        namespace can be set, sealed or not. Otherwise, it works like :func:`set_any`.

        :param extension: The name or the schema type of the extension.
        :type extension: Union[str, Type[T]]

        :param value: The new value. It must be an instance of the extension's schema type.
        :type value: Optional[T]

        :raises RuntimeError: If the extension is hidden or in the `cyst:` namespace.
        :raises TypeError: If the value does not match the schema of an enabled extension.
        """

    @staticmethod
    def cast_from(o: Metadata) -> 'PlatformMetadata':
        if isinstance(o, PlatformMetadata):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Metadata interface")


@versionadded(version="0.7.0")
@dataclass(frozen=True)
class Sender:
    """
    The service that sent a request: its ID, and where it is, i.e., its node's ID and its name on the node.

    :param service_id: The ID of the service, as actors are known to the environment, e.g., in the action limits.
    :type service_id: str

    :param node_id: The ID of the service's node.
    :type node_id: str

    :param service_name: The name of the service on its node.
    :type service_name: str
    """
    service_id: str
    node_id: str
    service_name: str


@versionadded(version="0.7.0")
@dataclass
class Envelope:
    """
    What the environment knows about a network message beyond its own layers, for the core and the platform only.
    It travels with the message; a response gets a copy of its request's envelope.

    :param sender: The service that sent the request, or for a response, the service it goes back to. The core sets
        it when a service sends a request; a platform uses it to find its own counterpart of the service, e.g., an
        emulated agent. None for messages no service sent, e.g., replies from the path.
    :type sender: Optional[Sender]

    :param platform_data: The platform's own data about the message, e.g., an emulation platform's handle of the
        emulated action, or what the simulation platform reports to the data store about each hop. The platform finds
        what it put here on the request's response.
    :type platform_data: Dict[str, Any]
    """
    sender: Optional[Sender] = None
    platform_data: Dict[str, Any] = field(default_factory=dict)


@versionadded(version="0.7.0")
class MessageRecord(ABC):
    """
    Everything about a request or a response, as the core and the platform keep it: its layers, where it truly came
    from, and its envelope. A platform implements it with its own messages. It is no view: the core makes views of it
    for services, behavioral models and metadata providers (see :class:`cyst.api.environment.message.Request`), and the
    platform for traffic processors (see :class:`cyst.api.network.traffic.ProcessedMessage`). The fields its type
    doesn't have are None.
    """

    @property
    @abstractmethod
    def id(self) -> int:
        """
        The ID of the message; a request and its response share it.

        :return: The ID.
        """

    @property
    @abstractmethod
    def type(self) -> MessageType:
        """
        REQUEST or RESPONSE.

        :return: The type.
        """

    @property
    @abstractmethod
    def src_ip(self) -> Optional[IPAddress]:
        """
        The source the message claims, None until it is sent.

        :return: The address.
        """

    @property
    @abstractmethod
    def src_service(self) -> str:
        """
        The service the message claims to come from.

        :return: The name.
        """

    @property
    @abstractmethod
    def dst_ip(self) -> IPAddress:
        """
        The destination address.

        :return: The address.
        """

    @property
    @abstractmethod
    def dst_service(self) -> str:
        """
        The destination service.

        :return: The name.
        """

    @property
    @abstractmethod
    def origin_ip(self) -> Optional[IPAddress]:
        """
        The address the message truly left from, None until it is sent.

        :return: The address.
        """

    @property
    @abstractmethod
    def origin_service(self) -> str:
        """
        The service the message truly came from, empty for messages no service sent.

        :return: The name.
        """

    @property
    @abstractmethod
    def session(self) -> Optional[Session]:
        """
        The session the message travels in.

        :return: The session.
        """

    @property
    @abstractmethod
    def metadata(self) -> Metadata:
        """
        The metadata.

        :return: The metadata.
        """

    @property
    @abstractmethod
    def action(self) -> Action:
        """
        The action of the request, or of the request a response answers.

        :return: The action.
        """

    @property
    @abstractmethod
    def presented_tokens(self) -> Optional[List[str]]:
        """
        The tokens a request presents; None for a response.

        :return: The tokens.
        """

    @property
    @abstractmethod
    def status(self) -> Optional[Status]:
        """
        The status of a response; None for a request.

        :return: The status.
        """

    @property
    @abstractmethod
    def content(self) -> Optional[Any]:
        """
        The content of a response; None for a request.

        :return: The content.
        """

    @property
    @abstractmethod
    def issued_tokens(self) -> Optional[List[str]]:
        """
        The tokens a response issues; None for a request.

        :return: The tokens.
        """

    @property
    @abstractmethod
    def envelope(self) -> Envelope:
        """
        The message's envelope.

        :return: The envelope.
        """

    @staticmethod
    def cast_from(o: Any) -> 'MessageRecord':
        if isinstance(o, MessageRecord):
            return o
        else:
            raise ValueError("Malformed underlying object passed as a MessageRecord")


@versionadded(version="0.7.0")
class PlatformMessaging(ABC):
    """
    The messaging of a platform, in records: the core creates, sends and answers messages through it, and gives the
    parties views of them (see :class:`cyst.api.environment.messaging.EnvironmentMessaging`, which works in views).
    """

    @abstractmethod
    def send_message(self, message: Union[MessageRecord, Timeout], delay: Duration = secs(0)) -> None:
        """
        Sends a message, or schedules a timeout.

        :param message: The message.
        :type message: Union[MessageRecord, Timeout]

        :param delay: How long after now it is sent.
        :type delay: Duration

        :return: None
        """

    @abstractmethod
    def create_request(self, dst_ip: Union[str, IPAddress], dst_service: str = "", action: Optional[Action] = None,
                       session: Optional[Session] = None, presented_tokens: Optional[List[str]] = None,
                       original_request: Optional[MessageRecord] = None) -> MessageRecord:
        """
        Creates a request, as :func:`cyst.api.environment.messaging.EnvironmentMessaging.create_request`.

        :return: The request.
        """

    @abstractmethod
    def create_response(self, request: MessageRecord, status: Status, content: Optional[Any] = None,
                        session: Optional[Session] = None, issued_tokens: Optional[List[str]] = None,
                        original_response: Optional[MessageRecord] = None) -> MessageRecord:
        """
        Creates a response, as :func:`cyst.api.environment.messaging.EnvironmentMessaging.create_response`.

        :return: The response.
        """

    @abstractmethod
    def create_signal(self, signal_origin: str, state: ComponentState, effect_origin: str,
                      effect_message: Optional[int] = None, effect_description: str = "",
                      effect_parameters: Optional[Dict[str, Any]] = None) -> Signal:
        """
        Creates a signal, as :func:`cyst.api.environment.messaging.EnvironmentMessaging.create_signal`.

        :return: The signal.
        """

    @abstractmethod
    def open_session(self, request: MessageRecord, reverse_direction: bool = False,
                     kind: SessionKind = SessionKind.PROXY) -> Session:
        """
        Opens a session, as :func:`cyst.api.environment.messaging.EnvironmentMessaging.open_session`.

        :return: The session.
        """

    @abstractmethod
    def close_session(self, session: Session) -> None:
        """
        Closes a session, as :func:`cyst.api.environment.messaging.EnvironmentMessaging.close_session`.

        :return: None
        """


class PlatformInterface(ABC):
    """
    An interface that enables platforms to communicate with the core to elicit effects.
    """

    @versionchanged(version="0.7.0", reason="The delay is a Duration, and it returns None. Takes a record, a timeout "
                                            "or a signal.")
    @abstractmethod
    def execute_task(self, task: Union[MessageRecord, Timeout, Signal], service: Optional[Service] = None,
                     node: Optional[Node] = None, delay: Duration = secs(0)) -> None:
        """
        Instruct the core to execute included action with the appropriate behavioral model. The function signature
        follows the signature of :func:`cyst.api.logic.behavioral_model.action_effect`.

        :param task: The message: a request or a response as the platform keeps it, or a timeout or a signal for an
            active service. Requests go to the behavioral model of their action, the rest to the service.
        :type task: Union[MessageRecord, Timeout, Signal]

        :param service: A service on which the action should be executed. The platform is free to ignore this parameter
            if its associated behavioral model does not require it.
        :type service: Optional[Service]

        :param node: A node on which the action should be executed. The platform is free to ignore this parameter
            if its associated behavioral model does not require it.
        :type node: Optional[Node]

        :param delay: A delay before the execution of the action.
        :type delay: Duration

        :return: None
        """

    @versionchanged(version="0.7.0", reason="Added the delay parameter, and it returns None. Takes a record.")
    @abstractmethod
    def process_response(self, response: MessageRecord, delay: Duration = secs(0)) -> None:
        """
        Sends a response that a behavioral model produced.

        :param response: The response to send.
        :type response: MessageRecord

        :param delay: A delay before the response is sent.
        :type delay: Duration

        :return: None
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def record_of(self, message: Union[Message, MessageRecord]) -> MessageRecord:
        """
        The record behind a view of a message a party handed in, e.g., to a function of the configuration. A record is
        returned as it is.

        :param message: The view, or the record.
        :type message: Union[Message, MessageRecord]

        :return: The record. Raises ValueError for anything that is neither a view of a request or a response nor a
            record.
        """

    @abstractmethod
    def create_metadata(self, parent: Optional[MessageRecord] = None,
                        message_type: Optional[MessageType] = None) -> PlatformMetadata:
        """
        Creates the metadata for a new network message. Every request and response must carry metadata created by this
        function, because the core decides which extensions a message carries. Timeouts and signals carry none.

        :param parent: The message the new one is a child of: the request for a response, the original request for
            a request created in reaction to it. The new metadata then inherit from the parent's, according to each
            extension's inheritance for `message_type`.
        :type parent: Optional[Message]

        :param message_type: The type of the new message. It selects the inheritance rule, so it must be provided when
            `parent` is. Without a parent, it has no effect.
        :type message_type: Optional[MessageType]

        :return: The metadata, with full access for the platform.

        :raises ValueError: If `parent` is provided without `message_type`.
        """
