from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from deprecated.sphinx import versionadded, versionchanged
from typing import Any, Dict, Mapping, Optional, Type, Union

from cyst.api.environment.message import Request, Response, Message, MessageType, NetworkMessage
from cyst.api.host.service import Service
from cyst.api.logic.metadata import Metadata, T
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
class PlatformMessage(NetworkMessage, ABC):
    """
    A network message as the core and the platform see it: with its envelope. Services and traffic processors don't.
    """

    @property
    @abstractmethod
    def envelope(self) -> Envelope:
        """
        The message's envelope.

        :return: The envelope.
        """

    @staticmethod
    def cast_from(o: Message) -> 'PlatformMessage':
        if isinstance(o, PlatformMessage):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Message interface")


class PlatformInterface(ABC):
    """
    An interface that enables platforms to communicate with the core to elicit effects.
    """

    @versionchanged(version="0.7.0", reason="The delay is a Duration, and it returns None.")
    @abstractmethod
    def execute_task(self, task: Message, service: Optional[Service] = None, node: Optional[Node] = None,
                     delay: Duration = secs(0)) -> None:
        """
        Instruct the core to execute included action with the appropriate behavioral model. The function signature
        follows the signature of :func:`cyst.api.logic.behavioral_model.action_effect`.

        :param task: The message containing the action. In virtually all cases this will be messages of type
            :class:`MessageType.REQUEST`, however, there is nothing preventing a platform to call behavioral models
            for actions on responses.
        :type task: Message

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

    @versionchanged(version="0.7.0", reason="Added the delay parameter, and it returns None.")
    @abstractmethod
    def process_response(self, response: Response, delay: Duration = secs(0)) -> None:
        """
        Sends a response that a behavioral model produced.

        :param response: The response to send.
        :type response: Response

        :param delay: A delay before the response is sent.
        :type delay: Duration

        :return: None
        """

    @abstractmethod
    def create_metadata(self, parent: Optional[Message] = None,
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
