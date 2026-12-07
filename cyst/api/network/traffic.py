from abc import ABC, abstractmethod
from enum import Enum, auto
from typing import Any, ClassVar, FrozenSet, List, Optional, Tuple, Type, Union

from netaddr import IPAddress

from cyst.api.environment.message import Message
from cyst.api.host.service import ActiveService
from cyst.api.logic.metadata import T
from cyst.api.utils.duration import Duration


class TrafficPoint(Enum):
    """
    Where a message is, relative to the node of the traffic processor that is processing it.

    Possible values:
        :OUTGOING: The message is leaving the node it was sent from.
        :INCOMING: The message has arrived at the node it is addressed to, before it is delivered to a service.
        :FORWARDED: The message is passing through the node.
    """
    OUTGOING = auto()
    INCOMING = auto()
    FORWARDED = auto()


class TrafficOperation(Enum):
    """
    Operations on traffic that a traffic processor can use through :class:`TrafficControl`. A processor declares the
    ones it uses in :attr:`TrafficProcessor.operations`.

    Possible values:
        :REWRITE: Changing the addressing of a message, see :func:`TrafficControl.rewrite`.
        :METADATA: Setting observable metadata of a message, see :func:`TrafficControl.set_metadata`.
        :TUNNEL: Putting a message into a tunnel, see :func:`TrafficControl.enter_tunnel`.
    """
    REWRITE = auto()
    METADATA = auto()
    TUNNEL = auto()


class TrafficControl(ABC):
    """
    The tools a traffic processor gets for one message, see :func:`TrafficProcessor.process_traffic`. The control is
    valid only during the call it was given to.
    """

    @property
    @abstractmethod
    def point(self) -> TrafficPoint:
        """
        Where the message is, relative to the processor's node.
        """

    @abstractmethod
    def rewrite(self, src_ip: Optional[IPAddress] = None, src_service: Optional[str] = None,
                dst_ip: Optional[IPAddress] = None, dst_service: Optional[str] = None) -> None:
        """
        Changes the addressing of the message at the current hop, e.g., to translate addresses like a NAT or a load
        balancer does. The actor, the action and the ID of the message don't change. A message rewritten so that it
        isn't addressed to the node anymore is routed on from the node.

        Requires :attr:`TrafficOperation.REWRITE`.

        :param src_ip: The new source address. Unchanged if not provided.
        :type src_ip: Optional[IPAddress]

        :param src_service: The new source service. Unchanged if not provided.
        :type src_service: Optional[str]

        :param dst_ip: The new destination address. Unchanged if not provided.
        :type dst_ip: Optional[IPAddress]

        :param dst_service: The new destination service. Unchanged if not provided.
        :type dst_service: Optional[str]
        """

    @abstractmethod
    def set_metadata(self, extension: Union[str, Type[T]], value: Optional[T]) -> None:
        """
        Sets the value of an observable metadata extension of the message, e.g., to add a header like a proxy does. The
        value is seen from the current hop on, by the processors after this one and at the destination. A response has
        metadata of its own.

        The metadata of a message are sealed once it is sent, so this is the only way for a processor to change them.
        Hidden extensions can't be set, and neither can the ones in the `cyst:` namespace, which the platform keeps.

        Like :func:`cyst.api.logic.metadata.Metadata.set`, it replaces the whole value with a copy of the given one, and
        setting None removes the value. To change a part of a value, get it from the message's metadata, change a copy,
        and set it. If the extension is not enabled in the current run, nothing happens.

        Requires :attr:`TrafficOperation.METADATA`.

        :param extension: The name or the schema type of the extension.
        :type extension: Union[str, Type[T]]

        :param value: The new value, an instance of the extension's schema type.
        :type value: Optional[T]

        :raises RuntimeError: If the extension is hidden or in the `cyst:` namespace.
        :raises TypeError: If the value does not match the schema of the extension.
        """

    @abstractmethod
    def enter_tunnel(self, session_id: str) -> bool:
        """
        Puts the message, which is passing through the node, into a tunnel that starts at the node, as a gateway of a
        site-to-site VPN or an overlay network does with the traffic it routes. The tunnel is a session from this node
        to another gateway: from now on, the message carries the session's addressing until the session's end, where
        it leaves the tunnel as at the end of any session (see :class:`cyst.api.network.session.SessionKind`). Its
        response comes back through the same tunnel.

        A message that isn't in a session of its own then follows the tunnel's path. A message in its own session keeps
        the session's path, and can enter the tunnel only if that path passes the tunnel's end.

        Requires :attr:`TrafficOperation.TUNNEL`.

        :param session_id: The ID of the session that is the tunnel.
        :type session_id: str

        :raises RuntimeError: If there is no such session, if it doesn't start at the processor's node, or if the
            message isn't passing through the node.

        :return: Whether the message entered the tunnel. It doesn't if it is in a session of its own whose path doesn't
            pass the tunnel's end.
        """

    @abstractmethod
    def track(self, category: str, entry: Any, metadata: Optional[List[str]] = None) -> None:
        """
        Tracks an entry linked to the message, like :func:`cyst.api.environment.stores.Tracking.track` does. Traffic
        processors can only write tracked entries, not read them.

        :param category: The category of the entry, namespaced, e.g., "fr:evidence".
        :type category: str

        :param entry: The entry to track.
        :type entry: Any

        :param metadata: Names of metadata extensions whose values are copied from the message, hidden ones included.
        :type metadata: Optional[List[str]]
        """


class TrafficProcessor(ActiveService):
    """
    An active service that processes traffic on its node, when it is configured as one of the node's traffic
    processors. The traffic processors of a node are called in the order of their configuration, once for each
    message at the node, whether it is leaving, arriving, or passing through.
    """

    #: The operations the processor uses. :class:`TrafficControl` refuses the others, and a platform can refuse a
    #: processor whose operations it can't provide.
    operations: ClassVar[FrozenSet[TrafficOperation]] = frozenset()

    @abstractmethod
    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        """
        Processes a message at the processor's node. Messages addressed to the processor itself still go to
        :func:`ActiveService.process_message`.

        :param message: The message to process.
        :type message: Message

        :param control: The tools to act on the message, valid only during this call.
        :type control: TrafficControl

        :return: Whether the message continues, and how long the processing took. A message that doesn't continue is
            dropped.
        """
