from abc import ABC, abstractmethod
from dataclasses import dataclass
from deprecated.sphinx import versionadded, versionchanged
from enum import Enum, auto
from typing import Any, ClassVar, FrozenSet, List, Optional, Tuple, Type, Union

from netaddr import IPAddress, IPNetwork

from cyst.api.environment.message import Message, MessageType
from cyst.api.host.service import ActiveService
from cyst.api.logic.metadata import Depth, Metadata, T
from cyst.api.logic.sealing import Seal
from cyst.api.network.session import SessionKind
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


@versionchanged(version="0.7.0", reason="Added TUNNEL, FORWARD and KEYS.")
class TrafficOperation(Enum):
    """
    Operations on traffic that a traffic processor can use through :class:`TrafficControl`. A processor declares the
    ones it uses in :attr:`TrafficProcessor.operations`.

    Possible values:
        :REWRITE: Changing the addressing of a message, see :func:`TrafficControl.rewrite`.
        :METADATA: Setting observable metadata of a message, see :func:`TrafficControl.set_metadata`.
        :TUNNEL: Putting a message into a tunnel, see :func:`TrafficControl.enter_tunnel`.
        :KEYS: Using keys the processor has the content of, see :func:`TrafficControl.use_key`.
        :FORWARD: Forwarding a message passing through the node, see :func:`TrafficControl.forward`. Only a
            :class:`ForwardingProcessor` can declare it. A node with a processor that forwards is a router: it is the
            gateway of the nodes connected to it.
    """
    REWRITE = auto()
    METADATA = auto()
    TUNNEL = auto()
    FORWARD = auto()
    KEYS = auto()


@versionadded(version="0.7.0")
@dataclass(frozen=True)
class TrafficPort:
    """
    A port of the traffic processor's node, as the processor sees it.

    :param index: The index of the port on the node, as :func:`TrafficControl.forward` takes it.
    :type index: int

    :param ip: The address of the port, if it has one.
    :type ip: Optional[IPAddress]

    :param net: The network of the port, if it has one.
    :type net: Optional[IPNetwork]

    :param linked: Whether the port is linked to another node.
    :type linked: bool

    :param neighbour: The address of the node at the other end of the port's link, if it is linked and the link has an
        address at that end. A link between routers needn't have one.
    :type neighbour: Optional[IPAddress]
    """
    index: int
    ip: Optional[IPAddress]
    net: Optional[IPNetwork]
    linked: bool
    neighbour: Optional[IPAddress]


@versionadded(version="0.7.0")
@dataclass(frozen=True)
class Channel:
    """
    The channel a message travels in where a traffic processor sees it: a session's tunnel. Its addresses are the
    message's addresses at that point: on the path of a tunnel, what is on the wire are the tunnel's addresses, as the
    encapsulating packet's. The message inside is visible again where the tunnel ends.

    :param kind: The kind of the session that is the tunnel.
    :type kind: SessionKind

    :param seal: The tunnel's protection, if it is protected, e.g., an SSH or a VPN session; None in the clear.
    :type seal: Optional[Seal]
    """
    kind: SessionKind
    seal: Optional[Seal] = None


@versionadded(version="0.7.0")
class ProcessedMessage(ABC):
    """
    A request or a response as a traffic processor sees it: down to the processor's depth (see
    :attr:`TrafficProcessor.depth`), as it is on the wire at the processor's node. Never its action, its status or its
    content, which only its ends know; what can be seen of them on the way is in its metadata, as observables. The
    fields deeper than the processor's depth are None.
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
    def src_ip(self) -> IPAddress:
        """
        The source address, as it is on the wire here.

        :return: The address.
        """

    @property
    @abstractmethod
    def dst_ip(self) -> IPAddress:
        """
        The destination address, as it is on the wire here.

        :return: The address.
        """

    @property
    @abstractmethod
    def ttl(self) -> int:
        """
        The time-to-live.

        :return: The TTL.
        """

    @property
    @abstractmethod
    def channel(self) -> Optional[Channel]:
        """
        The channel the message travels in here, e.g., a session's tunnel; None if it travels in none.

        :return: The channel.
        """

    @property
    @abstractmethod
    def seal(self) -> Optional[Seal]:
        """
        The protection the processor can't open, if any: of a protected session the message travels in, the
        outermost; opening it doesn't open the sessions inside it. Then the application's layers (the tokens and the
        APPLICATION observables) are None, as on the wire; the addresses and the services stay. None if the processor
        sees everything down to its depth.

        :return: The seal.
        """

    @property
    @abstractmethod
    def metadata(self) -> Metadata:
        """
        The observables of the message down to the processor's depth: the extensions whose depth is at most the
        processor's (see :class:`cyst.api.logic.metadata.MetadataExtensionDescription`).

        :return: The metadata.
        """

    @property
    @abstractmethod
    def src_service(self) -> Optional[str]:
        """
        The source service, from TRANSPORT depth; None below it.

        :return: The name.
        """

    @property
    @abstractmethod
    def dst_service(self) -> Optional[str]:
        """
        The destination service, from TRANSPORT depth; None below it.

        :return: The name.
        """

    @property
    @abstractmethod
    def presented_tokens(self) -> Optional[List[str]]:
        """
        The tokens a request presents, by their content, at APPLICATION depth; None below it and for a response. A
        processor that sees them can copy them, as a sniffer or a proxy in the middle does.

        :return: The tokens.
        """

    @property
    @abstractmethod
    def issued_tokens(self) -> Optional[List[str]]:
        """
        The tokens a response issues, by their content, at APPLICATION depth; None below it and for a request.

        :return: The tokens.
        """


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

    @versionadded(version="0.7.0")
    @property
    @abstractmethod
    def ingress(self) -> Optional[int]:
        """
        The index of the port the message arrived on.

        :return: The index, or None if the message is leaving the node it was sent from.
        """

    @versionadded(version="0.7.0")
    @property
    @abstractmethod
    def ports(self) -> List[TrafficPort]:
        """
        The ports of the processor's node.

        :return: The ports, in the order of their indices, which needn't be consecutive.
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def forward(self, port: Optional[int] = None, via: Optional[IPAddress] = None) -> None:
        """
        Forwards the message, which is passing through the node: once the node's processors are done with it, it
        leaves the node by the port, and its TTL decreases. If several processors forward it, the last one decides.

        On the port's link, the message goes to the node with the destination address, or with the `via` address if
        given (the next router). With a switch on the link, the node can be anywhere in the switched segment behind the
        port. Without `via`, a message for a destination outside the port's network goes to the segment's only other
        router.

        A message with a way of its own follows it, whatever the port: a response goes back its request's way, and a
        message in a session or a tunnel follows its path. A request without a way of its own needs a port.

        If the message can't be forwarded, its sender gets a failure from the node, as from a router: its TTL expired,
        it has no port to leave by (the network address isn't routable), or the node it should go to isn't on the port's
        link (the host is unreachable). A message that isn't forwarded doesn't pass the node.

        Requires :attr:`TrafficOperation.FORWARD`.

        :param port: The index of the port to leave by, see :attr:`ports`.
        :type port: Optional[int]

        :param via: The address of the next router on the port's link, if the destination isn't there.
        :type via: Optional[IPAddress]

        :raises RuntimeError: If the message isn't passing through the node, or the node has no such port.

        :return: None
        """

    @abstractmethod
    def rewrite(self, src_ip: Optional[IPAddress] = None, src_service: Optional[str] = None,
                dst_ip: Optional[IPAddress] = None, dst_service: Optional[str] = None) -> None:
        """
        Changes the addressing of the message at the current hop, e.g., to translate addresses like a NAT or a load
        balancer does. The actor, the action and the ID of the message don't change. A message rewritten so that it
        isn't addressed to the node anymore is routed on from the node.

        Requires :attr:`TrafficOperation.REWRITE`, and for the services, TRANSPORT depth.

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

        Requires :attr:`TrafficOperation.METADATA`, the extension among the processor's
        :attr:`TrafficProcessor.provides`, and a depth at least the extension's.

        :param extension: The name or the schema type of the extension.
        :type extension: Union[str, Type[T]]

        :param value: The new value, an instance of the extension's schema type.
        :type value: Optional[T]

        :raises RuntimeError: If the extension is hidden or in the `cyst:` namespace, isn't among the processor's
            `provides`, or is deeper than the processor sees.
        :raises TypeError: If the value does not match the schema of the extension.
        """

    @versionadded(version="0.7.0")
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

    @versionadded(version="0.7.0")
    @abstractmethod
    def use_key(self, content: str) -> None:
        """
        Uses a key the processor has the content of, e.g., one it read from a stolen key file: from now on, the
        processor opens what is sealed with it (see :attr:`ProcessedMessage.seal`), for the rest of the run. Keys of
        the identity the processor runs as it holds anyway, e.g., a proxy terminating TLS for its own service. A key
        that exists only while its exchange lasts (forward secrecy) can't be had this way.

        Requires :attr:`TrafficOperation.KEYS`.

        :param content: The key's content.
        :type content: str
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

    #: How deep into messages the processor sees (see :class:`ProcessedMessage`): a router the addresses, an L4 load
    #: balancer also the services, a proxy terminating the application's protocol also its observables and tokens.
    depth: ClassVar[Depth] = Depth.NETWORK

    #: The metadata extensions the processor reads, by name. A run configured with the processor fails unless each of
    #: them is enabled and someone can set it: a metadata provider that declares it, or a traffic processor that does.
    requires: ClassVar[FrozenSet[str]] = frozenset()

    #: The metadata extensions the processor sets, by name (see :func:`TrafficControl.set_metadata`).
    provides: ClassVar[FrozenSet[str]] = frozenset()

    @versionchanged(version="0.7.0", reason="Returns a Duration. Gets a ProcessedMessage.")
    @abstractmethod
    async def process_traffic(self, message: ProcessedMessage, control: TrafficControl) -> Tuple[bool, Duration]:
        """
        Processes a message at the processor's node. Messages addressed to the processor itself still go to
        :func:`ActiveService.process_message`.

        :param message: The message to process, as the processor sees it at its depth.
        :type message: ProcessedMessage

        :param control: The tools to act on the message, valid only during this call.
        :type control: TrafficControl

        :return: Whether the message continues, and how long the processing took. A message that doesn't continue is
            dropped.
        """


@versionadded(version="0.7.0")
@dataclass(frozen=True)
class NextHop:
    """
    Where a forwarding processor sends a message: by a port, to the destination, or to the next router if given.

    :param port: The index of the port, see :attr:`TrafficControl.ports`.
    :type port: int

    :param via: The address of the next router on the port's link, if the message doesn't go to its destination there.
    :type via: Optional[IPAddress]
    """
    port: int
    via: Optional[IPAddress] = None


@versionadded(version="0.7.0")
class ForwardingProcessor(TrafficProcessor):
    """
    A traffic processor that forwards the traffic passing through its node, like a router or an SDN switch does. It
    forwards a message by :func:`TrafficControl.forward`, by a port it chooses.

    Besides forwarding at run time, it tells where it would send a message for a destination (:func:`route`), as the
    platform needs to know it to build the paths of sessions.
    """

    operations: ClassVar[FrozenSet[TrafficOperation]] = frozenset({TrafficOperation.FORWARD})

    @abstractmethod
    def route(self, dst: IPAddress, ports: List[TrafficPort]) -> Optional[NextHop]:
        """
        The port a request for the destination would leave the processor's node by, as far as the processor can tell
        from the destination alone. A processor that forwards by more than the destination (e.g., by the service or
        the port the message arrived on) answers for a request it knows nothing else about.

        :param dst: The destination address.
        :type dst: IPAddress

        :param ports: The ports of the processor's node.
        :type ports: List[TrafficPort]

        :return: Where the request would go, or None if the processor doesn't forward to the destination.
        """
