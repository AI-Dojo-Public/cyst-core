from __future__ import annotations

from typing import TYPE_CHECKING, Any, Callable, List, NamedTuple, Optional, Type, Union

from netaddr import IPAddress

from cyst.api.environment.message import MessageType
from cyst.api.environment.platform_interface import PlatformMetadata
from cyst.api.environment.stores import Tracking
from cyst.api.logic.metadata import Depth, ExtensionInfo, Metadata, T, Visibility
from cyst.api.logic.sealing import Seal
from cyst.api.network.traffic import Channel, ProcessedMessage, TrafficControl, TrafficOperation, TrafficPoint, \
    TrafficPort, TrafficProcessor
from cyst.api.utils.duration import Duration, secs

from cyst.platform.environment.message import MessageImpl
from cyst.platform.logic.identity import IdentityImpl
from cyst.platform.environment.replies import drop
from cyst.platform.network.node import NodeImpl

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform


def depth_of(processor: TrafficProcessor) -> Depth:
    return getattr(processor, "depth", Depth.NETWORK)


class ProcessorMetadata(Metadata):
    """The metadata of a message as a traffic processor sees them: the observable extensions down to its depth."""

    def __init__(self, metadata: PlatformMetadata, depth: Depth):
        self._metadata = metadata
        self._depth = depth

    def _visible(self, extension: Union[str, Type[T]]) -> bool:
        depth = self._metadata.depth_of(extension)
        return depth is not None and depth <= self._depth

    def extensions(self) -> List[ExtensionInfo]:
        return [e for e in self._metadata.extensions()
                if e.visibility == Visibility.OBSERVABLE and e.depth <= self._depth]

    def has(self, extension: Union[str, Type[T]]) -> bool:
        return self._visible(extension)

    def get(self, extension: Union[str, Type[T]]) -> Optional[T]:
        return self._metadata.get(extension) if self._visible(extension) else None

    def set(self, extension: Union[str, Type[T]], value: Optional[T]) -> None:
        # Sealed: a processor sets metadata through TrafficControl.set_metadata
        self._metadata.set(extension, value)


def unopened(platform: CYSTPlatform, message: MessageImpl, processor: TrafficProcessor) -> Optional[Seal]:
    """The protection a processor can't open at its node, the outermost of the protected sessions whose tunnels the
    message is in there, nested as an onion: opening an outer layer doesn't open the ones inside it. A processor opens
    a seal if it holds the key by the identity it runs as, e.g., as the owner of the service the session ends at, or
    used the key's content."""
    service = platform._service_object_of.get(processor)
    identity = IdentityImpl.cast_from(service.owner) if service is not None else None
    tunnels = message.transit.tunnel_sessions if message.transit else []
    for seal in (tunnel.seal for tunnel in tunnels):
        if seal is not None and not platform._keys.opens(seal, processor, identity):
            return seal
    return None


class ProcessedMessageImpl(ProcessedMessage):
    """A message as a traffic processor sees it, down to its depth, as it is on the wire at the processor's node."""

    def __init__(self, message: MessageImpl, depth: Depth, unopened: Callable[[], Optional[Seal]] = lambda: None):
        self._message = message
        self._full_depth = depth
        # Asked when the view is read, so that a key the processor uses during its call opens this message too
        self._unopened = unopened

    @property
    def _depth(self) -> Depth:
        # What is sealed can't be seen below the services, as on the wire
        return min(self._full_depth, Depth.TRANSPORT) if self._unopened() is not None else self._full_depth

    @property
    def record(self) -> MessageImpl:
        """The platform's record of the message, for the platform."""
        return self._message

    @property
    def id(self) -> int:
        return self._message.id

    @property
    def type(self) -> MessageType:
        return self._message.type

    @property
    def src_ip(self) -> IPAddress:
        return self._message.src_ip

    @property
    def dst_ip(self) -> IPAddress:
        return self._message.dst_ip

    @property
    def ttl(self) -> int:
        return self._message.ttl

    @property
    def channel(self) -> Optional[Channel]:
        transit = self._message.transit
        tunnel = transit.tunnel_session if transit else None
        return Channel(transit.tunnel_kind, tunnel.seal if tunnel else None) if transit and transit.in_tunnel else None

    @property
    def seal(self) -> Optional[Seal]:
        return self._unopened()

    @property
    def metadata(self) -> Metadata:
        return ProcessorMetadata(PlatformMetadata.cast_from(self._message.metadata), self._depth)

    @property
    def src_service(self) -> Optional[str]:
        return self._message.src_service if self._depth >= Depth.TRANSPORT else None

    @property
    def dst_service(self) -> Optional[str]:
        return self._message.dst_service if self._depth >= Depth.TRANSPORT else None

    @property
    def presented_tokens(self) -> Optional[List[str]]:
        return self._message.presented_tokens if self._depth >= Depth.APPLICATION else None

    @property
    def issued_tokens(self) -> Optional[List[str]]:
        return self._message.issued_tokens if self._depth >= Depth.APPLICATION else None

    def __str__(self) -> str:
        return f"ProcessedMessage: [ID: {self.id}, Type: {self.type.name}, Source: {self.src_ip}, " \
               f"Target: {self.dst_ip}, Channel: {self.channel}]"


class TrafficControlImpl(TrafficControl):

    def __init__(self, platform: CYSTPlatform, node: NodeImpl, message: MessageImpl, point: TrafficPoint,
                 processor: TrafficProcessor):
        self._platform = platform
        self._node = node
        self._message = message
        self._point = point
        self._processor = processor
        self._tracking = platform._infrastructure.tracking
        self._valid = True
        self.rewritten = False
        # Whether the processor forwarded the message, by which port, and to which next router there
        self.forwarded = False
        self.forward_port: Optional[int] = None
        self.forward_via: Optional[IPAddress] = None

    @property
    def message(self) -> MessageImpl:
        """The platform's record of the message, for the platform's own processors."""
        return self._message

    @staticmethod
    def cast_from(o: TrafficControl) -> 'TrafficControlImpl':
        if isinstance(o, TrafficControlImpl):
            return o
        raise ValueError("Malformed underlying object passed with the TrafficControl interface")

    @property
    def point(self) -> TrafficPoint:
        self._check()
        return self._point

    @property
    def ingress(self) -> Optional[int]:
        self._check()
        return None if self._point == TrafficPoint.OUTGOING else self._message.transit.current.port

    @property
    def ports(self) -> List[TrafficPort]:
        self._check()
        return self._platform._network.traffic_ports(self._node)

    def forward(self, port: Optional[int] = None, via: Optional[IPAddress] = None) -> None:
        self._check(TrafficOperation.FORWARD, "forward")
        processor = type(self._processor).__name__
        if self._point != TrafficPoint.FORWARDED:
            raise RuntimeError(f"The traffic processor {processor} tried to forward a message that isn't passing "
                               f"through its node {self._node.id}.")
        if port is not None and not self._node.port(port):
            raise RuntimeError(f"The traffic processor {processor} tried to forward a message by the port {port}, "
                               f"which its node {self._node.id} doesn't have.")
        self.forwarded = True
        self.forward_port = port
        self.forward_via = via

    def rewrite(self, src_ip: Optional[IPAddress] = None, src_service: Optional[str] = None,
                dst_ip: Optional[IPAddress] = None, dst_service: Optional[str] = None) -> None:
        self._check(TrafficOperation.REWRITE, "rewrite")
        if (src_service is not None or dst_service is not None) and depth_of(self._processor) < Depth.TRANSPORT:
            raise RuntimeError(f"The traffic processor {type(self._processor).__name__} tried to rewrite services, "
                               f"which it doesn't see below TRANSPORT depth.")

        # Changes the addressing the message carries from here on; what its sender gave stays.
        message = self._message
        if src_ip is not None:
            message.set_src_ip(IPAddress(src_ip))
        if src_service is not None:
            message.src_service = src_service
        if dst_ip is not None:
            message.set_dst_ip(IPAddress(dst_ip))
        if dst_service is not None:
            message.dst_service = dst_service

        self.rewritten = True

    def set_metadata(self, extension: Union[str, Type[T]], value: Optional[T]) -> None:
        self._check(TrafficOperation.METADATA, "set_metadata")
        processor = type(self._processor).__name__
        metadata = PlatformMetadata.cast_from(self._message.metadata)
        name = metadata.name_of(extension)
        if name is not None:
            if name not in getattr(self._processor, "provides", frozenset()):
                raise RuntimeError(f"The traffic processor {processor} set the metadata extension '{name}' without "
                                   f"declaring it in its provides.")
            depth = metadata.depth_of(extension)
            if depth is not None and depth > depth_of(self._processor):
                raise RuntimeError(f"The traffic processor {processor} set the metadata extension '{name}', which is "
                                   f"deeper than it sees.")
        metadata.set_observable(extension, value)

    def enter_tunnel(self, session_id: str) -> bool:
        self._check(TrafficOperation.TUNNEL, "enter_tunnel")
        processor = type(self._processor).__name__

        session = self._platform._network.get_session(session_id)
        if not session:
            raise RuntimeError(f"The traffic processor {processor} tried to put a message into the tunnel "
                               f"'{session_id}', which doesn't exist.")
        if session.startpoint.id != self._node.id:
            raise RuntimeError(f"The traffic processor {processor} tried to put a message into the tunnel "
                               f"'{session_id}', which doesn't start at its node {self._node.id}.")
        if self._point != TrafficPoint.FORWARDED:
            raise RuntimeError(f"The traffic processor {processor} tried to put a message that isn't passing through "
                               f"its node into the tunnel '{session_id}'.")

        # A closed tunnel can't be entered: the processor decides what happens to the message
        if session.closed:
            return False
        return self._message.transit.enter_tunnel_on_the_way(session)

    def use_key(self, content: str) -> None:
        self._check(TrafficOperation.KEYS, "use_key")
        self._platform._keys.use(self._processor, content)

    def track(self, category: str, entry: Any, metadata: Optional[List[str]] = None) -> None:
        self._check()
        self._tracking.track(category, entry, message=self._message, metadata=metadata)

    def invalidate(self) -> None:
        self._valid = False

    def _check(self, operation: Optional[TrafficOperation] = None, name: str = "") -> None:
        processor = type(self._processor).__name__
        if not self._valid:
            raise RuntimeError(f"The traffic processor {processor} used a traffic control after the processing it was "
                               f"given for had finished.")
        if operation and operation not in self._processor.operations:
            raise RuntimeError(f"The traffic processor {processor} used the operation '{name}' without declaring it in "
                               f"its operations.")


def is_local(node: NodeImpl, ip: IPAddress) -> bool:
    return ip == IPAddress("127.0.0.1") or ip in node.ips


class Processed(NamedTuple):
    """What the traffic processors of a node did with a message."""
    continues: bool
    delay: Duration
    rewritten: bool
    # Whether a processor forwarded the message, by which port, and to which next router there
    forwarded: bool
    forward_port: Optional[int]
    forward_via: Optional[IPAddress]


async def process_traffic(platform: CYSTPlatform, node: NodeImpl, message: MessageImpl,
                          point: TrafficPoint) -> Processed:
    """
    Runs the traffic processors of a node on a message, in the order of their configuration.

    :param point: Where the message is.

    :return: What the processors did with the message.
    """
    delay = secs(0)
    rewritten = False
    forwarded = False
    forward_port: Optional[int] = None
    forward_via: Optional[IPAddress] = None

    for processor in node.traffic_processors:
        control = TrafficControlImpl(platform, node, message, point, processor)
        # Watching for replies, so that a dropped message without one gets the drop response
        transit = message.transit
        transit.processing, transit.replied = True, False
        try:
            # The processor sees the message down to its depth
            view = ProcessedMessageImpl(message, depth_of(processor),
                                        lambda: unopened(platform, message, processor))
            result, processor_delay = await processor.process_traffic(view, control)
        finally:
            control.invalidate()
            replied = transit.replied
            transit.processing, transit.replied = False, False

        rewritten |= control.rewritten
        if control.forwarded:
            forwarded, forward_port, forward_via = True, control.forward_port, control.forward_via
        delay += processor_delay
        if not result:
            if not replied:
                drop(platform, node, message, f"by the traffic processor {type(processor).__name__}", delay)
            return Processed(False, delay, rewritten, forwarded, forward_port, forward_via)

    return Processed(True, delay, rewritten, forwarded, forward_port, forward_via)
