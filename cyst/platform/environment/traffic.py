from __future__ import annotations

from typing import TYPE_CHECKING, Any, List, NamedTuple, Optional, Type, Union

from netaddr import IPAddress

from cyst.api.environment.platform_interface import PlatformMetadata
from cyst.api.environment.stores import Tracking
from cyst.api.logic.metadata import T
from cyst.api.network.traffic import TrafficControl, TrafficOperation, TrafficPoint, TrafficPort, TrafficProcessor
from cyst.api.utils.duration import Duration, secs

from cyst.platform.environment.message import MessageImpl
from cyst.platform.environment.replies import drop
from cyst.platform.network.node import NodeImpl

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform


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
        PlatformMetadata.cast_from(self._message.metadata).set_observable(extension, value)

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
            # The processor gets the view services get, until processors get their own
            result, processor_delay = await processor.process_traffic(platform._platform_interface.view_of(message),
                                                                      control)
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
