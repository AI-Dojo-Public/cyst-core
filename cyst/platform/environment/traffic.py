from __future__ import annotations

from typing import TYPE_CHECKING, Any, List, Optional, Tuple, Type, Union

from netaddr import IPAddress

from cyst.api.environment.message import MessageType, Status, StatusOrigin, StatusValue, StatusDetail
from cyst.api.environment.platform_interface import PlatformMetadata
from cyst.api.environment.stores import Tracking
from cyst.api.logic.metadata import T
from cyst.api.network.traffic import TrafficControl, TrafficOperation, TrafficPoint, TrafficProcessor
from cyst.api.utils.duration import secs

from cyst.platform.environment.message import MessageImpl, ResponseImpl
from cyst.platform.network.firewall import FirewallImpl
from cyst.platform.network.node import NodeImpl

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform

# How long the sender of a dropped message waits for its response. A placeholder, like the other timings of the
# platform.
DROP_TIMEOUT = secs(1).to_float()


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

    @property
    def point(self) -> TrafficPoint:
        self._check()
        return self._point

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


async def process_traffic(platform: CYSTPlatform, node: NodeImpl, message: MessageImpl, point: TrafficPoint,
                          legacy: bool = True) -> Tuple[bool, float, bool]:
    """
    Runs the traffic processors of a node on a message, in the order of their configuration.

    :param point: Where the message is, for TrafficProcessors.
    :param legacy: Whether to call processors that aren't TrafficProcessors, through their process_message.

    :return: Whether the message continues, the processing delay, and whether a processor rewrote the message.
    """
    delay = 0.0
    rewritten = False

    for processor in node.traffic_processors:
        if isinstance(processor, TrafficProcessor):
            control = TrafficControlImpl(platform, node, message, point, processor)
            # Watching for replies, so that a dropped message without one gets the drop response
            transit = message.transit
            transit.processing, transit.replied = True, False
            try:
                result, processor_delay = await processor.process_traffic(message, control)
            finally:
                control.invalidate()
                replied = transit.replied
                transit.processing, transit.replied = False, False

            rewritten |= control.rewritten
            delay += processor_delay
            if not result:
                if not replied:
                    send_drop_response(platform, message, delay)
                return False, delay, rewritten
        else:
            if not legacy:
                continue
            # A router uses its firewall for routing, not as a traffic processor
            if isinstance(processor, FirewallImpl) and node.type == "Router":
                continue

            result, processor_delay = await processor.process_message(message)
            delay += processor_delay
            if not result:
                return False, delay, rewritten

    return True, delay, rewritten


def send_drop_response(platform: CYSTPlatform, message: MessageImpl, delay: float,
                       detail: StatusDetail = StatusDetail.RESPONSE_NOT_RECEIVED) -> None:
    """
    Answers a dropped request, or replaces a dropped response, with a NETWORK/FAILURE response, as if from the target
    the sender addressed. It is delivered directly to the sender after a timeout: a dropped message leaves no traffic.

    :param detail: Why the message was dropped: by default, it just didn't arrive.
    """
    requester = message.transit.requester
    if not requester:
        return

    node = platform._network.get_node_by_id(requester.node_id)
    service = node.services.get(requester.service_id) if node else None
    if not service:
        return

    status = Status(StatusOrigin.NETWORK, StatusValue.FAILURE, detail)
    if message.type == MessageType.REQUEST:
        response = ResponseImpl.cast_from(platform.messaging.create_response(message, status))
        request_intent = message.intent
    else:
        response = ResponseImpl.cast_from(message)
        response.set_status(status)
        request_intent = message.transit.request_intent

    # As if from the target the request's sender addressed
    response.set_addressing(request_intent.swapped())

    platform._platform_interface.execute_task(response, service, node, delay + DROP_TIMEOUT)
