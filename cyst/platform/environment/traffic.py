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

# The addressing of a message before its first rewrite: (src_ip, src_service, dst_ip, dst_service). A response shares
# platform-specific information with its request, so it sees the addressing of the request.
ORIGINAL_ADDRESSING = "original_addressing"


class TrafficControlImpl(TrafficControl):

    def __init__(self, message: MessageImpl, point: TrafficPoint, processor: TrafficProcessor, tracking: Tracking):
        self._message = message
        self._point = point
        self._processor = processor
        self._tracking = tracking
        self._valid = True
        self.rewritten = False

    @property
    def point(self) -> TrafficPoint:
        self._check()
        return self._point

    def rewrite(self, src_ip: Optional[IPAddress] = None, src_service: Optional[str] = None,
                dst_ip: Optional[IPAddress] = None, dst_service: Optional[str] = None) -> None:
        self._check(TrafficOperation.REWRITE, "rewrite")

        message = self._message
        if ORIGINAL_ADDRESSING not in message.platform_specific:
            message.platform_specific[ORIGINAL_ADDRESSING] = (message.src_ip, message.src_service, message.dst_ip,
                                                              message.dst_service)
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


async def process_traffic(platform: CYSTPlatform, node: NodeImpl, message: MessageImpl, point: Optional[TrafficPoint],
                          traffic: bool = True, legacy: bool = True) -> Tuple[bool, float, bool]:
    """
    Runs the traffic processors of a node on a message, in the order of their configuration.

    :param point: Where the message is, for TrafficProcessors.
    :param traffic: Whether to call TrafficProcessors.
    :param legacy: Whether to call processors that aren't TrafficProcessors, through their process_message.

    :return: Whether the message continues, the processing delay, and whether a processor rewrote the message.
    """
    delay = 0.0
    rewritten = False

    for processor in node.traffic_processors:
        if isinstance(processor, TrafficProcessor):
            if not traffic:
                continue

            control = TrafficControlImpl(message, point, processor, platform._infrastructure.tracking)
            # Watching for replies, so that a dropped message without one gets the drop response
            platform._replies[message.id] = False
            try:
                result, processor_delay = await processor.process_traffic(message, control)
            finally:
                control.invalidate()
                replied = platform._replies.pop(message.id, False)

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


def send_drop_response(platform: CYSTPlatform, message: MessageImpl, delay: float) -> None:
    """
    Answers a dropped request, or replaces a dropped response, with a NETWORK/FAILURE response, as if from the target
    the sender addressed. It is delivered directly to the sender after a timeout: a dropped message leaves no traffic.
    """
    caller_id = message.platform_specific.get("caller_id")
    if not caller_id:
        return

    node_id, service_name = caller_id.split(".")
    node = platform._network.get_node_by_id(node_id)
    service = node.services.get(service_name) if node else None
    if not service:
        return

    status = Status(StatusOrigin.NETWORK, StatusValue.FAILURE, StatusDetail.RESPONSE_NOT_RECEIVED)
    if message.type == MessageType.REQUEST:
        response = ResponseImpl.cast_from(platform.messaging.create_response(message, status))
    else:
        response = ResponseImpl.cast_from(message)
        response.set_status(status)

    original = message.platform_specific.get(ORIGINAL_ADDRESSING)
    if original:
        src_ip, src_service, dst_ip, dst_service = original
        response.set_src_ip(dst_ip)
        response.src_service = dst_service
        response.set_dst_ip(src_ip)
        response.dst_service = src_service

    platform._platform_interface.execute_task(response, service, node, delay + DROP_TIMEOUT)
