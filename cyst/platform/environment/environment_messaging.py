from __future__ import annotations

from heapq import heappush
from netaddr import IPAddress
from typing import TYPE_CHECKING, Optional, Any, Union, Dict, List, Tuple

from cyst.api.environment.message import Request, Response, Status, Message, StatusValue, StatusOrigin, ComponentState, \
    Signal, StatusDetail
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.platform_interface import PlatformMetadata
from cyst.api.host.service import Service, ServiceState
from cyst.api.logic.access import Authorization, AuthenticationTarget, AuthenticationToken
from cyst.api.logic.action import Action, ActionType
from cyst.api.network.firewall import Firewall
from cyst.api.network.session import Session, SessionKind
from cyst.api.network.traffic import TrafficPoint
from cyst.api.utils.counter import Counter
from cyst.api.utils.duration import Duration, msecs, secs

from cyst.platform.environment.message import RequestImpl, ResponseImpl, MessageImpl, MessageType, SignalImpl
from cyst.platform.environment.replies import reply, fail_at_sender, drop
from cyst.platform.environment.transit import Requester, Transit
from cyst.platform.environment.traffic import process_traffic, is_local
from cyst.platform.host.service import ServiceImpl
# from cyst.platform.logic.action import ActionImpl
from cyst.platform.network.elements import Endpoint, Hop
from cyst.platform.network.node import NodeImpl
from cyst.platform.network.session import SessionImpl

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform

class EnvironmentMessagingImpl(EnvironmentMessaging):
    def __init__(self, platform: CYSTPlatform):
        self._platform = platform

    def send_message(self, message: Message, delay: Duration = secs(0)) -> None:
        # Messages with composite actions need to be processed via ActionManager
        # Logic:
        # if message.action.is_composite_action:
        #    self._env.composite_action_manager.process_composite_action(message)
        # else:
        #    # the rest
        m = MessageImpl.cast_from(message)
        _send_message(self._platform, m, delay)

    def create_request(self, dst_ip: Union[str, IPAddress], dst_service: str = "", action: Optional[Action] = None,
                       session: Optional[Session] = None,
                       auth: Optional[Union[Authorization, AuthenticationToken]] = None,
                       original_request: Optional[Request] = None) -> Request:
        metadata = self._platform._platform_interface.create_metadata(original_request, MessageType.REQUEST)
        return RequestImpl(dst_ip, dst_service, action, session, auth, original_request, metadata=metadata)

    def create_response(self, request: Request, status: Status, content: Optional[Any] = None,
                        session: Optional[Session] = None,
                        auth: Optional[Union[Authorization, AuthenticationTarget]] = None,
                        original_response: Optional[Response] = None):
        # Let's abuse the duck typing and "cast" Request to RequestImpl
        if isinstance(request, RequestImpl):
            metadata = self._platform._platform_interface.create_metadata(request, MessageType.RESPONSE)
            response = ResponseImpl(request, status, content, session, auth, original_response, metadata=metadata)
            return response
        else:
            raise ValueError("Malformed request passed to create a response from")

    def create_signal(self, signal_origin: str, state: ComponentState, effect_origin: str,
                      effect_message: Optional[int] = None, effect_description: str = "",
                      effect_parameters: Optional[Dict[str, Any]] = None) -> Signal:
        metadata = self._platform._platform_interface.create_metadata()
        return SignalImpl(signal_origin, state, effect_origin, effect_message, effect_description, effect_parameters,
                          metadata=metadata)

    def open_session(self, request: Request, reverse_direction: bool = False,
                     kind: SessionKind = SessionKind.PROXY) -> Session:
        return _open_session(self._platform, request, reverse_direction, kind)

    def close_session(self, session: Session) -> None:
        # The core checks that the caller is at an end of the session
        self._platform.configuration.network.close_session(session)

    async def message_depart(self, message: Message) -> None:
        await _message_depart(self._platform, message)

    async def message_arrive(self, message: Message) -> None:
        await _message_arrive(self._platform, message)

# ----------------------------------------------------------------------------------------------------------------------
# Free function implementations of the above class. It is being done this way to shut up the type checking and to
# overcome python's limitation on having a class implemented in multiple files.
def _open_session(self: CYSTPlatform, message: Message, reverse_direction: bool, kind: SessionKind) -> Session:
    return self._network_configuration.create_session_from_message(message, reverse_direction, kind)


def extract_metadata_action(action: Action, action_list: List[Action]):
    if not action.components:
        action_list.append(action)
    else:
        for c in action.components:
            extract_metadata_action(c, action_list)


def _send_message(self: CYSTPlatform, message: MessageImpl, delay: Duration = secs(0)) -> None:
    # Shortcut for timeout
    if message.type == MessageType.TIMEOUT:
        heappush(self._message_queue, (self._clock.current_time() + delay.to_float(), Counter().get("msg"), message))
        return

    # Messages the platform creates and sends itself, e.g., error responses, don't pass the core's sending.
    PlatformMetadata.cast_from(message.metadata).seal()

    if message.type == MessageType.RESPONSE:
        # A traffic processor replied to the request it is processing (see environment/traffic.py)
        request_transit = message.transit.request if message.transit else None
        if request_transit and request_transit.processing:
            request_transit.replied = True

    if message.type == MessageType.REQUEST:
        requester = Requester.parse(message.platform_specific["caller_id"])
        message.src_service = requester.service_id

        # The request travels from its sender's node, as the core recorded the sender
        message.set_transit(Transit.for_request(message.intent, Endpoint(requester.node_id, -1), message.session,
                                                requester))

        # Only a service on a session's start node can send through the session, and only while it is open
        if message.session and SessionImpl.cast_from(message.session).startpoint.id != requester.node_id:
            fail_at_sender(self, message, Status(StatusOrigin.NETWORK, StatusValue.FAILURE),
                           "The session does not start at the sender's node", delay)
            return
        if message.session and message.session.closed:
            fail_at_sender(self, message,
                           Status(StatusOrigin.NETWORK, StatusValue.FAILURE, StatusDetail.SESSION_CLOSED),
                           "The session is closed", delay)
            return

    transit = message.transit
    if not transit:
        # E.g., a response to a composite action's request, which the composite action manager resolves
        raise RuntimeError(f"Could not send a message, it answers a request that never traveled: {message}")

    # set a first hop for a message
    source = self._network.get_node_by_id(transit.origin.id)
    # Find a next hop for messages without one
    if source and not transit.next_hop:
        # A request in a session follows the session; a response retraces its request's way
        if message.type == MessageType.REQUEST and message.session:
            transit.follow()
            message.fill_src_ip(transit.path[0].src.ip)
        elif message.type == MessageType.RESPONSE:
            # A response to a request that never left its node has nothing to retrace
            if transit.can_follow():
                transit.follow()
        # Others are routed by the sender's node
        else:
            target = message.dst_ip
            localhost = IPAddress("127.0.0.1")

            # Shortcut for localhost request
            if target == localhost:
                message.fill_src_ip(localhost)
                transit.route(Endpoint(transit.origin.id, 0, localhost), Endpoint(transit.origin.id, 0, localhost))

            else:
                hop, failure = self._network.next_hop(source, target)
                if not hop:
                    fail_at_sender(self, message, Status(StatusOrigin.NETWORK, StatusValue.FAILURE), failure, delay)
                    return

                message.fill_src_ip(hop.src.ip)
                transit.set_origin(hop.src)

                # First sending is specific, because the current value is set to origin
                transit.route(hop.src, hop.dst)

    # The message starts at its node, leaving it
    _schedule_arrival(self, message, delay)


# ----------------------------------------------------------------------------------------------------------------------
# A message's travel is a series of visits to nodes. At each visit, the node's traffic processors see the message as it
# is on the node's network stack, once per point; then the message is delivered there, forwarded, or dropped.
# Forwarding schedules its departure; departing takes it over the link to the next node, where it arrives.
#
# Sessions are tunnels. A request in a session enters one tunnel per session when it leaves its sender, and leaves
# each at its session's end: the node's processors see the tunnel arriving, then, by the kind of the session, either
# the request forwarded on (a routed tunnel, e.g., a VPN), or the request made anew from the node (a proxy, e.g., an
# SSH server forwarding a port), unless it is for the node itself. A response walks its request's path back, and
# enters the tunnels again where its request left them.
#
# A node forwards a passing message only if one of its traffic processors forwards it (a router's routing processor):
# the platform then routes it, decreases its TTL and answers the failures, as a router's network stack does.
#
# Timing, as the platform's placeholder constants: a link costs at least LINK_TIME; every node adds the delays of its
# traffic processors (a router's routing processor, ROUTER_TIME).
LINK_TIME = msecs(20)


def _schedule_departure(self: CYSTPlatform, message: MessageImpl, delay: Duration) -> None:
    heappush(self._message_queue, (self._clock.current_time() + delay.to_float(), Counter().get("msg"), message))


def _schedule_arrival(self: CYSTPlatform, message: MessageImpl, delay: Duration) -> None:
    heappush(self._arrival_queue, (self._clock.current_time() + delay.to_float(), Counter().get("msg"), message))


async def _message_depart(self: CYSTPlatform, message: Message) -> None:
    """The message leaves its node for its next hop, and arrives there after the link's time."""
    message = MessageImpl.cast_from(message)
    transit = message.transit

    # Store it into the history
    # Move platform-specific-and-data-store-worthy information into the platform_specific attribute
    message.platform_specific["current_hop_ip"] = str(transit.current.ip)
    message.platform_specific["current_hop_id"] = transit.current.id
    message.platform_specific["next_hop_ip"] = str(transit.next_hop.ip)
    message.platform_specific["next_hop_id"] = transit.next_hop.id

    if self._message_storage:
        self._infrastructure.data_store.add_message(message)

    departing: NodeImpl = self._network.get_node_by_id(transit.current.id)
    transit.hop()
    node: NodeImpl = self._network.get_node_by_id(transit.current.id)

    # If the message was not running around localhost, get the connection delay
    delay = secs(0)
    if message.src_ip != message.dst_ip:
        connection = self.configuration.network.get_connections(node, transit.current.port)[0]
        delay, result = connection.evaluate(message)
        if delay is None:
            # A blocked connection: the message is lost on it, with no traffic beyond
            drop(self, departing, message, "on a blocked connection", secs(0))
            return

    _schedule_arrival(self, message, max(LINK_TIME, delay))


class _Visits:
    """The visits of a message to one node: runs the node's traffic processors, and adds up their delays."""

    def __init__(self, platform: CYSTPlatform, node: NodeImpl, message: MessageImpl) -> None:
        self._platform = platform
        self._node = node
        self._message = message
        self.delay = secs(0)
        # Whether the processors changed the message's addressing, or saw it addressed to the node
        self.rewritten = False
        self.incoming = False
        # Whether a processor forwarded the message, and by which port (None: by the node's routing)
        self.forwarded = False
        self.forward_port: Optional[int] = None

    def point(self) -> TrafficPoint:
        """Where the message is, by the addressing it carries here."""
        return TrafficPoint.INCOMING if is_local(self._node, self._message.dst_ip) else TrafficPoint.FORWARDED

    async def run(self, point: TrafficPoint) -> bool:
        """:return: Whether the message continues."""
        message = self._message
        # Old-style processors (process_message) see requests at every point, and responses except where they start.
        # Until the firewall becomes a TrafficProcessor.
        legacy = message.type == MessageType.REQUEST or point != TrafficPoint.OUTGOING
        self._platform._message_log.debug(f"A {message.type.name.lower()} at a node {self._node.id} "
                                          f"({point.name.lower()}). {message}")
        processed = await process_traffic(self._platform, self._node, message, point, legacy=legacy)
        self.delay += processed.delay
        self.rewritten |= processed.rewritten
        self.incoming |= point == TrafficPoint.INCOMING
        if processed.forwarded:
            self.forwarded, self.forward_port = True, processed.forward_port
        return processed.continues


async def _message_arrive(self: CYSTPlatform, message: Message) -> None:
    """
    The message is at a node: arriving there, or leaving the node it was sent from. It passes the node's traffic
    processors, and is then delivered, forwarded, or dropped.
    """
    message = MessageImpl.cast_from(message)
    transit = message.transit
    node: NodeImpl = self._network.get_node_by_id(transit.current.id)
    visits = _Visits(self, node, message)

    if not transit.sent:
        if not await _leave(self, node, message, visits):
            return
        transit.mark_sent()
        if not transit.next_hop:
            # A response to a request that never left the node: it is where it goes
            await _resolve_response(self, node, message, visits)
            return
        self._message_log.debug(f"Sending a message: {str(message)}")
        _schedule_departure(self, message, visits.delay)
        return

    point = visits.point()

    if not await visits.run(point):
        return

    # The message leaves the tunnels ending here
    left_tunnel = False
    while transit.tunnel_ends_here():
        layer = transit.leave_tunnel()
        left_tunnel = True
        if layer.session.closed:
            # The tunnel's end has no state for a closed session: the message is lost here
            drop(self, node, message, "leaving a closed session", visits.delay, StatusDetail.SESSION_CLOSED)
            return
        if layer.kind == SessionKind.ROUTED:
            # Out of a routed tunnel, the message is on the node's network stack, and is routed from there
            if not await visits.run(visits.point()):
                return
        elif message.type == MessageType.REQUEST and (transit.in_tunnel or not is_local(node, message.dst_ip)):
            # The end of a proxy makes the request anew, from itself
            if not await _proxy(self, node, message, layer.session, visits):
                return
            _schedule_departure(self, message, visits.delay)
            return

    if message.type == MessageType.REQUEST:
        await _resolve_request(self, node, message, visits, left_tunnel)
    else:
        await _resolve_response(self, node, message, visits)


async def _leave(self: CYSTPlatform, node: NodeImpl, message: MessageImpl, visits: _Visits) -> bool:
    """
    The message leaves the node it was sent from. A request in a session enters the session's tunnels; before it
    enters a routed tunnel, it passes the node's network stack. A response created where its request left tunnels (at
    a session's end) enters them again, undoing the exits in the reverse order.

    :return: Whether the message continues.
    """
    transit = message.transit
    if message.type == MessageType.REQUEST:
        for layer in transit.session_tunnels():
            if layer.kind == SessionKind.ROUTED and not await visits.run(TrafficPoint.OUTGOING):
                return False
            transit.enter_tunnel(layer)
        return await visits.run(TrafficPoint.OUTGOING)

    tunnel_exits = transit.tunnel_exits_to_undo()
    if not tunnel_exits:
        return await visits.run(TrafficPoint.OUTGOING)
    if any(tunnel_exit.layer.session.closed for tunnel_exit in tunnel_exits):
        drop(self, node, message, "entering a closed session", visits.delay, StatusDetail.SESSION_CLOSED)
        return False
    # The application's answer at the end of a proxy enters the tunnel right away; at a routed tunnel's end, it passes
    # the node's network stack first
    if tunnel_exits[0].layer.kind == SessionKind.ROUTED and not await visits.run(TrafficPoint.OUTGOING):
        return False
    for tunnel_exit in tunnel_exits:
        transit.undo_tunnel_exit(tunnel_exit)
    return await visits.run(TrafficPoint.OUTGOING)


async def _proxy(self: CYSTPlatform, node: NodeImpl, message: MessageImpl, session: SessionImpl,
                 visits: _Visits) -> bool:
    """
    The end of a proxy session makes the request that left the tunnel anew: from the node's address and the session's
    service at the end, through the node's interface towards the next hop.

    :return: Whether the message continues.
    """
    transit = message.transit
    if transit.in_tunnel:
        transit.follow()
    else:
        failure = _route(self, node, message)
        if failure:
            reply(self, message, Status(StatusOrigin.NETWORK, StatusValue.FAILURE), failure, visits.delay)
            return False
    transit.forward_as(transit.path[-1].src.ip, session.dst_service)
    return await visits.run(TrafficPoint.OUTGOING)


async def _resolve_request(self: CYSTPlatform, node: NodeImpl, message: MessageImpl, visits: _Visits,
                           left_tunnel: bool) -> None:
    """Delivers a request addressed to the node, or forwards it, by where it goes after the processors."""
    transit = message.transit
    if not transit.in_tunnel and is_local(node, message.dst_ip):
        _deliver(self, node, message, visits.delay)
        return

    # A forwarded message's TTL decreases
    if visits.forwarded and transit.decrease_ttl() == 0:
        reply(self, message, Status(StatusOrigin.NETWORK, StatusValue.FAILURE), "TTL expired", visits.delay)
        return

    # A request a node may route on: out of a tunnel here, or sent away from the node by its processors
    routable = left_tunnel or visits.rewritten or visits.incoming
    chosen, failure = _choose_next_hop(self, node, message, visits, routable)
    if chosen:
        # A gateway's processors put the request into a tunnel here: it leaves the node in the tunnel
        if transit.entered_tunnel_here:
            if not await visits.run(TrafficPoint.OUTGOING):
                return
        _schedule_departure(self, message, visits.delay)
    elif failure:
        reply(self, message, Status(StatusOrigin.NETWORK, StatusValue.FAILURE), failure, visits.delay)
    else:
        drop(self, node, message, "unresolved", visits.delay)


async def _resolve_response(self: CYSTPlatform, node: NodeImpl, message: MessageImpl, visits: _Visits) -> None:
    """
    Delivers a response that has walked its request's path back, or sends it on along that path, entering the tunnels
    again where its request left them.
    """
    transit = message.transit
    if not transit.can_follow():
        if is_local(node, message.dst_ip):
            _deliver(self, node, message, visits.delay)
        else:
            drop(self, node, message, "unresolved", visits.delay)
        return

    tunnel_exits = transit.tunnel_exits_to_undo()
    if any(tunnel_exit.layer.session.closed for tunnel_exit in tunnel_exits):
        drop(self, node, message, "entering a closed session", visits.delay, StatusDetail.SESSION_CLOSED)
        return
    if tunnel_exits:
        for tunnel_exit in tunnel_exits:
            transit.undo_tunnel_exit(tunnel_exit)
        if not await visits.run(TrafficPoint.OUTGOING):
            return

    # A forwarded message's TTL decreases
    if visits.forwarded and transit.decrease_ttl() == 0:
        drop(self, node, message, "TTL expired", visits.delay)
        return

    transit.follow()
    _schedule_departure(self, message, visits.delay)


def _choose_next_hop(self: CYSTPlatform, node: NodeImpl, message: MessageImpl, visits: _Visits,
                     routable: bool) -> Tuple[bool, Optional[str]]:
    """
    Chooses the next hop of a request leaving the node:

    - a request in a tunnel follows its session,
    - a request a traffic processor forwarded leaves by the port it chose,
    - a request the node may route (it left a tunnel here, or the node's traffic processors sent it away from the
      node) leaves by the node's routing,
    - a request passing a node that forwards, which nothing forwarded, isn't routable. Otherwise, the request isn't
      the node's to forward.

    :return: Whether the next hop is chosen, and if not, the failure to reply with. No failure means that nobody
        resolves the request.
    """
    transit = message.transit

    if transit.in_tunnel:
        transit.follow()
        return True, None

    if visits.forwarded:
        if visits.forward_port is None:
            return False, self._network.not_routable(message.dst_ip)
        hop, failure = self._network.hop_by_port(node, visits.forward_port, message.dst_ip)
        if not hop:
            return False, failure
        if not _may_cross(self, node, message, hop):
            return False, "Host unreachable"
        transit.route(hop.src, hop.dst)
        return True, None

    if routable:
        failure = _route(self, node, message)
        return not failure, failure or None

    if node.forwards:
        return False, self._network.not_routable(message.dst_ip)

    return False, None


def _may_cross(self: CYSTPlatform, node: NodeImpl, message: MessageImpl, hop: Hop) -> bool:
    """
    Whether a request a router forwards to a host on one of its ports may get there: from the host's network, or if
    the router's firewall allows crossing from the other network. It evaluates the message as it is on the wire here:
    including rewrites on the way, and the addressing of a session it travels in.
    """
    neighbour = self._network.get_node_by_id(hop.dst.id)
    if hop.dst.ip != message.dst_ip or self._network.forwards(neighbour):
        return True
    port = node.port(hop.src.port)
    if port.net and message.src_ip in port.net:
        return True
    firewall = node.firewall
    return not firewall or firewall.evaluate(message.src_ip, message.dst_ip, message.dst_service)[0]


def _route(self: CYSTPlatform, node: NodeImpl, message: MessageImpl) -> str:
    """
    Routes the message from the node (Network.next_hop).

    :return: An empty string, or why the message can't be routed.
    """
    hop, failure = self._network.next_hop(node, message.dst_ip)
    if hop:
        message.transit.route(hop.src, hop.dst)
    return failure


def _service_at(self: CYSTPlatform, node: NodeImpl, name: str) -> Optional[Service]:
    """The node's service with the name: one of its services, or one of its traffic processors."""
    if name in node.services:
        return node.services[name]
    services = (self._service_object_of.get(processor) for processor in node.traffic_processors)
    return next((service for service in services if service and service.name == name), None)


def _deliver(self: CYSTPlatform, node: NodeImpl, message: MessageImpl, delay: Duration) -> None:
    """Delivers a message addressed to the node: to a service, or to the node itself."""
    message_type = str(message.type.name).lower()
    service = _service_at(self, node, message.dst_service) if message.dst_service else None

    # Responses go to active services only: the one whose request they answer
    if message.type == MessageType.RESPONSE:
        if service and not ServiceImpl.cast_from(service).passive:
            self._platform_interface.execute_task(message, service, node, delay)
        else:
            # E.g., the service was shut down after sending its request, or a passive service, which doesn't send any
            reason = "no service" if not message.dst_service else \
                "a nonexistent service" if not service else "a passive service"
            self._message_log.debug(f"Dropping a {message_type} for {reason} on a node {node.id}. {message}")
        return

    # A request for the node itself is processed as a request for a passive service, by the behavioral models
    if not message.dst_service:
        self._platform_interface.execute_task(message, None, node, delay)
        return

    if not service:
        # TODO: Parametrization of platform
        reply(self, message, Status(StatusOrigin.NODE, StatusValue.ERROR),
              f"Nonexistent service {message.dst_service} at node {message.dst_ip}", delay + msecs(20),
              auth=message.auth)
        return

    if ServiceImpl.cast_from(service).passive and service.passive_service.state != ServiceState.RUNNING:
        reply(self, message, Status(StatusOrigin.NODE, StatusValue.ERROR),
              f"Service {message.dst_service} at node {message.dst_ip} is not running", delay, auth=message.auth)
        return

    self._platform_interface.execute_task(message, service, node, delay)

