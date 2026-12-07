from __future__ import annotations

from heapq import heappush
from netaddr import IPAddress
from typing import TYPE_CHECKING, Optional, Any, Union, Dict, List, Tuple

from cyst.api.environment.message import Request, Response, Status, Message, StatusValue, StatusOrigin, ComponentState, \
    Signal, StatusDetail
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.platform_interface import PlatformMetadata
from cyst.api.host.service import ServiceState
from cyst.api.logic.access import Authorization, AuthenticationTarget, AuthenticationToken
from cyst.api.logic.action import Action, ActionType
from cyst.api.network.firewall import Firewall
from cyst.api.network.session import Session, SessionKind
from cyst.api.network.traffic import TrafficPoint
from cyst.api.utils.counter import Counter
from cyst.api.utils.duration import msecs

from cyst.platform.environment.message import RequestImpl, ResponseImpl, MessageImpl, MessageType, SignalImpl
from cyst.platform.environment.transit import Requester, Transit
from cyst.platform.environment.traffic import process_traffic, send_drop_response, is_local
from cyst.platform.host.service import ServiceImpl
# from cyst.platform.logic.action import ActionImpl
from cyst.platform.network.elements import Endpoint, InterfaceImpl
from cyst.platform.network.node import NodeImpl
from cyst.platform.network.router import Router
from cyst.platform.network.session import SessionImpl

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform

class EnvironmentMessagingImpl(EnvironmentMessaging):
    def __init__(self, platform: CYSTPlatform):
        self._platform = platform

    def send_message(self, message: Message, delay: float = 0.0) -> None:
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


def _send_message(self: CYSTPlatform, message: MessageImpl, delay: float = 0.0) -> None:
    # Shortcut for timeout
    if message.type == MessageType.TIMEOUT:
        heappush(self._message_queue, (self._time + delay, Counter().get("msg"), message))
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

        # Only a service on a session's start node can send through the session, and only while it is open
        if message.session and SessionImpl.cast_from(message.session).startpoint.id != requester.node_id:
            _refuse(self, message, requester, "The session does not start at the sender's node", delay)
            return
        if message.session and message.session.closed:
            _refuse(self, message, requester, "The session is closed", delay, StatusDetail.SESSION_CLOSED)
            return

        # The request travels from its sender's node, as the core recorded the sender
        message.set_transit(Transit.for_request(message.intent, Endpoint(requester.node_id, -1), message.session,
                                                requester))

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
        # Others go to a gateway
        else:
            target = message.dst_ip
            localhost = IPAddress("127.0.0.1")

            # Shortcut for localhost request
            if target == localhost:
                message.fill_src_ip(localhost)
                transit.route(Endpoint(transit.origin.id, 0, localhost), Endpoint(transit.origin.id, 0, localhost))

            else:
                gateway, port = source.gateway(target)
                if not gateway:
                    raise Exception("Could not send a message, no gateway to route it through.")

                iface = InterfaceImpl.cast_from(source.interfaces[port])
                message.fill_src_ip(iface.ip)

                transit.set_origin(Endpoint(source.id, port, iface.ip))

                # First sending is specific, because the current value is set to origin
                transit.route(transit.origin, iface.endpoint)

    # The message starts at its node, leaving it
    _schedule_arrival(self, message, delay)


def _refuse(self: CYSTPlatform, request: MessageImpl, requester: Requester, reason: str, delay: float,
            detail: StatusDetail = StatusDetail.UNKNOWN) -> None:
    """Answers a request that can't be sent, directly to its sender, without traffic."""
    node = self._network.get_node_by_id(requester.node_id)
    response = self._environment_messaging.create_response(request,
                                                           Status(StatusOrigin.NETWORK, StatusValue.FAILURE, detail),
                                                           reason, session=request.session)
    self._platform_interface.execute_task(response, node.services.get(requester.service_id), node, delay)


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
# Timing, as the platform's placeholder constants: a link costs at least LINK_TIME; a router forwarding a message
# adds ROUTER_TIME; every node adds the delays of its traffic processors.
LINK_TIME = msecs(20).to_float()
ROUTER_TIME = msecs(20).to_float()


def _schedule_departure(self: CYSTPlatform, message: MessageImpl, delay: float) -> None:
    heappush(self._message_queue, (self._time + delay, Counter().get("msg"), message))


def _schedule_arrival(self: CYSTPlatform, message: MessageImpl, delay: float) -> None:
    heappush(self._arrival_queue, (self._time + delay, Counter().get("msg"), message))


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

    transit.hop()
    node: NodeImpl = self._network.get_node_by_id(transit.current.id)

    # If the message was not running around localhost, get the connection delay
    delay = 0
    if message.src_ip != message.dst_ip:
        connection = self.configuration.network.get_connections(node, transit.current.port)[0]
        delay, result = connection.evaluate(message)
        if delay < 0:
            # TODO: message dropped, what to do? Maybe send early without processing
            pass

    _schedule_arrival(self, message, max(LINK_TIME, delay))


class _Visits:
    """The visits of a message to one node: runs the node's traffic processors, and adds up their delays."""

    def __init__(self, platform: CYSTPlatform, node: NodeImpl, message: MessageImpl) -> None:
        self._platform = platform
        self._node = node
        self._message = message
        self.delay = 0.0
        # Whether the processors changed the message's addressing, or saw it addressed to the node
        self.rewritten = False
        self.incoming = False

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
        result, delay, rewritten = await process_traffic(self._platform, self._node, message, point, legacy=legacy)
        self.delay += delay
        self.rewritten |= rewritten
        self.incoming |= point == TrafficPoint.INCOMING
        return result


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

    # A router decreases the TTL of a message it forwards, before anything else
    if node.type == "Router" and point == TrafficPoint.FORWARDED and transit.decrease_ttl() == 0:
        _reply_from_network(self, message, "TTL expired", ROUTER_TIME)
        return

    if not await visits.run(point):
        return

    # The message leaves the tunnels ending here
    left_tunnel = False
    while transit.tunnel_ends_here():
        layer = transit.leave_tunnel()
        left_tunnel = True
        if layer.session.closed:
            # The tunnel's end has no state for a closed session: the message is lost here
            _lost_in_closed_tunnel(self, node, message, visits)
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
        _lost_in_closed_tunnel(self, node, message, visits)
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
        _route_by_gateway(self, node, message)
    transit.forward_as(transit.path[-1].src.ip, session.dst_service)
    return await visits.run(TrafficPoint.OUTGOING)


async def _resolve_request(self: CYSTPlatform, node: NodeImpl, message: MessageImpl, visits: _Visits,
                           left_tunnel: bool) -> None:
    """Delivers a request addressed to the node, or forwards it, by where it goes after the processors."""
    transit = message.transit
    if not transit.in_tunnel and is_local(node, message.dst_ip):
        _deliver(self, node, message, visits.delay)
        return

    router_time = ROUTER_TIME if node.type == "Router" else 0
    # A request a node may route on: out of a tunnel here, or sent away from the node by its processors
    routable = left_tunnel or visits.rewritten or visits.incoming
    chosen, failure = _choose_next_hop(self, node, message, routable)
    delay = visits.delay + router_time
    if chosen:
        # A gateway's processors put the request into a tunnel here: it leaves the node in the tunnel
        if transit.entered_tunnel_here:
            if not await visits.run(TrafficPoint.OUTGOING):
                return
            delay = visits.delay + router_time
        _schedule_departure(self, message, delay)
    elif failure:
        _reply_from_network(self, message, failure, delay)
    else:
        self._message_log.debug(f"Dropping an unresolved request on a node {node.id}. {message}")
        send_drop_response(self, message, delay)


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
            self._message_log.debug(f"Dropping an unresolved response on a node {node.id}. {message}")
            send_drop_response(self, message, visits.delay)
        return

    tunnel_exits = transit.tunnel_exits_to_undo()
    if any(tunnel_exit.layer.session.closed for tunnel_exit in tunnel_exits):
        _lost_in_closed_tunnel(self, node, message, visits)
        return
    if tunnel_exits:
        for tunnel_exit in tunnel_exits:
            transit.undo_tunnel_exit(tunnel_exit)
        if not await visits.run(TrafficPoint.OUTGOING):
            return

    transit.follow()
    _schedule_departure(self, message, visits.delay + (ROUTER_TIME if node.type == "Router" else 0))


def _lost_in_closed_tunnel(self: CYSTPlatform, node: NodeImpl, message: MessageImpl, visits: _Visits) -> None:
    """
    A message is lost at the end of a closed session's tunnel: leaving it, or entering it again. Its requester learns
    that the session was closed.
    """
    self._message_log.debug(f"Dropping a {message.type.name.lower()} in a closed session on a node {node.id}. {message}")
    send_drop_response(self, message, visits.delay, StatusDetail.SESSION_CLOSED)


def _choose_next_hop(self: CYSTPlatform, node: NodeImpl, message: MessageImpl,
                     routable: bool) -> Tuple[bool, Optional[str]]:
    """
    Chooses the next hop of a request forwarded by the node:

    - a request in a tunnel follows its session,
    - a router routes a request by its routing table,
    - another node routes a request by its gateway, when the request left a tunnel here, or when the node's traffic
      processors sent it away from the node. Otherwise, the request isn't the node's to forward.

    :return: Whether the next hop is chosen, and if not, the failure to reply with. No failure means that nobody
        resolves the request.
    """
    transit = message.transit

    if transit.in_tunnel:
        transit.follow()
        return True, None

    if node.type == "Router":
        router = Router.cast_from(node)
        port, failure = router.route(message)
        if failure:
            return False, failure
        transit.route(Endpoint(router.id, port, router.interfaces[port].ip), router.interfaces[port].endpoint)
        return True, None

    if routable:
        _route_by_gateway(self, node, message)
        return True, None

    return False, None


def _route_by_gateway(self: CYSTPlatform, node: NodeImpl, message: MessageImpl) -> None:
    gateway, port = node.gateway(message.dst_ip)
    dest_node_endpoint = node.interfaces[port].endpoint
    dest_node = self._network.get_node_by_id(dest_node_endpoint.id)
    dest_node_ip = dest_node.interfaces[dest_node_endpoint.port].ip
    message.transit.route(Endpoint(node.id, port, node.interfaces[port].ip),
                          Endpoint(dest_node_endpoint.id, dest_node_endpoint.port, dest_node_ip))


def _reply_from_network(self: CYSTPlatform, message: MessageImpl, content: str, delay: float) -> None:
    """A NETWORK/FAILURE response from where the message is, back the way it came."""
    response = MessageImpl.cast_from(self._environment_messaging.create_response(
        message, Status(StatusOrigin.NETWORK, StatusValue.FAILURE), content, session=message.session))
    response.transit.follow()
    self._environment_messaging.send_message(response, delay)


def _deliver(self: CYSTPlatform, node: NodeImpl, message: MessageImpl, delay: float) -> None:
    """Delivers a message addressed to the node: to a service, or to the node itself."""
    message_type = str(message.type.name).lower()
    service = node.services.get(message.dst_service) if message.dst_service else None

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
        _reply_from_service(self, message, f"Nonexistent service {message.dst_service} at node {message.dst_ip}",
                            delay + msecs(20).to_float())
        return

    if ServiceImpl.cast_from(service).passive and service.passive_service.state != ServiceState.RUNNING:
        _reply_from_service(self, message, f"Service {message.dst_service} at node {message.dst_ip} is not running",
                            delay)
        return

    self._platform_interface.execute_task(message, service, node, delay)


def _reply_from_service(self: CYSTPlatform, message: MessageImpl, content: str, delay: float) -> None:
    response = self._environment_messaging.create_response(message, Status(StatusOrigin.NODE, StatusValue.ERROR),
                                                           content, session=message.session, auth=message.auth)
    self._environment_messaging.send_message(response, delay)
