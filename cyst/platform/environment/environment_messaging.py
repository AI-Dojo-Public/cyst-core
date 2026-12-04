from __future__ import annotations

from heapq import heappush
from netaddr import IPAddress
from typing import TYPE_CHECKING, Optional, Any, Union, Dict, List, Tuple

from cyst.api.environment.message import Request, Response, Status, Message, StatusValue, StatusOrigin, ComponentState, \
    Signal
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.platform_interface import PlatformMetadata
from cyst.api.host.service import ServiceState
from cyst.api.logic.access import Authorization, AuthenticationTarget, AuthenticationToken
from cyst.api.logic.action import Action, ActionType
from cyst.api.network.firewall import Firewall
from cyst.api.network.session import Session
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

    def open_session(self, request: Request, reverse_direction: bool = False) -> Session:
        return _open_session(self._platform, request, reverse_direction)

    async def message_depart(self, message: Message) -> None:
        await _message_depart(self._platform, message)

    async def message_arrive(self, message: Message) -> None:
        await _message_arrive(self._platform, message)

# ----------------------------------------------------------------------------------------------------------------------
# Free function implementations of the above class. It is being done this way to shut up the type checking and to
# overcome python's limitation on having a class implemented in multiple files.
def _open_session(self: CYSTPlatform, message: Message, reverse_direction: bool) -> Session:
    return self._network_configuration.create_session_from_message(message, reverse_direction)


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
        # The request travels from its sender's node, as the core recorded the sender
        requester = Requester.parse(message.platform_specific["caller_id"])
        message.src_service = requester.service_id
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
        # New request with session should follow the session first
        # Response should either follow newly established session, or route to session endpoint
        if message.type == MessageType.REQUEST and message.session:
            transit.follow()
            message.fill_src_ip(transit.path[0].src.ip)
        elif message.type == MessageType.RESPONSE:
            if message.session and transit.current == SessionImpl.cast_from(message.session).endpoint:
                transit.enter_session()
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

# ----------------------------------------------------------------------------------------------------------------------
# A message's travel is a series of visits to nodes. At each visit, the message arrives at the node (or is leaving the
# node it was sent from), passes the node's traffic processors once, and is then delivered there, forwarded, or
# dropped. Forwarding schedules its departure; departing takes it over the link to the next node, where it arrives.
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


async def _message_arrive(self: CYSTPlatform, message: Message) -> None:
    """
    The message is at a node: arriving there, or leaving the node it was sent from. It passes the node's traffic
    processors, and is then delivered, forwarded, or dropped.
    """
    message = MessageImpl.cast_from(message)
    transit = message.transit
    node: NodeImpl = self._network.get_node_by_id(transit.current.id)
    is_router = node.type == "Router"
    message_type = str(message.type.name).lower()

    # 1. Where the message is for this node
    session_end = _session_end(node, message)
    if not transit.sent:
        point = TrafficPoint.OUTGOING
    elif transit.in_session:
        # In its session, a message passes, even through the node it is addressed to: the session decides its path.
        point = TrafficPoint.FORWARDED
    elif is_local(node, message.dst_ip):
        point = TrafficPoint.INCOMING
    else:
        point = TrafficPoint.FORWARDED
    # Forwarded because its session decides its path: in the session, or leaving it at its end
    session_forwarded = point == TrafficPoint.FORWARDED and (transit.in_session or session_end)

    self._message_log.debug(f"A {message_type} at a node {node.id} ({point.name.lower()}). {message}")

    # A router decreases the TTL of a message it forwards, before anything else
    if is_router and point == TrafficPoint.FORWARDED and transit.decrease_ttl() == 0:
        _reply_from_network(self, message, "TTL expired", ROUTER_TIME)
        return

    # On the wire, a request forwarded at the end of its session leaves from the node's own address, as from a pivot.
    # The receiver still sees the session's originator as the source.
    if message.type == MessageType.REQUEST and point == TrafficPoint.FORWARDED and session_end and \
            not transit.in_session:
        _, port = node.gateway(message.dst_ip)
        transit.set_wire_src_ip(node.interfaces[port].ip)

    # 2. The node's traffic processors. Old-style ones (process_message) see requests at every node, and responses
    #    except where they start and where their session decides their path through an ordinary node, as before the
    #    processors were unified. Until the firewall becomes a TrafficProcessor.
    if point == TrafficPoint.OUTGOING:
        legacy = message.type == MessageType.REQUEST
    else:
        legacy = message.type == MessageType.REQUEST or is_router or not session_forwarded
    result, delay, rewritten = await process_traffic(self, node, message, point, legacy=legacy)
    if not result:
        return

    # 3. Resolution, by where the message goes after the processors: they may have changed it, e.g., a load balancer
    #    rewriting the destination of a request addressed to it.
    if point == TrafficPoint.OUTGOING:
        # The first hop was chosen when the message was sent
        self._message_log.debug(f"Sending a message: {str(message)}")
        transit.mark_sent()
        _schedule_departure(self, message, delay)
    elif not transit.in_session and is_local(node, message.dst_ip):
        _deliver(self, node, message, delay)
    else:
        if is_router:
            delay += ROUTER_TIME
        # A message the processors sent away from the node is forwarded, as one they rewrote
        rewritten = rewritten or point == TrafficPoint.INCOMING
        chosen, failure = _choose_next_hop(self, node, message, session_end, rewritten)
        if chosen:
            _schedule_departure(self, message, delay)
        elif failure:
            _reply_from_network(self, message, failure, delay)
        else:
            self._message_log.debug(f"Dropping an unresolved {message_type} on a node {node.id}. {message}")
            send_drop_response(self, message, delay)


def _session_end(node: NodeImpl, message: MessageImpl) -> bool:
    """Whether the node is an end of the message's session."""
    if not message.session:
        return False
    session = SessionImpl.cast_from(message.session)
    return node.id in (session.endpoint.id, session.startpoint.id)


def _choose_next_hop(self: CYSTPlatform, node: NodeImpl, message: MessageImpl, session_end: bool,
                     rewritten: bool) -> Tuple[bool, Optional[str]]:
    """
    Chooses the next hop of a message forwarded by the node:

    - a message in its session follows the session; a response follows its request's way back,
    - a router routes a request by its routing table,
    - another node routes a request by its gateway, when the request leaves its session here, or when the node's traffic
      processors changed where it goes. Otherwise, the request isn't the node's to forward.

    :return: Whether the next hop is chosen, and if not, the failure to reply with. No failure means that nobody
        resolves the message.
    """
    transit = message.transit

    if transit.in_session or message.type == MessageType.RESPONSE:
        if not transit.can_follow():
            return False, None
        transit.follow()
        return True, None

    if node.type == "Router":
        router = Router.cast_from(node)
        port, failure = router.route(message)
        if failure:
            return False, failure
        transit.route(Endpoint(router.id, port, router.interfaces[port].ip), router.interfaces[port].endpoint)
        return True, None

    if session_end or rewritten:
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
