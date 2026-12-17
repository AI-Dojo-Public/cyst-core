from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Dict, List, Optional, Tuple

from netaddr import IPAddress

from cyst.api.environment.message import MessageType
from cyst.api.environment.platform_interface import Sender
from cyst.api.network.session import Session, SessionKind

from cyst.platform.network.elements import Endpoint, Hop
from cyst.platform.network.session import SessionImpl

# The TTL a message starts its travel with.
DEFAULT_TTL = 64


@dataclass
class Addressing:
    """The addressing of a message: as its sender gave it, or as it is at a point of its path."""
    src_ip: Optional[IPAddress] = None
    src_service: str = ""
    dst_ip: Optional[IPAddress] = None
    dst_service: str = ""

    def swapped(self) -> Addressing:
        return Addressing(self.dst_ip, self.dst_service, self.src_ip, self.src_service)


@dataclass
class Layer:
    """
    One layer of a message's addressing. The bottom layer is the message's own addressing. A message in a session is
    in one tunnel per session, and each tunnel adds a layer: it spans the hops from where the message entered the
    tunnel to the session's end, where the message leaves it.
    """
    addressing: Addressing
    session: Optional[SessionImpl] = None
    # The hops the layer spans, and the hops left until its end
    span: int = 0
    remaining: int = 0
    # The tunnel's hops the message has yet to follow, if the tunnel decides the message's path: a tunnel a gateway put
    # a routed message into. None if something else does (the message's own session).
    path: Optional[List[Hop]] = None

    @property
    def kind(self) -> Optional[SessionKind]:
        return self.session.kind if self.session else None


@dataclass
class TunnelExit:
    """
    A request leaving a tunnel at its session's end: where on its way it happened, and the tunnel's layer. The response
    to the request undoes the exit at the same node: it enters the tunnel again.
    """
    # The number of hops the request had taken
    position: int
    # The tunnel's layer, as it was when the request arrived at the session's end
    layer: Layer
    # If the session's end forwarded the request as itself (a proxy), the source it replaced. The response gets it back
    # as its destination.
    replaced: Optional[Tuple[IPAddress, str]] = None


def session_chain(session: Session) -> List[SessionImpl]:
    """The sessions a message in the session travels through, in the order it walks them: the outermost parent first."""
    chain = []
    s: Optional[SessionImpl] = SessionImpl.cast_from(session)
    while s:
        chain.insert(0, s)
        s = SessionImpl.cast_from(s.parent) if s.parent else None
    return chain


class Transit:
    """
    The travel of a message through the simulation: where it is, where it goes next, the way it came, and the
    addressing it carries there. Owned by the platform; agents and traffic processors never see it.

    The addressing is a stack of layers, and everyone on the path sees the top one. A request in a session enters one
    tunnel per session when it leaves its sender, each adding a layer, and leaves each tunnel at its session's end. A
    response walks its request's path back: it enters the tunnels again where its request left them, and leaves them at
    the requester.

    The next hop is chosen in one of two ways:

    - `route`: a hop chosen by routing (a gateway, a router's routing table, localhost). Only requests are routed.
    - `follow`: the next hop of the message's plan. A request with a session follows the session's path, its parents
      first. A response retraces its request's path.

    The class has sections for what concerns both kinds of message, only requests, and only responses.
    """

    def __init__(self, type: MessageType, addressing: Addressing, origin: Endpoint,
                 requester: Optional[Sender]) -> None:
        self._type = type
        self._layers: List[Layer] = [Layer(addressing)]
        self._requester = requester

        self._origin = origin
        self._current = origin
        self._next_hop: Optional[Endpoint] = None
        self._path: List[Hop] = []
        self._hops = 0

        self._sent = False
        self._ttl = DEFAULT_TTL

        # A request's session, its session's hops (the parents' first) and how many it has followed, the hops it was
        # routed through, where it left tunnels, and whether it entered a tunnel at the node it is at
        self._session: Optional[Session] = None
        self._session_hops: List[Hop] = []
        self._session_followed = 0
        self._routed: List[Hop] = []
        # The hops a request is yet to take through a switched segment, to the next node that isn't a switch
        self._link: List[Hop] = []
        self._tunnel_exits: List[TunnelExit] = []
        self._entered_tunnel_here = False
        # Whether traffic processors are processing the request, and whether one of them replied (see traffic.py)
        self.processing = False
        self.replied = False

        # A response's request (its transit and its addressing as its sender gave it), the request's hops it has yet to
        # walk back, in the order it walks them, and, by the response's position, the request's tunnel exits to undo
        self._request: Optional[Transit] = None
        self._request_intent: Optional[Addressing] = None
        self._retrace: List[Hop] = []
        self._exits_to_undo: Dict[int, List[TunnelExit]] = {}

    # ==================================================================================================================
    # Both requests and responses
    # ==================================================================================================================
    # Addressing
    @property
    def addressing(self) -> Addressing:
        """The addressing the message carries at the point of its path it has reached: the top layer."""
        return self._layers[-1].addressing

    @property
    def inner(self) -> Addressing:
        """The message's own addressing, under every layer."""
        return self._layers[0].addressing

    def set_src_ip(self, value: IPAddress) -> None:
        self.addressing.src_ip = value

    @property
    def requester(self) -> Optional[Sender]:
        return self._requester

    # ------------------------------------------------------------------------------------------------------------------
    # Tunnels
    @property
    def in_tunnel(self) -> bool:
        """Whether the message is in a session's tunnel."""
        return len(self._layers) > 1

    @property
    def tunnel_sessions(self) -> List[SessionImpl]:
        """The sessions whose tunnels the message is in where it is, the outermost first: nested, as an onion."""
        return [layer.session for layer in reversed(self._layers[1:]) if layer.session is not None]

    @property
    def tunnel_session(self) -> Optional[SessionImpl]:
        """The session whose tunnel the message is in where it is, the top one; None outside tunnels."""
        return self._layers[-1].session if self.in_tunnel else None

    @property
    def tunnel_kind(self) -> Optional[SessionKind]:
        """The kind of the session whose tunnel the message is in where it is, the top one; None outside tunnels."""
        return self._layers[-1].kind if self.in_tunnel else None

    def enter_tunnel(self, layer: Layer) -> None:
        """The message enters a tunnel: the tunnel's layer is on top from now on."""
        self._layers.append(layer)

    def tunnel_ends_here(self) -> bool:
        """Whether the message is in a tunnel, and has reached the tunnel's end (its session's end)."""
        top = self._layers[-1]
        return top.session is not None and top.remaining == 0

    def leave_tunnel(self) -> Layer:
        """
        The message leaves the tunnel ending here: the tunnel's layer is removed. A request remembers the exit, for its
        response.

        :return: The tunnel's layer.
        """
        layer = self._layers.pop()
        if self._type == MessageType.REQUEST:
            self._tunnel_exits.append(TunnelExit(self._hops, replace(layer, addressing=replace(layer.addressing))))
        return layer

    # ------------------------------------------------------------------------------------------------------------------
    # Where
    @property
    def origin(self) -> Endpoint:
        return self._origin

    def set_origin(self, value: Endpoint) -> None:
        # Setting the origin moves the message there
        self._origin = value
        self._current = value

    @property
    def current(self) -> Endpoint:
        return self._current

    @property
    def next_hop(self) -> Optional[Endpoint]:
        return self._next_hop

    @property
    def path(self) -> List[Hop]:
        """Every hop the message has taken or is about to take."""
        return self._path

    @property
    def hops(self) -> int:
        """The number of hops the message has taken."""
        return self._hops

    @property
    def sent(self) -> bool:
        return self._sent

    def mark_sent(self) -> None:
        self._sent = True

    @property
    def ttl(self) -> int:
        return self._ttl

    def decrease_ttl(self) -> int:
        self._ttl -= 1
        return self._ttl

    # ------------------------------------------------------------------------------------------------------------------
    # Moving
    def follow(self) -> None:
        """
        Takes the next hop of the message's plan. A request follows a tunnel a gateway put it into, or its session; a
        response walks its request's path back.
        """
        if self._type == MessageType.RESPONSE:
            self._walk_back()
        else:
            self._follow_plan()

    def can_follow(self) -> bool:
        """
        Whether the message's plan has a next hop: for a request, more of a tunnel a gateway put it into, or of its
        session; for a response, more of its request's path to walk back.
        """
        if self._type == MessageType.RESPONSE:
            return bool(self._retrace)
        return bool(self._planned_hops())

    def hop(self) -> None:
        """Moves the message to its next hop."""
        self._current = self._next_hop
        self._hops += 1
        self._entered_tunnel_here = False
        for layer in self._layers[1:]:
            layer.remaining -= 1

    # ==================================================================================================================
    # Requests
    # ==================================================================================================================
    @staticmethod
    def for_request(addressing: Addressing, origin: Endpoint, session: Optional[Session],
                    requester: Sender) -> Transit:
        """A request starts at its sender's node, with the addressing its sender gave."""
        transit = Transit(MessageType.REQUEST, replace(addressing), origin, requester)
        transit._session = session
        if session:
            transit._session_hops = list(SessionImpl.cast_from(session).forward_iterator)
        return transit

    def session_tunnels(self) -> List[Layer]:
        """
        The tunnels a request in a session enters when it leaves its sender, the innermost first: one per session it
        travels through, as its layer. Each goes from the sender to its session's end, and spans the hops to there.
        """
        layers = []
        if self._session:
            span = 0
            for s in session_chain(self._session):
                span += len(s.path_id)
                layers.insert(0, Layer(Addressing(self.inner.src_ip, s.src_service, s.endpoint.ip, s.dst_service),
                                       s, span, span))
        return layers

    def forward_as(self, src_ip: IPAddress, src_service: str) -> None:
        """
        The end of a proxy session, where the request just left the tunnel, forwards the request as itself: from its
        own address and service. The replaced source is remembered with the tunnel exit, for the response.
        """
        self._tunnel_exits[-1].replaced = (self.addressing.src_ip, self.addressing.src_service)
        self.addressing.src_ip = src_ip
        self.addressing.src_service = src_service

    @property
    def routed(self) -> List[Hop]:
        """The hops the request was routed through, i.e., taken outside its session."""
        return self._routed

    def route_link(self, hops: List[Hop]) -> None:
        """
        Takes the first of the hops chosen by routing to the next node that isn't a switch; the rest are taken at the
        switches on the way (see :func:`follow_link`).
        """
        self.route(hops[0].src, hops[0].dst)
        self._link = list(hops[1:])

    @property
    def on_link(self) -> bool:
        """Whether the request is on its way through a switched segment, at a switch."""
        return bool(self._link)

    def follow_link(self) -> None:
        """Takes the next hop through the switched segment."""
        hop = self._link.pop(0)
        self.route(hop.src, hop.dst)

    def route(self, src: Endpoint, dst: Endpoint) -> None:
        """Takes a hop chosen by routing. Responses aren't routed; they walk their request's path back."""
        if self._type != MessageType.REQUEST:
            raise RuntimeError(f"Attempting to route a {self._type.name.lower()}; only requests are routed.")
        hop = Hop(src, dst)
        self._path.append(hop)
        self._routed.append(hop)
        self._next_hop = dst

    def enter_tunnel_on_the_way(self, session: SessionImpl) -> bool:
        """
        A gateway puts the request, which is passing through it, into a tunnel starting at the gateway. A request routed
        so far follows the tunnel's path; a request whose path is decided (by its session, or by another tunnel it
        entered here) keeps it, and the tunnel spans the hops to its end along it.

        :return: Whether the request entered the tunnel: not if its decided path doesn't pass the tunnel's end.
        """
        tunnel_hops = list(session.forward_iterator)
        planned = self._planned_hops()
        if planned:
            ends = [i for i, hop in enumerate(planned) if hop.dst.id == session.endpoint.id]
            if not ends:
                return False
            span, path = ends[0] + 1, None
        else:
            span, path = len(tunnel_hops), tunnel_hops
        self.enter_tunnel(Layer(Addressing(tunnel_hops[0].src.ip, session.src_service, session.endpoint.ip,
                                           session.dst_service), session, span, span, path))
        self._entered_tunnel_here = True
        return True

    @property
    def entered_tunnel_here(self) -> bool:
        """Whether a gateway put the request into a tunnel at the node it is at."""
        return self._entered_tunnel_here

    def _planned_hops(self) -> List[Hop]:
        """
        The hops the request is yet to follow: of the topmost tunnel with a path of its own (one a gateway put the
        request into), or of its session. Empty if the request is routed.
        """
        for layer in reversed(self._layers):
            if layer.path is not None:
                return layer.path
        return self._session_hops[self._session_followed:]

    def _follow_plan(self) -> None:
        for layer in reversed(self._layers):
            if layer.path is not None:
                if not layer.path:
                    raise RuntimeError("The request has no next hop to follow: it has followed its tunnel to the end.")
                hop = layer.path.pop(0)
                break
        else:
            if self._session_followed == len(self._session_hops):
                raise RuntimeError("The request has no next hop to follow: it has no session, or has walked it to "
                                   "the end.")
            hop = self._session_hops[self._session_followed]
            self._session_followed += 1

        self._next_hop = hop.dst
        # The first hop of a request starts from the interface of the session's start
        if self._current.port == -1:
            self.set_origin(hop.src)
        self._path.append(Hop(hop.src, hop.dst))

    # ==================================================================================================================
    # Responses
    # ==================================================================================================================
    @staticmethod
    def for_response(addressing: Addressing, request: Transit, request_intent: Addressing) -> Transit:
        """
        A response starts where its request is, and walks back the hops the request took to there. If the request is
        in a tunnel there (a response created on the way, e.g., a router's failure), the response is in the same
        tunnels, reversed, each over the hops the request has walked in it.
        """
        transit = Transit(MessageType.RESPONSE, replace(addressing), request.current, request.requester)
        transit._request = request
        transit._request_intent = replace(request_intent)

        position = request.hops
        transit._retrace = list(reversed(request.path[:position]))
        for layer in request._layers[1:]:
            walked = layer.span - layer.remaining
            if walked:
                transit._layers.append(Layer(layer.addressing.swapped(), layer.session, walked, walked))
        # The response reaches the node of a tunnel exit after as many hops as the request had taken from there to
        # where the response starts. Where the request left several tunnels at one node, the last exit is undone first.
        for tunnel_exit in request._tunnel_exits:
            transit._exits_to_undo.setdefault(position - tunnel_exit.position, []).insert(0, tunnel_exit)
        return transit

    @property
    def request(self) -> Optional[Transit]:
        """The transit of the request the response answers."""
        return self._request

    @property
    def request_intent(self) -> Optional[Addressing]:
        """The addressing of the request the response answers, as the request's sender gave it."""
        return self._request_intent

    def tunnel_exits_to_undo(self) -> List[TunnelExit]:
        """
        The tunnels the request left at the node the response is at. The response enters them again here, undoing the
        exits in the reverse order.
        """
        return self._exits_to_undo.pop(self._hops, [])

    def undo_tunnel_exit(self, tunnel_exit: TunnelExit) -> None:
        """
        The response enters the tunnel its request left here, in the reverse direction. If the session's end forwarded
        the request as itself (a proxy), the response first gets back the source the end replaced, as its destination.
        """
        if tunnel_exit.replaced:
            self.addressing.dst_ip, self.addressing.dst_service = tunnel_exit.replaced
        layer = tunnel_exit.layer
        self.enter_tunnel(Layer(layer.addressing.swapped(), layer.session, layer.span, layer.span))

    def _walk_back(self) -> None:
        if not self._retrace:
            raise RuntimeError("The response has no next hop to follow: it has walked its request's path back.")
        hop = self._retrace.pop(0)
        self._next_hop = hop.src
        self._path.append(Hop(self._current, hop.src))
