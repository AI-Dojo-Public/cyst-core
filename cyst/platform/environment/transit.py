from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Iterator, List, Optional

from netaddr import IPAddress

from cyst.api.environment.message import MessageType
from cyst.api.network.session import Session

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


@dataclass(frozen=True)
class Requester:
    """The service that sent a request: of a request, its sender; of a response, the service it goes back to."""
    node_id: str
    service_id: str

    @staticmethod
    def parse(caller_id: str) -> Requester:
        node_id, service_id = caller_id.split(".")
        return Requester(node_id, service_id)


class Transit:
    """
    The travel of a message through the simulation: where it is, where it goes next, the way it came, and the
    addressing it carries there. Owned by the platform; agents and traffic processors never see it.

    A request gets its transit when it is sent. A response gets one when it is created, from its request's transit: it
    starts where the request is, and its plan is to retrace the request's way back.

    The next hop is chosen in one of two ways:

    - `route`: a hop chosen by routing (a gateway, a router's routing table, localhost). Only requests are routed.
    - `follow`: the next hop of the message's plan. A request with a session follows the session's path, its parents
      first. A response retraces the hops its request was routed through, backwards, then follows its session back.
    """

    def __init__(self, type: MessageType, addressing: Addressing, origin: Endpoint, session: Optional[Session],
                 requester: Optional[Requester], retrace: Optional[List[Hop]] = None,
                 request: Optional[Transit] = None, request_intent: Optional[Addressing] = None) -> None:
        self._type = type
        self._addressing = addressing
        self._wire_src_ip: Optional[IPAddress] = None

        self._origin = origin
        self._current = origin
        self._next_hop: Optional[Endpoint] = None
        self._path: List[Hop] = []
        self._routed: List[Hop] = []

        self._session = session
        self._session_iterator: Optional[Iterator[Hop]] = None
        self._in_session = False
        # Responses: the hops to walk back before following the session, in the order they are walked
        self._retrace: List[Hop] = list(retrace) if retrace else []

        self._sent = False
        self._ttl = DEFAULT_TTL

        self._requester = requester
        # Responses: the transit of the request, and the request's addressing as its sender gave it
        self._request = request
        self._request_intent = request_intent

        # Requests: whether traffic processors are processing it, and whether one of them replied (see traffic.py)
        self.processing = False
        self.replied = False

    @staticmethod
    def for_request(addressing: Addressing, origin: Endpoint, session: Optional[Session],
                    requester: Requester) -> Transit:
        return Transit(MessageType.REQUEST, replace(addressing), origin, session, requester)

    @staticmethod
    def for_response(addressing: Addressing, session: Optional[Session], request: Transit,
                     request_intent: Addressing) -> Transit:
        # A copy of the request's routed hops, walked back from the last one. The response starts where the request
        # is, and each step goes to the start of the hop the request took.
        return Transit(MessageType.RESPONSE, replace(addressing), request.current, session, request.requester,
                       retrace=list(reversed(request._routed)), request=request,
                       request_intent=replace(request_intent))

    # ------------------------------------------------------------------------------------------------------------------
    # Addressing
    @property
    def addressing(self) -> Addressing:
        """The addressing the message carries at the point of its path it has reached."""
        return self._addressing

    def set_src_ip(self, value: IPAddress) -> None:
        self._addressing.src_ip = value
        self._wire_src_ip = None

    @property
    def wire_src_ip(self) -> Optional[IPAddress]:
        # The source address of the message as it is on the wire now, which routers evaluate. It differs from src_ip
        # only after the message was forwarded at the end of a session, from the forwarding node's address.
        return self._wire_src_ip or self._addressing.src_ip

    def set_wire_src_ip(self, value: IPAddress) -> None:
        self._wire_src_ip = value

    @property
    def request_intent(self) -> Optional[Addressing]:
        """Responses: the addressing of their request as its sender gave it."""
        return self._request_intent

    # ------------------------------------------------------------------------------------------------------------------
    # Who
    @property
    def requester(self) -> Optional[Requester]:
        return self._requester

    @property
    def request(self) -> Optional[Transit]:
        """Responses: the transit of their request."""
        return self._request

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
    def routed(self) -> List[Hop]:
        """The hops the message was routed through, i.e., taken outside its session."""
        return self._routed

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
    def route(self, src: Endpoint, dst: Endpoint) -> None:
        """Takes a hop chosen by routing. Responses aren't routed; they follow their plan."""
        if self._type != MessageType.REQUEST:
            raise RuntimeError(f"Attempting to route a {self._type.name.lower()}; only requests are routed.")
        hop = Hop(src, dst)
        self._path.append(hop)
        self._routed.append(hop)
        self._next_hop = dst

    def follow(self) -> None:
        """Takes the next hop of the message's plan: the hops to retrace, then the session."""
        if self._retrace and not self._in_session:
            hop = self._retrace.pop(0)
            self._next_hop = hop.src
            self._path.append(Hop(self._current, hop.src))
            return

        if not self._session:
            raise RuntimeError("The message has no next hop to follow: no hops to retrace, and no session.")

        if not self._session_iterator:
            session = SessionImpl.cast_from(self._session)
            if self._type == MessageType.REQUEST:
                self._session_iterator = session.forward_iterator
            elif self._type == MessageType.RESPONSE:
                self._session_iterator = session.reverse_iterator
            else:
                raise RuntimeError("Attempting to send a message other than a request or a response through a session.")
            self._in_session = True

        try:
            hop = next(self._session_iterator)
        except StopIteration:
            raise RuntimeError("The message has no next hop to follow: it has walked its session to the end.")

        self._next_hop = hop.dst
        # A message entering a session from its sender moves to the session's start
        if self._current.port == -1:
            self.set_origin(hop.src)
        self._path.append(Hop(hop.src, hop.dst))

        # The message leaves the session at its end: the end node for a request, the start node for a response.
        session = SessionImpl.cast_from(self._session)
        end = session.endpoint if self._type == MessageType.REQUEST else session.startpoint
        if self._next_hop.id == end.id:
            self._in_session = False

    def can_follow(self) -> bool:
        """Whether the plan may have a next hop: hops to retrace, or a session."""
        return bool(self._retrace) or self._session is not None

    @property
    def in_session(self) -> bool:
        """Whether the message is in its session, i.e., the next hop it follows is the session's."""
        return self._in_session

    def enter_session(self) -> None:
        """For a response starting at its session's end: it follows the session back at once."""
        self._in_session = True

    def hop(self) -> None:
        """Moves the message to its next hop."""
        self._current = self._next_hop
