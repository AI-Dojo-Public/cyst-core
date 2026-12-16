"""
How messages travel in sessions. A session is a tunnel: on its path, a message in it carries the session's addressing,
and its own appears only where the session ends.

Observed through traffic processors: a probe on every node, the router included, records each message it sees, where
it sees it, and the addressing it carries there. A trace is the message's way as the nodes on it saw it.

- a request outside a session is routed; its response retraces the request's path,
- a request in a session leaves its sender wrapped in the session, from the sender to the session's end, and walks the
  session's path, its parent's first, each parent a tunnel around its child,
- at the end of a proxy session (the default kind), the tunnel arrives, and the request is delivered there or made
  anew from the end's address and service, routed on, even back to a node it passed. The destination sees the
  session's end,
- at the end of a routed session (a VPN), the tunnel arrives, and the request, unwrapped, passes the end and is routed
  on with the source it had in the tunnel,
- a response retraces its request's way, wrapped where its request was unwrapped; its requester gets it with its own
  addressing: from the destination the request was sent to,
- only a service on a session's start node can send through the session,
- a session opened from a request (`open_session`) takes the path the request took outside sessions, with the request's
  session as its parent; `reverse_direction` turns it around, so that it starts where the request ended,
- the time an exchange takes is the sum of its hops' delays.
"""
import unittest
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, RouterConfig, PassiveServiceConfig, ActiveServiceConfig, \
    InterfaceConfig, ConnectionConfig, AccessLevel
from cyst.api.environment.environment import Environment
from cyst.api.environment.message import Message, MessageType, Request, Response, Status, StatusOrigin, StatusValue
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import ActiveServiceDescription, Service
from cyst.api.network.session import Session, SessionKind
from cyst.api.logic.metadata import Depth
from cyst.api.network.traffic import TrafficProcessor, TrafficControl, TrafficPoint
from cyst.api.utils.duration import Duration, secs

from cyst_services.scripted_actor.main import ScriptedActorControl

CLIENT_IP = IPAddress("10.0.0.2")
PIVOT_IP = IPAddress("10.0.1.2")
TARGET_IP = IPAddress("10.0.1.3")
FAR_IP = IPAddress("10.0.2.2")
# The router's addresses in the client's subnet and in the pivot's and target's subnet
ROUTER_0_IP = IPAddress("10.0.0.1")
ROUTER_1_IP = IPAddress("10.0.1.1")

OUT = TrafficPoint.OUTGOING
IN = TrafficPoint.INCOMING
FWD = TrafficPoint.FORWARDED
REQ = MessageType.REQUEST
RES = MessageType.RESPONSE


@dataclass(frozen=True)
class Sighting:
    """A message as a node saw it."""
    node: str
    point: TrafficPoint
    type: MessageType
    src_ip: IPAddress
    src_service: str
    dst_ip: IPAddress
    dst_service: str
    time: float


TRACE: List[Sighting] = []


class Probe(TrafficProcessor):
    # It records the services
    depth = Depth.TRANSPORT

    def __init__(self, msg: EnvironmentMessaging, res: EnvironmentResources, id: str, args: Optional[Dict[str, Any]]):
        self._node = id.split(".")[0]
        self._clock = res.clock

    async def run(self) -> None:
        pass

    async def process_message(self, message: Message) -> None:
        pass

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        TRACE.append(Sighting(self._node, control.point, message.type, message.src_ip, message.src_service,
                              message.dst_ip, message.dst_service, self._clock.current_time()))
        return True, secs(0)


def leg(type: MessageType, nodes: List[str], src_ip: IPAddress, dst_ip: IPAddress, first: TrafficPoint = OUT,
        last: TrafficPoint = IN) -> List[Tuple]:
    """
    The sightings of a message carrying one addressing through the nodes: `first` at the first node (by default,
    leaving it), forwarded through the ones in between, `last` at the last one (by default, arriving).
    """
    points = [first] + [FWD] * (len(nodes) - 2) + [last]
    return [(node, point, type, src_ip, dst_ip) for node, point in zip(nodes, points)]


def exchange(nodes: List[str], src_ip: IPAddress, dst_ip: IPAddress) -> List[Tuple]:
    """A request travelling through the nodes without a session, and its response travelling back."""
    return leg(REQ, nodes, src_ip, dst_ip) + leg(RES, nodes[::-1], dst_ip, src_ip)


# ----------------------------------------------------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------------------------------------------------
def probe(node: str) -> ActiveServiceConfig:
    return ActiveServiceConfig(type="test_session_probe", name="probe", owner="root", access_level=AccessLevel.ELEVATED,
                               id=f"{node}.probe")


def actor(node: str, name: str) -> ActiveServiceConfig:
    return ActiveServiceConfig(type="scripted_actor", name=name, owner=name, access_level=AccessLevel.LIMITED,
                               id=f"{node}.{name}")


def passive(name: str) -> PassiveServiceConfig:
    return PassiveServiceConfig(name=name, owner="root", version="1.0.0", local=False, access_level=AccessLevel.LIMITED)


def create_configuration() -> List:
    """
    A client, a pivot and a target in two subnets of one router, and a far node in a third. Without firewall rules,
    everything passes the router. Routed, the client reaches the target and the far node directly, not through the
    pivot.
    """
    def node(id: str, ip: IPAddress, net: str, active=None, passive=None) -> NodeConfig:
        return NodeConfig(active_services=active or [], passive_services=passive or [], shell="",
                          traffic_processors=[probe(id)], interfaces=[InterfaceConfig(ip, IPNetwork(net))], id=id)

    client = node("client", CLIENT_IP, "10.0.0.0/24", active=[actor("client", "attacker")])
    pivot = node("pivot", PIVOT_IP, "10.0.1.0/24", active=[actor("pivot", "opener")], passive=[passive("ssh")])
    target = node("target", TARGET_IP, "10.0.1.0/24", active=[actor("target", "opener")], passive=[passive("web")])
    far = node("far", FAR_IP, "10.0.2.0/24", passive=[passive("web")])

    router = RouterConfig(
        interfaces=[
            InterfaceConfig(ROUTER_0_IP, IPNetwork("10.0.0.0/24"), index=0),
            InterfaceConfig(ROUTER_1_IP, IPNetwork("10.0.1.0/24"), index=1),
            InterfaceConfig(ROUTER_1_IP, IPNetwork("10.0.1.0/24"), index=2),
            InterfaceConfig(IPAddress("10.0.2.1"), IPNetwork("10.0.2.0/24"), index=3),
        ],
        traffic_processors=[probe("router")],
        id="router",
    )

    return [client, pivot, target, far, router,
            ConnectionConfig(client, 0, router, 0),
            ConnectionConfig(pivot, 0, router, 1),
            ConnectionConfig(target, 0, router, 2),
            ConnectionConfig(far, 0, router, 3)]


class SessionTestCase(unittest.TestCase):

    def setUp(self) -> None:
        TRACE.clear()
        self._env = Environment.create()
        # Bypassing private guards, like test_traffic_processing.py does.
        self._env._service_store.add_service(ActiveServiceDescription("test_session_probe", "0.7.0", "Records traffic", Probe, frozenset()))
        self._env.configure(*create_configuration())
        # Several exchanges per test: each run pauses on the response.
        for id in ("client.attacker", "pivot.opener", "target.opener"):
            self._env.control.add_pause_on_response(id)
        self._env.control.init()

        self._attacker = self.actor("client.attacker")
        self._echo = self._env.resources.action_store.get("cyst:test:echo_success")

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def actor(self, id: str) -> ScriptedActorControl:
        service = self._env.configuration.general.get_object_by_id(id, Service)
        return self._env.configuration.service.get_service_interface(service.active_service, ScriptedActorControl)

    def exchange(self, ip: IPAddress, service: str, session: Optional[Session] = None,
                 actor: Optional[ScriptedActorControl] = None) -> Response:
        """Sends an echo, runs until its response, and returns it. The trace then holds only this exchange."""
        actor = actor or self._attacker
        TRACE.clear()
        actor.execute_action(str(ip), service, self._echo, session=session)
        self._env.control.run()
        return actor.get_last_response()

    def send(self, ip: IPAddress, service: str, session: Optional[Session] = None,
             actor: Optional[ScriptedActorControl] = None) -> Response:
        """An exchange that succeeds."""
        response = self.exchange(ip, service, session, actor)
        self.assertEqual((response.status.origin, response.status.value), (StatusOrigin.SERVICE, StatusValue.SUCCESS),
                         str(response))
        return response

    def session(self, waypoints: List[str], src_service: str, dst_service: str, parent: Optional[Session] = None,
                kind: SessionKind = SessionKind.PROXY) -> Session:
        return self._env.configuration.network.create_session("attacker", waypoints, src_service=src_service,
                                                              dst_service=dst_service, parent=parent, kind=kind)

    def opens_sessions(self, id: str, reverse_direction: bool = False) -> None:
        """Makes the actor answer each request with a session opened from it."""
        def open_session_and_respond(messaging: EnvironmentMessaging, resources: EnvironmentResources,
                                     message: Message) -> None:
            request = message.cast_to(Request)
            session = messaging.open_session(request, reverse_direction)
            messaging.send_message(messaging.create_response(request, Status(StatusOrigin.SERVICE,
                                                                              StatusValue.SUCCESS), session=session))

        self.actor(id).set_request_callback(open_session_and_respond)

    def trace(self) -> List[Tuple]:
        return [(s.node, s.point, s.type, s.src_ip, s.dst_ip) for s in TRACE]

    def sighting(self, node: str, point: TrafficPoint, type: MessageType, index: int = 0) -> Sighting:
        """The node's `index`-th sighting of the kind."""
        return [s for s in TRACE if (s.node, s.point, s.type) == (node, point, type)][index]

    def duration(self) -> float:
        """From the request leaving its sender to its response arriving back."""
        return TRACE[-1].time - TRACE[0].time

    def assertResponse(self, response: Response, src: Tuple[IPAddress, str],
                       dst: Tuple[IPAddress, str] = (CLIENT_IP, "attacker")) -> None:
        self.assertEqual(((response.src_ip, response.src_service), (response.dst_ip, response.dst_service)),
                         (src, dst))


# ----------------------------------------------------------------------------------------------------------------------
# Configured sessions
# ----------------------------------------------------------------------------------------------------------------------
class ConfiguredSessionTest(SessionTestCase):
    """`s1`: client -> pivot. `s2`: pivot -> target, inside `s1`."""

    def setUp(self) -> None:
        super().setUp()
        self._s1 = self.session(["client", "router", "pivot"], "attacker", "ssh")
        self._s2 = self.session(["pivot", "router", "target"], "ssh", "web", parent=self._s1)

    def test_0000_without_a_session(self):
        response = self.send(TARGET_IP, "web")

        self.assertResponse(response, (TARGET_IP, "web"))
        self.assertIsNone(response.session)
        self.assertEqual(self.trace(), exchange(["client", "router", "target"], CLIENT_IP, TARGET_IP))

    def test_0001_to_the_session_end(self):
        # The tunnel arrives at the pivot, which is the destination
        response = self.send(PIVOT_IP, "ssh", self._s1)

        self.assertResponse(response, (PIVOT_IP, "ssh"))
        self.assertEqual(response.session, self._s1)
        self.assertEqual(self.trace(), exchange(["client", "router", "pivot"], CLIENT_IP, PIVOT_IP))

    def test_0002_the_session_end_forwards_as_itself(self):
        # The pivot and the target share a subnet: back through the router the tunnel came by
        response = self.send(TARGET_IP, "web", self._s1)

        self.assertResponse(response, (TARGET_IP, "web"))
        self.assertEqual(response.session, self._s1)
        self.assertEqual(self.trace(),
                         leg(REQ, ["client", "router", "pivot"], CLIENT_IP, PIVOT_IP) +
                         leg(REQ, ["pivot", "router", "target"], PIVOT_IP, TARGET_IP) +
                         leg(RES, ["target", "router", "pivot"], TARGET_IP, PIVOT_IP) +
                         leg(RES, ["pivot", "router", "client"], PIVOT_IP, CLIENT_IP))

    def test_0003_the_destination_sees_the_session_end(self):
        self.send(TARGET_IP, "web", self._s1)

        # The tunnel to the pivot's SSH, the request from the pivot's SSH, and the response to the pivot's SSH
        tunnel = self.sighting("router", FWD, REQ, 0)
        self.assertEqual(((tunnel.src_ip, tunnel.src_service), (tunnel.dst_ip, tunnel.dst_service)),
                         ((CLIENT_IP, "attacker"), (PIVOT_IP, "ssh")))
        seen = self.sighting("target", IN, REQ)
        self.assertEqual(((seen.src_ip, seen.src_service), (seen.dst_ip, seen.dst_service)),
                         ((PIVOT_IP, "ssh"), (TARGET_IP, "web")))
        answered = self.sighting("pivot", IN, RES)
        self.assertEqual(((answered.src_ip, answered.src_service), (answered.dst_ip, answered.dst_service)),
                         ((TARGET_IP, "web"), (PIVOT_IP, "ssh")))

    def test_0004_the_session_end_forwards_to_another_subnet(self):
        response = self.send(FAR_IP, "web", self._s1)

        self.assertResponse(response, (FAR_IP, "web"))
        self.assertEqual(self.trace(),
                         leg(REQ, ["client", "router", "pivot"], CLIENT_IP, PIVOT_IP) +
                         leg(REQ, ["pivot", "router", "far"], PIVOT_IP, FAR_IP) +
                         leg(RES, ["far", "router", "pivot"], FAR_IP, PIVOT_IP) +
                         leg(RES, ["pivot", "router", "client"], PIVOT_IP, CLIENT_IP))

    def test_0005_with_a_parent(self):
        # s2's tunnel inside s1's to the pivot, then from the pivot on its own
        response = self.send(TARGET_IP, "web", self._s2)

        self.assertResponse(response, (TARGET_IP, "web"))
        self.assertEqual(response.session, self._s2)
        self.assertEqual(self.trace(),
                         leg(REQ, ["client", "router", "pivot"], CLIENT_IP, PIVOT_IP) +
                         leg(REQ, ["pivot", "router", "target"], PIVOT_IP, TARGET_IP) +
                         leg(RES, ["target", "router", "pivot"], TARGET_IP, PIVOT_IP) +
                         leg(RES, ["pivot", "router", "client"], PIVOT_IP, CLIENT_IP))

    def test_0006_with_a_parent_the_session_end_forwards_as_itself(self):
        response = self.send(FAR_IP, "web", self._s2)

        self.assertResponse(response, (FAR_IP, "web"))
        self.assertEqual(self.trace(),
                         leg(REQ, ["client", "router", "pivot"], CLIENT_IP, PIVOT_IP) +
                         leg(REQ, ["pivot", "router", "target"], PIVOT_IP, TARGET_IP) +
                         leg(REQ, ["target", "router", "far"], TARGET_IP, FAR_IP) +
                         leg(RES, ["far", "router", "target"], FAR_IP, TARGET_IP) +
                         leg(RES, ["target", "router", "pivot"], TARGET_IP, PIVOT_IP) +
                         leg(RES, ["pivot", "router", "client"], PIVOT_IP, CLIENT_IP))

    def test_0007_the_destination_is_on_the_session_path(self):
        # Through the pivot in the tunnel to the target, and from the target back to the pivot
        response = self.send(PIVOT_IP, "ssh", self._s2)

        self.assertResponse(response, (PIVOT_IP, "ssh"))
        self.assertEqual(self.trace(),
                         leg(REQ, ["client", "router", "pivot"], CLIENT_IP, PIVOT_IP) +
                         leg(REQ, ["pivot", "router", "target"], PIVOT_IP, TARGET_IP) +
                         leg(REQ, ["target", "router", "pivot"], TARGET_IP, PIVOT_IP) +
                         leg(RES, ["pivot", "router", "target"], PIVOT_IP, TARGET_IP) +
                         leg(RES, ["target", "router", "pivot"], TARGET_IP, PIVOT_IP) +
                         leg(RES, ["pivot", "router", "client"], PIVOT_IP, CLIENT_IP))


class RoutedSessionTest(SessionTestCase):
    """A routed session, as a VPN: client -> pivot."""

    def setUp(self) -> None:
        super().setUp()
        self._vpn = self.session(["client", "router", "pivot"], "attacker", "ssh", kind=SessionKind.ROUTED)

    def test_0000_the_end_routes_the_request_on(self):
        # The request is on the client's stack before it is wrapped, and on the pivot's after it is unwrapped. The
        # target sees the client.
        response = self.send(TARGET_IP, "web", self._vpn)

        self.assertResponse(response, (TARGET_IP, "web"))
        self.assertEqual(self.trace(),
                         [("client", OUT, REQ, CLIENT_IP, TARGET_IP)] +
                         leg(REQ, ["client", "router", "pivot"], CLIENT_IP, PIVOT_IP) +
                         leg(REQ, ["pivot", "router", "target"], CLIENT_IP, TARGET_IP, first=FWD) +
                         leg(RES, ["target", "router", "pivot"], TARGET_IP, CLIENT_IP, last=FWD) +
                         leg(RES, ["pivot", "router", "client"], PIVOT_IP, CLIENT_IP) +
                         [("client", IN, RES, TARGET_IP, CLIENT_IP)])

    def test_0001_to_the_session_end(self):
        response = self.send(PIVOT_IP, "ssh", self._vpn)

        self.assertResponse(response, (PIVOT_IP, "ssh"))
        self.assertEqual(self.trace(),
                         [("client", OUT, REQ, CLIENT_IP, PIVOT_IP)] +
                         exchange(["client", "router", "pivot"], CLIENT_IP, PIVOT_IP)[:3] +
                         [("pivot", IN, REQ, CLIENT_IP, PIVOT_IP), ("pivot", OUT, RES, PIVOT_IP, CLIENT_IP)] +
                         leg(RES, ["pivot", "router", "client"], PIVOT_IP, CLIENT_IP) +
                         [("client", IN, RES, PIVOT_IP, CLIENT_IP)])


class SenderTest(SessionTestCase):

    def test_0000_only_from_the_session_start(self):
        # A session from the client to the pivot can't be used by the pivot
        self.opens_sessions("pivot.opener")
        session = self.send(PIVOT_IP, "opener").session

        response = self.exchange(CLIENT_IP, "attacker", session, actor=self.actor("pivot.opener"))

        self.assertEqual((response.status.origin, response.status.value), (StatusOrigin.NETWORK, StatusValue.FAILURE))
        self.assertEqual(self.trace(), [])


# ----------------------------------------------------------------------------------------------------------------------
# Sessions opened from requests
# ----------------------------------------------------------------------------------------------------------------------
class OpenedSessionTest(SessionTestCase):

    def test_0000_opened_from_a_request(self):
        self.opens_sessions("pivot.opener")

        response = self.send(PIVOT_IP, "opener")

        self.assertResponse(response, (PIVOT_IP, "opener"))
        self.assertEqual(self.trace(), exchange(["client", "router", "pivot"], CLIENT_IP, PIVOT_IP))
        session = response.session
        self.assertIsNone(session.parent)
        self.assertEqual(session.kind, SessionKind.PROXY)
        self.assertEqual(session.path, [(CLIENT_IP, ROUTER_0_IP), (ROUTER_1_IP, PIVOT_IP)])
        self.assertEqual((session.start, session.end), ((CLIENT_IP, "attacker"), (PIVOT_IP, "opener")))

        response = self.send(TARGET_IP, "web", session)

        self.assertResponse(response, (TARGET_IP, "web"))
        self.assertEqual(self.trace(),
                         leg(REQ, ["client", "router", "pivot"], CLIENT_IP, PIVOT_IP) +
                         leg(REQ, ["pivot", "router", "target"], PIVOT_IP, TARGET_IP) +
                         leg(RES, ["target", "router", "pivot"], TARGET_IP, PIVOT_IP) +
                         leg(RES, ["pivot", "router", "client"], PIVOT_IP, CLIENT_IP))

    def test_0001_opened_from_a_request_in_a_session(self):
        # The new session continues the request's session from where the request left it. The target opens it for the
        # client, although the request came from the pivot.
        self.opens_sessions("pivot.opener")
        self.opens_sessions("target.opener")
        s1 = self.send(PIVOT_IP, "opener").session

        response = self.send(TARGET_IP, "opener", s1)

        self.assertResponse(response, (TARGET_IP, "opener"))
        s2 = response.session
        self.assertEqual(s2.parent, s1)
        self.assertEqual(s2.path, [(PIVOT_IP, ROUTER_1_IP), (ROUTER_1_IP, TARGET_IP)])
        self.assertEqual((s2.start, s2.end), ((CLIENT_IP, "attacker"), (TARGET_IP, "opener")))

        response = self.send(FAR_IP, "web", s2)

        self.assertResponse(response, (FAR_IP, "web"))
        self.assertEqual(self.trace(),
                         leg(REQ, ["client", "router", "pivot"], CLIENT_IP, PIVOT_IP) +
                         leg(REQ, ["pivot", "router", "target"], PIVOT_IP, TARGET_IP) +
                         leg(REQ, ["target", "router", "far"], TARGET_IP, FAR_IP) +
                         leg(RES, ["far", "router", "target"], FAR_IP, TARGET_IP) +
                         leg(RES, ["target", "router", "pivot"], TARGET_IP, PIVOT_IP) +
                         leg(RES, ["pivot", "router", "client"], PIVOT_IP, CLIENT_IP))

    def test_0002_opened_in_reverse_direction(self):
        # A reverse shell: the target calls the client, and the client opens a session back to the target.
        self.opens_sessions("client.attacker", reverse_direction=True)

        response = self.send(CLIENT_IP, "attacker", actor=self.actor("target.opener"))

        self.assertResponse(response, (CLIENT_IP, "attacker"), (TARGET_IP, "opener"))
        self.assertEqual(self.trace(), exchange(["target", "router", "client"], TARGET_IP, CLIENT_IP))
        session = response.session
        self.assertIsNone(session.parent)
        self.assertEqual(session.path, [(CLIENT_IP, ROUTER_0_IP), (ROUTER_1_IP, TARGET_IP)])
        self.assertEqual((session.start, session.end), ((CLIENT_IP, "attacker"), (TARGET_IP, "opener")))

        response = self.send(FAR_IP, "web", session)

        self.assertResponse(response, (FAR_IP, "web"))
        self.assertEqual(self.trace(),
                         leg(REQ, ["client", "router", "target"], CLIENT_IP, TARGET_IP) +
                         leg(REQ, ["target", "router", "far"], TARGET_IP, FAR_IP) +
                         leg(RES, ["far", "router", "target"], FAR_IP, TARGET_IP) +
                         leg(RES, ["target", "router", "client"], TARGET_IP, CLIENT_IP))


# ----------------------------------------------------------------------------------------------------------------------
# Time
# ----------------------------------------------------------------------------------------------------------------------
class DurationTest(SessionTestCase):
    """How long an exchange takes."""

    def test_0000_durations(self):
        s1 = self.session(["client", "router", "pivot"], "attacker", "ssh")
        s2 = self.session(["pivot", "router", "target"], "ssh", "web", parent=s1)

        for name, ip, service, session, expected in [
            ("without a session", TARGET_IP, "web", None, 0.14),
            ("to the session end", PIVOT_IP, "ssh", s1, 0.14),
            ("the session end forwards", TARGET_IP, "web", s1, 0.26),
            ("with a parent, the session end forwards", FAR_IP, "web", s2, 0.38),
        ]:
            with self.subTest(name):
                self.send(ip, service, session)
                self.assertAlmostEqual(self.duration(), expected)


if __name__ == '__main__':
    unittest.main()
