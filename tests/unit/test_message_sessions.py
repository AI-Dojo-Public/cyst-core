"""
How messages travel in sessions, as of the start of the message-handling rework. The tests pin today's behaviour, so
that the rework (Transit, one arrival function, next-hop strategies) keeps it, or changes it on purpose.

Observed through traffic processors: a probe on every node, the router included, records each message it sees, where
it sees it, and its addressing there. A trace is the message's path as the nodes on it saw it.

- a request outside a session is routed; its response retraces the request's path,
- a request in a session follows the session's path, its parent's first; its response follows it back,
- at a session end that isn't the destination, the request leaves the session and is routed on, even back to a node it
  has passed; its response retraces that part, then re-enters the session,
- every node sees the addressing the sender gave, at every hop: forwarding at a session end doesn't change it,
- a session opened from a request (`open_session`) takes the path the request took outside sessions, with the request's
  session as its parent; `reverse_direction` turns it around, so that it starts where the request ended,
- the time an exchange takes is the sum of its hops' delays.

Not pinned: a request sent in a session by the session's far end. Today it leaves from the session's start instead.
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
from cyst.api.network.session import Session
from cyst.api.network.traffic import TrafficProcessor, TrafficControl, TrafficPoint

from cyst_services.scripted_actor.main import ScriptedActorControl

CLIENT_IP = IPAddress("10.0.0.2")
PIVOT_IP = IPAddress("10.0.1.2")
TARGET_IP = IPAddress("10.0.1.3")
FAR_IP = IPAddress("10.0.2.2")
# The router's addresses in the client's subnet and in the pivot's and target's subnet
ROUTER_0_IP = IPAddress("10.0.0.1")
ROUTER_1_IP = IPAddress("10.0.1.1")


@dataclass(frozen=True)
class Sighting:
    """A message as a node saw it."""
    node: str
    point: TrafficPoint
    type: MessageType
    src_ip: IPAddress
    dst_ip: IPAddress
    time: float


TRACE: List[Sighting] = []


class Probe(TrafficProcessor):

    def __init__(self, msg: EnvironmentMessaging, res: EnvironmentResources, id: str, args: Optional[Dict[str, Any]]):
        self._node = id.split(".")[0]
        self._clock = res.clock

    async def run(self) -> None:
        pass

    async def process_message(self, message: Message) -> Tuple[bool, int]:
        return True, 0

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, float]:
        TRACE.append(Sighting(self._node, control.point, message.type, message.src_ip, message.dst_ip,
                              self._clock.current_time()))
        return True, 0


def leg(type: MessageType, nodes: List[str], src_ip: IPAddress, dst_ip: IPAddress) -> List[Tuple]:
    """The sightings of a message travelling through the nodes: leaving the first, forwarded, arriving at the last."""
    points = [TrafficPoint.OUTGOING] + [TrafficPoint.FORWARDED] * (len(nodes) - 2) + [TrafficPoint.INCOMING]
    return [(node, point, type, src_ip, dst_ip) for node, point in zip(nodes, points)]


def exchange(nodes: List[str], src_ip: IPAddress, dst_ip: IPAddress) -> List[Tuple]:
    """A request travelling through the nodes, and its response travelling back."""
    return leg(MessageType.REQUEST, nodes, src_ip, dst_ip) + leg(MessageType.RESPONSE, nodes[::-1], dst_ip, src_ip)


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
        self._env._service_store.add_service(ActiveServiceDescription("test_session_probe", "Records traffic", Probe))
        self._env.configure(*create_configuration())
        # Several exchanges per test: each run pauses on the response.
        for id in ("client.attacker", "pivot.opener", "target.opener"):
            self._env.control.add_pause_on_response(id)
        self._env.control.init()

        self._attacker = self.actor("client.attacker")
        self._echo = self._env.resources.action_store.get("cyst:test:echo_success")

    def tearDown(self) -> None:
        self._env.control.commit()
        self._env.cleanup()

    def actor(self, id: str) -> ScriptedActorControl:
        service = self._env.configuration.general.get_object_by_id(id, Service)
        return self._env.configuration.service.get_service_interface(service.active_service, ScriptedActorControl)

    def send(self, ip: IPAddress, service: str, session: Optional[Session] = None,
             actor: Optional[ScriptedActorControl] = None) -> Response:
        """Sends an echo, runs until its response, and returns it. The trace then holds only this exchange."""
        actor = actor or self._attacker
        TRACE.clear()
        actor.execute_action(str(ip), service, self._echo, session=session)
        self._env.control.run()
        response = actor.get_last_response()
        self.assertEqual((response.status.origin, response.status.value), (StatusOrigin.SERVICE, StatusValue.SUCCESS),
                         str(response))
        return response

    def session(self, waypoints: List[str], src_service: str, dst_service: str,
                parent: Optional[Session] = None) -> Session:
        return self._env.configuration.network.create_session("attacker", waypoints, src_service=src_service,
                                                              dst_service=dst_service, parent=parent)

    def opens_sessions(self, id: str, reverse_direction: bool = False) -> None:
        """Makes the actor answer each request with a session opened from it."""
        def open_session_and_respond(messaging: EnvironmentMessaging, resources: EnvironmentResources,
                                     message: Message) -> Tuple[bool, int]:
            request = message.cast_to(Request)
            session = messaging.open_session(request, reverse_direction)
            messaging.send_message(messaging.create_response(request, Status(StatusOrigin.SERVICE,
                                                                              StatusValue.SUCCESS), session=session))
            return True, 0

        self.actor(id).set_request_callback(open_session_and_respond)

    def trace(self) -> List[Tuple]:
        return [(s.node, s.point, s.type, s.src_ip, s.dst_ip) for s in TRACE]

    def duration(self) -> float:
        """From the request leaving its sender to its response arriving back."""
        return TRACE[-1].time - TRACE[0].time

    def assertResponse(self, response: Response, src_ip: IPAddress, dst_ip: IPAddress = CLIENT_IP) -> None:
        self.assertEqual((response.src_ip, response.dst_ip), (src_ip, dst_ip))


# ----------------------------------------------------------------------------------------------------------------------
# Configured sessions
# ----------------------------------------------------------------------------------------------------------------------
class ConfiguredSessionTest(SessionTestCase):

    def setUp(self) -> None:
        super().setUp()
        self._s1 = self.session(["client", "router", "pivot"], "attacker", "ssh")
        self._s2 = self.session(["pivot", "router", "target"], "ssh", "web", parent=self._s1)

    def test_0000_without_a_session(self):
        response = self.send(TARGET_IP, "web")

        self.assertResponse(response, TARGET_IP)
        self.assertIsNone(response.session)
        self.assertEqual(self.trace(), exchange(["client", "router", "target"], CLIENT_IP, TARGET_IP))

    def test_0001_to_the_session_end(self):
        response = self.send(PIVOT_IP, "ssh", self._s1)

        self.assertResponse(response, PIVOT_IP)
        self.assertEqual(response.session, self._s1)
        self.assertEqual(self.trace(), exchange(["client", "router", "pivot"], CLIENT_IP, PIVOT_IP))

    def test_0002_the_session_end_forwards(self):
        # Back through the router it came from: the pivot and the target share a subnet.
        response = self.send(TARGET_IP, "web", self._s1)

        self.assertResponse(response, TARGET_IP)
        self.assertEqual(response.session, self._s1)
        self.assertEqual(self.trace(),
                         exchange(["client", "router", "pivot", "router", "target"], CLIENT_IP, TARGET_IP))

    def test_0003_the_session_end_forwards_to_another_subnet(self):
        response = self.send(FAR_IP, "web", self._s1)

        self.assertResponse(response, FAR_IP)
        self.assertEqual(self.trace(), exchange(["client", "router", "pivot", "router", "far"], CLIENT_IP, FAR_IP))

    def test_0004_with_a_parent(self):
        response = self.send(TARGET_IP, "web", self._s2)

        self.assertResponse(response, TARGET_IP)
        self.assertEqual(response.session, self._s2)
        self.assertEqual(self.trace(),
                         exchange(["client", "router", "pivot", "router", "target"], CLIENT_IP, TARGET_IP))

    def test_0005_with_a_parent_the_session_end_forwards(self):
        response = self.send(FAR_IP, "web", self._s2)

        self.assertResponse(response, FAR_IP)
        self.assertEqual(self.trace(),
                         exchange(["client", "router", "pivot", "router", "target", "router", "far"],
                                  CLIENT_IP, FAR_IP))

    def test_0006_the_destination_is_on_the_session_path(self):
        # The request stays in the session to its end, past the pivot, and is routed back.
        response = self.send(PIVOT_IP, "ssh", self._s2)

        self.assertResponse(response, PIVOT_IP)
        self.assertEqual(self.trace(),
                         exchange(["client", "router", "pivot", "router", "target", "router", "pivot"],
                                  CLIENT_IP, PIVOT_IP))


# ----------------------------------------------------------------------------------------------------------------------
# Sessions opened from requests
# ----------------------------------------------------------------------------------------------------------------------
class OpenedSessionTest(SessionTestCase):

    def test_0000_opened_from_a_request(self):
        self.opens_sessions("pivot.opener")

        response = self.send(PIVOT_IP, "opener")

        self.assertResponse(response, PIVOT_IP)
        self.assertEqual(self.trace(), exchange(["client", "router", "pivot"], CLIENT_IP, PIVOT_IP))
        session = response.session
        self.assertIsNone(session.parent)
        self.assertEqual(session.path, [(CLIENT_IP, ROUTER_0_IP), (ROUTER_1_IP, PIVOT_IP)])
        self.assertEqual((session.start, session.end), ((CLIENT_IP, "attacker"), (PIVOT_IP, "opener")))

        response = self.send(TARGET_IP, "web", session)

        self.assertResponse(response, TARGET_IP)
        self.assertEqual(self.trace(),
                         exchange(["client", "router", "pivot", "router", "target"], CLIENT_IP, TARGET_IP))

    def test_0001_opened_from_a_request_in_a_session(self):
        # The new session continues the request's session from where the request left it.
        self.opens_sessions("pivot.opener")
        self.opens_sessions("target.opener")
        s1 = self.send(PIVOT_IP, "opener").session

        response = self.send(TARGET_IP, "opener", s1)

        self.assertResponse(response, TARGET_IP)
        self.assertEqual(self.trace(),
                         exchange(["client", "router", "pivot", "router", "target"], CLIENT_IP, TARGET_IP))
        s2 = response.session
        self.assertEqual(s2.parent, s1)
        self.assertEqual(s2.path, [(PIVOT_IP, ROUTER_1_IP), (ROUTER_1_IP, TARGET_IP)])
        self.assertEqual((s2.start, s2.end), ((CLIENT_IP, "attacker"), (TARGET_IP, "opener")))

        response = self.send(FAR_IP, "web", s2)

        self.assertResponse(response, FAR_IP)
        self.assertEqual(self.trace(),
                         exchange(["client", "router", "pivot", "router", "target", "router", "far"],
                                  CLIENT_IP, FAR_IP))

    def test_0002_opened_in_reverse_direction(self):
        # A reverse shell: the target calls the client, and the client opens a session back to the target.
        self.opens_sessions("client.attacker", reverse_direction=True)

        response = self.send(CLIENT_IP, "attacker", actor=self.actor("target.opener"))

        self.assertResponse(response, CLIENT_IP, TARGET_IP)
        self.assertEqual(self.trace(), exchange(["target", "router", "client"], TARGET_IP, CLIENT_IP))
        session = response.session
        self.assertIsNone(session.parent)
        self.assertEqual(session.path, [(CLIENT_IP, ROUTER_0_IP), (ROUTER_1_IP, TARGET_IP)])
        self.assertEqual((session.start, session.end), ((CLIENT_IP, "attacker"), (TARGET_IP, "opener")))

        response = self.send(FAR_IP, "web", session)

        self.assertResponse(response, FAR_IP)
        self.assertEqual(self.trace(),
                         exchange(["client", "router", "target", "router", "far"], CLIENT_IP, FAR_IP))


# ----------------------------------------------------------------------------------------------------------------------
# Time
# ----------------------------------------------------------------------------------------------------------------------
class DurationTest(SessionTestCase):
    """
    How long an exchange takes. Not where the time goes: today, a router sees a message at the time it left the
    previous node, and its own delay is added after that.
    """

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
