"""
Closing sessions.

- a closed session stays closed, and so is every session running inside it, also one created after the closing,
- the services at the ends of a closed session no longer hold it,
- a request sent in a closed session is refused at its sender, without traffic, as NETWORK/FAILURE with
  SESSION_CLOSED,
- a message in the session's tunnel when it was closed is lost at the tunnel's end; its requester gets NETWORK/FAILURE
  with SESSION_CLOSED. So is a response that would enter the closed tunnel again on its way back,
- a service at either end of a session can close it through its messaging; no other service can. The environment can
  close any session, through its configuration or its own messaging,
- removing a service closes the sessions that start or end at it.

The topology: a client, a pivot and a target in two subnets of one router. `s1` goes from the client to the pivot,
`s2` from the pivot to the target, inside `s1`.
"""
import unittest
from typing import Any, Callable, Dict, List, Optional, Tuple

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, RouterConfig, PassiveServiceConfig, ActiveServiceConfig, \
    InterfaceConfig, ConnectionConfig, AccessLevel
from cyst.api.environment.environment import Environment
from cyst.api.environment.message import Message, MessageType, Request, Response, StatusOrigin, StatusValue, \
    StatusDetail
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import ActiveService, ActiveServiceDescription, Service
from cyst.api.network.node import Node
from cyst.api.network.session import Session
from cyst.api.network.traffic import TrafficProcessor, TrafficControl, TrafficPoint
from cyst.api.utils.duration import Duration, secs

from cyst_services.scripted_actor.main import ScriptedActorControl

CLIENT_IP = IPAddress("10.0.0.2")
PIVOT_IP = IPAddress("10.0.1.2")
TARGET_IP = IPAddress("10.0.1.3")

TRACE: List[Tuple[str, TrafficPoint, MessageType]] = []


# ----------------------------------------------------------------------------------------------------------------------
# Test services
# ----------------------------------------------------------------------------------------------------------------------
class Closer(ActiveService):
    """Closes sessions through its own messaging."""

    def __init__(self, msg: EnvironmentMessaging, res: EnvironmentResources, id: str, args: Optional[Dict[str, Any]]):
        self._msg = msg

    async def run(self) -> None:
        pass

    async def process_message(self, message: Message) -> None:
        pass

    def close(self, session: Session) -> None:
        self._msg.close_session(session)


class Trigger(TrafficProcessor):
    """Records what it sees, and calls `on_request` the first time it sees a request at `point`."""

    def __init__(self, msg: EnvironmentMessaging, res: EnvironmentResources, id: str, args: Optional[Dict[str, Any]]):
        self._node = id.split(".")[0]
        self.point: Optional[TrafficPoint] = None
        self.on_request: Optional[Callable[[], None]] = None

    async def run(self) -> None:
        pass

    async def process_message(self, message: Message) -> None:
        pass

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        TRACE.append((self._node, control.point, message.type))
        if self.on_request and message.type == MessageType.REQUEST and control.point == self.point:
            on_request, self.on_request = self.on_request, None
            on_request()
        return True, secs(0)


TEST_SERVICES = [
    ActiveServiceDescription("test_closer", "0.7.0", "Closes sessions", Closer, frozenset()),
    ActiveServiceDescription("test_trigger", "0.7.0", "Acts on passing traffic", Trigger, frozenset()),
]


# ----------------------------------------------------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------------------------------------------------
def active(type: str, node: str, name: str) -> ActiveServiceConfig:
    return ActiveServiceConfig(type=type, name=name, owner="root", access_level=AccessLevel.ELEVATED,
                               id=f"{node}.{name}")


def passive(name: str) -> PassiveServiceConfig:
    return PassiveServiceConfig(name=name, owner="root", version="1.0.0", local=False, access_level=AccessLevel.LIMITED)


def create_configuration() -> List:
    def node(id: str, ip: IPAddress, net: str, active_services=None, passive_services=None) -> NodeConfig:
        return NodeConfig(active_services=active_services or [], passive_services=passive_services or [], shell="",
                          traffic_processors=[active("test_trigger", id, "trigger")],
                          interfaces=[InterfaceConfig(ip, IPNetwork(net))], id=id)

    client = node("client", CLIENT_IP, "10.0.0.0/24",
                  [active("scripted_actor", "client", "attacker"), active("test_closer", "client", "closer")])
    pivot = node("pivot", PIVOT_IP, "10.0.1.0/24", [active("test_closer", "pivot", "closer")], [passive("ssh")])
    target = node("target", TARGET_IP, "10.0.1.0/24", [active("test_closer", "target", "closer")],
                  [passive("web"), passive("ssh")])

    router = RouterConfig(
        interfaces=[InterfaceConfig(IPAddress("10.0.0.1"), IPNetwork("10.0.0.0/24"), index=0),
                    InterfaceConfig(IPAddress("10.0.1.1"), IPNetwork("10.0.1.0/24"), index=1),
                    InterfaceConfig(IPAddress("10.0.1.1"), IPNetwork("10.0.1.0/24"), index=2)],
        traffic_processors=[active("test_trigger", "router", "trigger")],
        id="router",
    )

    return [client, pivot, target, router,
            ConnectionConfig(client, 0, router, 0),
            ConnectionConfig(pivot, 0, router, 1),
            ConnectionConfig(target, 0, router, 2)]


class ClosingTestCase(unittest.TestCase):

    def setUp(self) -> None:
        TRACE.clear()
        self._env = Environment.create()
        # Bypassing private guards, like test_traffic_processing.py does.
        for description in TEST_SERVICES:
            self._env._service_store.add_service(description)
        self._env.configure(*create_configuration())
        self._env.control.add_pause_on_response("client.attacker")
        self._env.control.init()

        network = self._env.configuration.network
        self._s1 = network.create_session("attacker", ["client", "router", "pivot"], src_service="attacker",
                                          dst_service="ssh")
        self._s2 = network.create_session("attacker", ["pivot", "router", "target"], src_service="ssh",
                                          dst_service="ssh", parent=self._s1)

        service = self._env.configuration.general.get_object_by_id("client.attacker", Service)
        self._attacker = self._env.configuration.service.get_service_interface(service.active_service,
                                                                              ScriptedActorControl)
        self._echo = self._env.resources.action_store.get("cyst:test:echo_success")

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def service(self, id: str) -> Any:
        return self._env.infrastructure.service_store.get_active_service(id)

    def sessions(self, id: str) -> List[Session]:
        service = self._env.configuration.general.get_object_by_id(id, Service)
        return list(self._env.configuration.service.sessions(service.passive_service).values())

    def close(self, session: Session) -> None:
        self._env.configuration.network.close_session(session)

    def close_when(self, node: str, point: TrafficPoint, session: Session) -> None:
        """Closes the session the first time a request is at the node at the point."""
        trigger = self.service(f"{node}.trigger")
        trigger.point = point
        trigger.on_request = lambda: self.close(session)

    def send(self, ip: IPAddress, service: str, session: Optional[Session] = None) -> Response:
        TRACE.clear()
        self._attacker.execute_action(str(ip), service, self._echo, session=session)
        self._env.control.run()
        return self._attacker.get_last_response()

    def assertSucceeded(self, response: Response) -> None:
        self.assertEqual((response.status.origin, response.status.value), (StatusOrigin.SERVICE, StatusValue.SUCCESS),
                         str(response))

    def assertSessionClosed(self, response: Response) -> None:
        self.assertEqual((response.status.origin, response.status.value, response.status.detail),
                         (StatusOrigin.NETWORK, StatusValue.FAILURE, StatusDetail.SESSION_CLOSED), str(response))


# ----------------------------------------------------------------------------------------------------------------------
# A closed session
# ----------------------------------------------------------------------------------------------------------------------
class ClosedTest(ClosingTestCase):

    def test_0000_open_until_closed(self):
        self.assertFalse(self._s1.closed)
        self.assertSucceeded(self.send(TARGET_IP, "web", self._s1))

    def test_0001_closing_closes_the_sessions_inside(self):
        self.close(self._s1)

        self.assertTrue(self._s1.closed)
        self.assertTrue(self._s2.closed)

    def test_0002_a_session_created_inside_a_closed_one_is_closed(self):
        self.close(self._s1)

        s3 = self._env.configuration.network.create_session("attacker", ["pivot", "router", "target"],
                                                            src_service="ssh", dst_service="web", parent=self._s1)

        self.assertTrue(s3.closed)

    def test_0003_closing_an_inner_session_leaves_the_outer_open(self):
        self.close(self._s2)

        self.assertTrue(self._s2.closed)
        self.assertFalse(self._s1.closed)
        self.assertSucceeded(self.send(TARGET_IP, "web", self._s1))

    def test_0004_the_services_no_longer_hold_it(self):
        self.assertIn(self._s1, self.sessions("pivot.ssh"))

        self.close(self._s1)

        self.assertNotIn(self._s1, self.sessions("pivot.ssh"))
        self.assertNotIn(self._s2, self.sessions("target.ssh"))


# ----------------------------------------------------------------------------------------------------------------------
# Messages and closed sessions
# ----------------------------------------------------------------------------------------------------------------------
class MessagesTest(ClosingTestCase):

    def test_0000_sending_in_a_closed_session_is_refused(self):
        self.close(self._s1)

        response = self.send(TARGET_IP, "web", self._s1)

        self.assertSessionClosed(response)
        self.assertEqual(TRACE, [])

    def test_0001_sending_in_a_session_inside_a_closed_one_is_refused(self):
        self.close(self._s1)

        self.assertSessionClosed(self.send(TARGET_IP, "web", self._s2))

    def test_0002_a_request_in_the_tunnel_is_lost_at_its_end(self):
        # Closed while the request passes the router: it arrives at the pivot, which has no state for the session
        self.close_when("router", TrafficPoint.FORWARDED, self._s1)

        response = self.send(TARGET_IP, "web", self._s1)

        self.assertSessionClosed(response)
        self.assertEqual(TRACE, [("client", TrafficPoint.OUTGOING, MessageType.REQUEST),
                                 ("router", TrafficPoint.FORWARDED, MessageType.REQUEST),
                                 ("pivot", TrafficPoint.INCOMING, MessageType.REQUEST)])

    def test_0003_a_response_is_lost_where_it_would_enter_the_tunnel_again(self):
        # Closed while the request is at the target, out of the tunnel: the response comes back to the pivot, and
        # can't go into the tunnel
        self.close_when("target", TrafficPoint.INCOMING, self._s1)

        response = self.send(TARGET_IP, "web", self._s1)

        self.assertSessionClosed(response)
        self.assertEqual(TRACE[-1], ("pivot", TrafficPoint.INCOMING, MessageType.RESPONSE))
        self.assertNotIn(("client", TrafficPoint.INCOMING, MessageType.RESPONSE), TRACE)


# ----------------------------------------------------------------------------------------------------------------------
# Who closes
# ----------------------------------------------------------------------------------------------------------------------
class WhoClosesTest(ClosingTestCase):

    def setUp(self) -> None:
        super().setUp()
        # The client's closer's own session to the pivot's SSH
        self._own = self._env.configuration.network.create_session("closer", ["client", "router", "pivot"],
                                                                   src_service="closer", dst_service="ssh")

    def test_0000_the_service_at_the_start(self):
        self.service("client.closer").close(self._own)

        self.assertTrue(self._own.closed)

    def test_0001_not_a_service_elsewhere(self):
        with self.assertRaises(RuntimeError):
            self.service("target.closer").close(self._own)

        self.assertFalse(self._own.closed)

    def test_0002_not_another_service_on_the_node(self):
        # The pivot's closer is on the session's end node, but the session ends at the pivot's SSH
        with self.assertRaises(RuntimeError):
            self.service("pivot.closer").close(self._own)

        self.assertFalse(self._own.closed)

    def test_0003_from_wherever_the_service_closes_it(self):
        # Not from a method of the service: its messaging is bound to it, whoever uses it
        messaging = self.service("client.closer")._msg
        messaging.close_session(self._own)

        self.assertTrue(self._own.closed)

    def test_0004_the_environment_closes_any(self):
        self._env.messaging.close_session(self._own)

        self.assertTrue(self._own.closed)

    def test_0005_removing_a_service_closes_its_sessions(self):
        # All three sessions end at the pivot's SSH, s2 inside s1
        general = self._env.configuration.general
        self._env.configuration.node.remove_service(general.get_object_by_id("pivot", Node),
                                                    general.get_object_by_id("pivot.ssh", Service))

        self.assertTrue(self._s1.closed)
        self.assertTrue(self._s2.closed)
        self.assertTrue(self._own.closed)


if __name__ == '__main__':
    unittest.main()
