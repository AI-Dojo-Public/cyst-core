"""
An onion circuit, as Tor builds one, out of passive services: a regression test of the message model's pieces working
together (views, protected sessions, nested seals, the proxy re-origination at session ends).

- three relays, each a passive `tor` service that accepts protected sessions; nothing in them acts,
- the client builds the circuit by telescoping: a session to the guard, through it a session to the middle, through
  that one to the exit; each session's key is held by the client and that relay only,
- a request sent in the innermost session enters all three tunnels at the client, nested; each relay peels one,
- on every wire, the source is the previous hop, never the client, past the first; only the exit reads what travels,
  and the destination sees the exit as the source,
- a relay opens its own layer, not the ones inside it.
"""
import unittest
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, PassiveServiceConfig, ActiveServiceConfig, RouterConfig, \
    InterfaceConfig, ConnectionConfig, AccessLevel
from cyst.api.environment.configuration import ServiceParameter
from cyst.api.environment.environment import Environment
from cyst.api.environment.message import Message, MessageType, StatusValue
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import ActiveServiceDescription, Service
from cyst.api.logic.metadata import Depth
from cyst.api.network.session import Session
from cyst.api.network.traffic import TrafficControl, TrafficPoint, TrafficProcessor
from cyst.api.utils.duration import Duration, secs

from cyst.platform.network.session import SessionImpl

from cyst_services.scripted_actor.main import ScriptedActorControl

CLIENT_IP = IPAddress("10.0.0.2")
GUARD_IP = IPAddress("10.0.0.3")
MIDDLE_IP = IPAddress("10.0.0.4")
EXIT_IP = IPAddress("10.0.0.5")
WEB_IP = IPAddress("10.0.0.6")


@dataclass(frozen=True)
class Sighting:
    node: str
    point: TrafficPoint
    src_ip: IPAddress
    dst_ip: IPAddress
    sealed: bool
    tokens: Optional[List[str]]


SIGHTINGS: List[Sighting] = []


class Sniffer(TrafficProcessor):
    """Sees everything it can open of the requests at its node."""
    depth = Depth.APPLICATION

    def __init__(self, msg: EnvironmentMessaging, res: EnvironmentResources, id: str, args: Optional[Dict[str, Any]]):
        self._node = id.split(".")[0]

    async def run(self) -> None:
        pass

    async def process_message(self, message: Message) -> None:
        pass

    async def process_traffic(self, message, control: TrafficControl) -> Tuple[bool, Duration]:
        if message.type == MessageType.REQUEST:
            tokens = message.presented_tokens
            SIGHTINGS.append(Sighting(self._node, control.point, message.src_ip, message.dst_ip,
                                      message.seal is not None, list(tokens) if tokens is not None else None))
        return True, secs(0)


def sniffer(node: str) -> ActiveServiceConfig:
    return ActiveServiceConfig(type="test_onion_sniffer", name="sniffer", owner="root",
                               access_level=AccessLevel.ELEVATED, id=f"{node}.sniffer")


def node(id: str, ip: IPAddress, passive=None, active=None) -> NodeConfig:
    return NodeConfig(active_services=active or [], passive_services=passive or [], shell="",
                      traffic_processors=[sniffer(id)], interfaces=[InterfaceConfig(ip, IPNetwork("10.0.0.0/24"))],
                      id=id)


def relay(id: str, ip: IPAddress) -> NodeConfig:
    tor = PassiveServiceConfig(name="tor", owner="root", version="0.4.8", local=False,
                               access_level=AccessLevel.LIMITED,
                               parameters=[(ServiceParameter.ENABLE_SESSION, True),
                                           (ServiceParameter.PROTECTION, True)])
    return node(id, ip, passive=[tor])


def create_configuration() -> List:
    client = node("client", CLIENT_IP, active=[ActiveServiceConfig(type="scripted_actor", name="client", owner="user",
                                                                   access_level=AccessLevel.LIMITED)])
    web = node("web", WEB_IP, passive=[PassiveServiceConfig(name="web", owner="www", version="1.0.0", local=False,
                                                            access_level=AccessLevel.LIMITED)])
    nodes = [client, relay("guard", GUARD_IP), relay("middle", MIDDLE_IP), relay("exit", EXIT_IP), web]
    router = RouterConfig(interfaces=[InterfaceConfig(IPAddress("10.0.0.1"), IPNetwork("10.0.0.0/24"), index=i)
                                      for i in range(len(nodes))],
                          traffic_processors=[sniffer("router")], id="router")
    return [*nodes, router, *(ConnectionConfig(n, 0, router, i) for i, n in enumerate(nodes))]


class OnionTest(unittest.TestCase):

    def setUp(self) -> None:
        SIGHTINGS.clear()
        self._env = Environment.create()
        # Bypassing private guards, as other tests do
        self._env._service_store.add_service(ActiveServiceDescription("test_onion_sniffer", "0.7.0",
                                                                      "Sees what it can open", Sniffer, frozenset()))
        self._env.configure(*create_configuration())
        self._env.control.init()
        self._env.control.add_pause_on_response("client.client")
        service = self._env.configuration.general.get_object_by_id("client.client", Service)
        self.client = self._env.configuration.service.get_service_interface(service.active_service,
                                                                           ScriptedActorControl)
        actions = self._env.resources.action_store

        # The circuit, by telescoping: each session through the previous one
        create = actions.get("cyst:network:create_session")
        self.guard = self.send(GUARD_IP, "tor", create).session
        self.middle = self.send(MIDDLE_IP, "tor", create, self.guard).session
        self.exit = self.send(EXIT_IP, "tor", create, self.middle).session

        # A request through the circuit, with a cookie only its ends should see
        SIGHTINGS.clear()
        self.response = self.send(WEB_IP, "web", actions.get("cyst:test:echo_success"), self.exit, ["cookie"])

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def send(self, ip: IPAddress, service: str, action, session: Optional[Session] = None,
             tokens: Optional[List[str]] = None):
        self.client.execute_action(str(ip), service, action, session=session, presented_tokens=tokens)
        self._env.control.run()
        return self.client.get_last_response()

    def on_the_router(self) -> List[Tuple[IPAddress, IPAddress, bool, Optional[List[str]]]]:
        """What the wire shows, hop by hop: the router sees each segment once, as it forwards it."""
        return [(s.src_ip, s.dst_ip, s.sealed, s.tokens) for s in SIGHTINGS
                if s.node == "router" and s.point == TrafficPoint.FORWARDED]

    def test_0000_the_circuit(self):
        self.assertEqual(self.response.status.value, StatusValue.SUCCESS)
        self.assertIs(SessionImpl.cast_from(self.middle).parent, self.guard)
        self.assertIs(SessionImpl.cast_from(self.exit).parent, self.middle)
        for session in (self.guard, self.middle, self.exit):
            self.assertIsNotNone(SessionImpl.cast_from(session).seal)

    def test_0001_each_hop_comes_from_the_previous_one(self):
        # Sealed on every segment inside the circuit; past the guard, nobody on the wire sees the client
        self.assertEqual(self.on_the_router(), [
            (CLIENT_IP, GUARD_IP, True, None),
            (GUARD_IP, MIDDLE_IP, True, None),
            (MIDDLE_IP, EXIT_IP, True, None),
            (EXIT_IP, WEB_IP, False, ["cookie"]),
        ])

    def test_0002_the_destination_sees_the_exit(self):
        at_web = [s for s in SIGHTINGS if s.node == "web" and s.point == TrafficPoint.INCOMING]
        self.assertEqual([(s.src_ip, s.tokens) for s in at_web], [(EXIT_IP, ["cookie"])])

    def test_0003_a_relay_opens_only_its_own_layer(self):
        # The guard and the middle hold their sessions' keys, not those of the sessions inside: they never read the
        # cookie. The exit is the last layer's end, and does.
        for relay_node in ("guard", "middle"):
            self.assertTrue(all(s.tokens is None for s in SIGHTINGS if s.node == relay_node), relay_node)
        self.assertIn(["cookie"], [s.tokens for s in SIGHTINGS if s.node == "exit"])

    def test_0004_only_the_guard_knows_the_client(self):
        knows = {s.node for s in SIGHTINGS if CLIENT_IP in (s.src_ip, s.dst_ip)}
        self.assertEqual(knows - {"client", "router"}, {"guard"})


if __name__ == '__main__':
    unittest.main()
