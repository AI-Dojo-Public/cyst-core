"""
Tunnels entered on the way: a gateway's traffic processor puts passing traffic into a tunnel to another gateway, as a
site-to-site VPN or an overlay network does, without the sender knowing.

- the tunnel is a session between the gateways; the processor names it and must be at its start,
- from the gateway on, the message carries the tunnel's addressing; nodes up to the tunnel's end see only the tunnel,
  and the gateway sees the message leave in it,
- a routed message follows the tunnel's path; at the tunnel's end, it leaves the tunnel as at the end of any session,
  and is routed on,
- a message in a session of its own keeps its session's path, and can enter the tunnel only if that path passes the
  tunnel's end,
- tunnels entered at one gateway can end at one node: L2TP over IPsec,
- the response comes back through the same tunnels, and its requester gets it from the destination,
- a processor naming a tunnel that doesn't exist or doesn't start at its node, or using the operation without
  declaring it, terminates the run.

The topology: site A (a client) behind gateway router A, site B (a server) behind gateway router B, the two gateways
connected through a transit router, and a DMZ host on the transit router.
"""
import unittest
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, RouterConfig, PassiveServiceConfig, ActiveServiceConfig, \
    InterfaceConfig, ConnectionConfig, AccessLevel, RouteConfig
from cyst.api.environment.control import EnvironmentState
from cyst.api.environment.environment import Environment
from cyst.api.environment.message import Message, MessageType, Request, Response, StatusOrigin, StatusValue
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import ActiveServiceDescription, Service
from cyst.api.logic.sealing import Seal
from cyst.api.network.session import Session, SessionKind
from cyst.api.network.traffic import Channel, TrafficProcessor, TrafficControl, TrafficPoint, TrafficOperation
from cyst.api.utils.duration import Duration, secs

from cyst.platform.host.service import ServiceImpl
from cyst.platform.network.session import SessionImpl

from cyst_services.scripted_actor.main import ScriptedActorControl

CLIENT_IP = IPAddress("10.1.0.2")
SERVER_IP = IPAddress("10.2.0.2")
DMZ_IP = IPAddress("192.0.2.2")
# The gateways' addresses towards the transit router
GW_A_IP = IPAddress("198.51.100.1")
GW_B_IP = IPAddress("203.0.113.1")

OUT = TrafficPoint.OUTGOING
IN = TrafficPoint.INCOMING
FWD = TrafficPoint.FORWARDED
REQ = MessageType.REQUEST
RES = MessageType.RESPONSE


@dataclass(frozen=True)
class Sighting:
    node: str
    point: TrafficPoint
    type: MessageType
    src_ip: IPAddress
    dst_ip: IPAddress


TRACE: List[Sighting] = []
# The channel each sighting saw the message in, and the seal it couldn't open
CHANNELS: List[Optional[Channel]] = []
SEALS: List[Optional[Seal]] = []


# ----------------------------------------------------------------------------------------------------------------------
# Test processors
# ----------------------------------------------------------------------------------------------------------------------
class Probe(TrafficProcessor):
    """Records what it sees, using the keys it is given."""
    operations = frozenset({TrafficOperation.KEYS})
    keys: List[str] = []

    def __init__(self, msg: EnvironmentMessaging, res: EnvironmentResources, id: str, args: Optional[Dict[str, Any]]):
        self._node = id.split(".")[0]

    async def run(self) -> None:
        pass

    async def process_message(self, message: Message) -> None:
        pass

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        for key in self.keys:
            control.use_key(key)
        TRACE.append(Sighting(self._node, control.point, message.type, message.src_ip, message.dst_ip))
        CHANNELS.append(message.channel)
        SEALS.append(message.seal)
        return True, secs(0)


class Gateway(TrafficProcessor):
    """Puts the requests it routes to the given networks into its tunnel, and records whether they entered it."""

    operations = frozenset({TrafficOperation.TUNNEL})

    def __init__(self, msg: EnvironmentMessaging, res: EnvironmentResources, id: str, args: Optional[Dict[str, Any]]):
        self._tunnel = args["tunnel"]
        self._nets = [IPNetwork(net) for net in args["nets"]]
        self.entered: List[bool] = []
        self.termination = ""

    async def run(self) -> None:
        pass

    async def process_message(self, message: Message) -> None:
        pass

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        if message.type == MessageType.REQUEST and control.point == FWD and \
                any(message.dst_ip in net for net in self._nets):
            try:
                self.entered.append(control.enter_tunnel(self._tunnel))
            except RuntimeError as e:
                self.termination = str(e)
                raise
        return True, secs(0)


class UndeclaredGateway(Gateway):
    operations = frozenset()


TEST_SERVICES = [
    ActiveServiceDescription("test_tunnel_probe", "0.7.0", "Records traffic", Probe, frozenset()),
    ActiveServiceDescription("test_gateway", "0.7.0", "Puts traffic into a tunnel", Gateway, frozenset()),
    ActiveServiceDescription("test_undeclared_gateway", "0.7.0", "Puts traffic into a tunnel undeclared", UndeclaredGateway, frozenset()),
]


# ----------------------------------------------------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------------------------------------------------
def processor(type: str, node: str, name: str, **configuration) -> ActiveServiceConfig:
    return ActiveServiceConfig(type=type, name=name, owner="root", access_level=AccessLevel.ELEVATED,
                               configuration=configuration, id=f"{node}.{name}")


def probe(node: str) -> ActiveServiceConfig:
    return processor("test_tunnel_probe", node, "probe")


def gateway(tunnel: str, nets: List[str], name: str = "gateway", type: str = "test_gateway") -> ActiveServiceConfig:
    return processor(type, "gw_a", name, tunnel=tunnel, nets=nets)


def create_configuration(gateways: List[ActiveServiceConfig]) -> List:
    def node(id: str, ip: IPAddress, net: str, active=None, passive=None) -> NodeConfig:
        return NodeConfig(active_services=active or [], passive_services=passive or [], shell="",
                          traffic_processors=[probe(id)], interfaces=[InterfaceConfig(ip, IPNetwork(net))], id=id)

    attacker = ActiveServiceConfig(type="scripted_actor", name="attacker", owner="attacker",
                                   access_level=AccessLevel.LIMITED, id="client.attacker")
    web = PassiveServiceConfig(name="web", owner="root", version="1.0.0", local=False, access_level=AccessLevel.LIMITED)
    ssh = PassiveServiceConfig(name="ssh", owner="root", version="1.0.0", local=False, access_level=AccessLevel.LIMITED)
    dmz_web = PassiveServiceConfig(name="web", owner="root", version="1.0.0", local=False,
                                   access_level=AccessLevel.LIMITED)

    client = node("client", CLIENT_IP, "10.1.0.0/24", active=[attacker])
    server = node("server", SERVER_IP, "10.2.0.0/24", passive=[web, ssh])
    dmz = node("dmz", DMZ_IP, "192.0.2.0/24", passive=[dmz_web])

    gw_a = RouterConfig(
        interfaces=[InterfaceConfig(IPAddress("10.1.0.1"), IPNetwork("10.1.0.0/24"), index=0),
                    InterfaceConfig(GW_A_IP, IPNetwork("198.51.100.0/30"), index=1)],
        routing_table=[RouteConfig(IPNetwork("10.2.0.0/16"), 1), RouteConfig(IPNetwork("203.0.113.0/30"), 1),
                       RouteConfig(IPNetwork("192.0.2.0/24"), 1)],
        traffic_processors=[probe("gw_a"), *gateways],
        id="gw_a",
    )
    transit = RouterConfig(
        interfaces=[InterfaceConfig(IPAddress("198.51.100.2"), IPNetwork("198.51.100.0/30"), index=0),
                    InterfaceConfig(IPAddress("203.0.113.2"), IPNetwork("203.0.113.0/30"), index=1),
                    InterfaceConfig(IPAddress("192.0.2.1"), IPNetwork("192.0.2.0/24"), index=2)],
        routing_table=[RouteConfig(IPNetwork("10.1.0.0/16"), 0), RouteConfig(IPNetwork("10.2.0.0/16"), 1)],
        traffic_processors=[probe("transit")],
        id="transit",
    )
    gw_b = RouterConfig(
        interfaces=[InterfaceConfig(IPAddress("10.2.0.1"), IPNetwork("10.2.0.0/24"), index=0),
                    InterfaceConfig(GW_B_IP, IPNetwork("203.0.113.0/30"), index=1)],
        routing_table=[RouteConfig(IPNetwork("10.1.0.0/16"), 1), RouteConfig(IPNetwork("198.51.100.0/30"), 1)],
        traffic_processors=[probe("gw_b")],
        id="gw_b",
    )

    return [client, server, dmz, gw_a, transit, gw_b,
            ConnectionConfig(client, 0, gw_a, 0),
            ConnectionConfig(server, 0, gw_b, 0),
            ConnectionConfig(dmz, 0, transit, 2),
            ConnectionConfig(gw_a, 1, transit, 0),
            ConnectionConfig(transit, 1, gw_b, 1)]


class TunnelTestCase(unittest.TestCase):

    def configure(self, *gateways: ActiveServiceConfig) -> None:
        TRACE.clear()
        CHANNELS.clear()
        SEALS.clear()
        self._env = Environment.create()
        # Bypassing private guards, like test_traffic_processing.py does.
        for description in TEST_SERVICES:
            self._env._service_store.add_service(description)
        self._env.configure(*create_configuration(list(gateways)))
        self._env.control.add_pause_on_response("client.attacker")
        self._env.control.init()

        # The tunnels between the gateways, and one that starts at the wrong gateway
        network = self._env.configuration.network
        self._tunnels = {id: network.create_session("__system", ["gw_a", "transit", "gw_b"], id=id,
                                                     kind=SessionKind.ROUTED)
                         for id in ("ipsec", "l2tp")}
        network.create_session("__system", ["gw_b", "transit", "gw_a"], id="backwards", kind=SessionKind.ROUTED)

        service = self._env.configuration.general.get_object_by_id("client.attacker", Service)
        self._attacker = self._env.configuration.service.get_service_interface(service.active_service,
                                                                              ScriptedActorControl)
        self._echo = self._env.resources.action_store.get("cyst:test:echo_success")

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def send(self, ip: IPAddress, service: str, session: Optional[Session] = None) -> Response:
        TRACE.clear()
        CHANNELS.clear()
        SEALS.clear()
        self._attacker.execute_action(str(ip), service, self._echo, session=session)
        self._env.control.run()
        response = self._attacker.get_last_response()
        self.assertEqual((response.status.origin, response.status.value), (StatusOrigin.SERVICE, StatusValue.SUCCESS),
                         str(response))
        return response

    def terminated(self, gateway: str = "gw_a.gateway") -> str:
        """Runs a request to the server, which the gateway makes fail. Returns why the run was terminated."""
        self._attacker.execute_action(str(SERVER_IP), "web", self._echo)
        _, state, _ = self._env.control.run()
        self.assertEqual(state, EnvironmentState.TERMINATED)
        return self.processor(gateway).termination

    def processor(self, id: str) -> Any:
        return self._env.infrastructure.service_store.get_active_service(id)

    def trace(self) -> List[Tuple]:
        return [(s.node, s.point, s.type, s.src_ip, s.dst_ip) for s in TRACE]

    def assertFromTheServer(self, response: Response) -> None:
        self.assertEqual(((response.src_ip, response.src_service), (response.dst_ip, response.dst_service)),
                         ((SERVER_IP, "web" if response.src_service == "web" else "ssh"), (CLIENT_IP, "attacker")))


# The way between the sites, as the nodes see it, without a session of the client's
THROUGH_THE_TUNNEL = [
    ("client", OUT, REQ, CLIENT_IP, SERVER_IP),
    ("gw_a", FWD, REQ, CLIENT_IP, SERVER_IP),
    ("gw_a", OUT, REQ, GW_A_IP, GW_B_IP),
    ("transit", FWD, REQ, GW_A_IP, GW_B_IP),
    ("gw_b", IN, REQ, GW_A_IP, GW_B_IP),
    ("gw_b", FWD, REQ, CLIENT_IP, SERVER_IP),
    ("server", IN, REQ, CLIENT_IP, SERVER_IP),
    ("server", OUT, RES, SERVER_IP, CLIENT_IP),
    ("gw_b", FWD, RES, SERVER_IP, CLIENT_IP),
    ("gw_b", OUT, RES, GW_B_IP, GW_A_IP),
    ("transit", FWD, RES, GW_B_IP, GW_A_IP),
    ("gw_a", IN, RES, GW_B_IP, GW_A_IP),
    ("gw_a", FWD, RES, SERVER_IP, CLIENT_IP),
    ("client", IN, RES, SERVER_IP, CLIENT_IP),
]


# ----------------------------------------------------------------------------------------------------------------------
# Site-to-site
# ----------------------------------------------------------------------------------------------------------------------
class SiteToSiteTest(TunnelTestCase):

    def setUp(self) -> None:
        self.configure(gateway("ipsec", ["10.2.0.0/16"]))

    def test_0000_the_way_between_the_sites(self):
        # The transit router sees only the gateways; the server sees the client
        response = self.send(SERVER_IP, "web")

        self.assertFromTheServer(response)
        self.assertEqual(self.processor("gw_a.gateway").entered, [True])
        self.assertEqual(self.trace(), THROUGH_THE_TUNNEL)

    def test_0005_each_layer_has_its_own_seal(self):
        # The client's session inside the gateways' tunnel, each sealed with its own key: opening the outer layer
        # doesn't open the inner one, as with an onion
        session = self._env.configuration.network.create_session("attacker", ["client", "gw_a", "transit", "gw_b",
                                                                              "server"],
                                                                 src_service="attacker", dst_service="ssh")
        keys = self._env._platform._keys
        general = self._env.configuration.general
        inner = keys.of_service(ServiceImpl.cast_from(general.get_object_by_id("server.ssh", Service)))
        outer = keys.of_service(ServiceImpl.cast_from(general.get_object_by_id("server.web", Service)))
        SessionImpl.cast_from(session).set_seal(inner)
        self._env._platform._network.get_session("ipsec").set_seal(outer)
        transit = self.processor("transit.probe")
        on_the_way = Sighting("transit", FWD, REQ, GW_A_IP, GW_B_IP)

        for used, expected in (([], outer), ([outer], inner), ([outer, inner], None)):
            transit.keys = [keys._keys[seal.id].content for seal in used]
            self.send(SERVER_IP, "ssh", session)
            self.assertEqual(dict(zip(TRACE, SEALS))[on_the_way], expected)

    def test_0004_on_the_way_it_is_in_a_channel(self):
        # A processor between the gateways sees the tunnel's addresses, and that they are a channel's
        self.send(SERVER_IP, "web")

        seen = dict(zip(TRACE, CHANNELS))
        self.assertIsNotNone(seen[Sighting("transit", FWD, REQ, GW_A_IP, GW_B_IP)])
        self.assertIsNone(seen[Sighting("server", IN, REQ, CLIENT_IP, SERVER_IP)])

    def test_0001_traffic_elsewhere_is_routed(self):
        response = self.send(DMZ_IP, "web")

        self.assertEqual((response.src_ip, response.dst_ip), (DMZ_IP, CLIENT_IP))
        self.assertEqual(self.processor("gw_a.gateway").entered, [])
        self.assertNotIn(("gw_a", OUT, REQ, GW_A_IP, GW_B_IP), self.trace())

    def test_0002_a_session_of_the_client_through_the_tunnel(self):
        # The client's own session to the server's SSH crosses the site-to-site tunnel: inside it on the way between
        # the gateways, inside its own tunnel before and after
        session = self._env.configuration.network.create_session("attacker", ["client", "gw_a", "transit", "gw_b",
                                                                              "server"],
                                                                 src_service="attacker", dst_service="ssh")

        response = self.send(SERVER_IP, "ssh", session)

        self.assertFromTheServer(response)
        self.assertEqual(self.processor("gw_a.gateway").entered, [True])
        self.assertEqual(self.trace(), THROUGH_THE_TUNNEL)


    def test_0003_a_closed_tunnel_cant_be_entered(self):
        # The gateway's processor learns it, and lets the request be routed in the clear
        self._env.configuration.network.close_session(self._tunnels["ipsec"])

        response = self.send(SERVER_IP, "web")

        self.assertFromTheServer(response)
        self.assertEqual(self.processor("gw_a.gateway").entered, [False])
        self.assertNotIn(("gw_a", OUT, REQ, GW_A_IP, GW_B_IP), self.trace())


class EndsAtOneNodeTest(TunnelTestCase):

    def setUp(self) -> None:
        # L2TP for the traffic to site B, IPsec for the traffic to gateway B, L2TP included
        self.configure(gateway("l2tp", ["10.2.0.0/16"], "l2tp"), gateway("ipsec", ["203.0.113.0/30"], "ipsec"))

    def test_0000_l2tp_over_ipsec(self):
        # Gateway B takes the message out of IPsec, then out of L2TP; gateway A does the same with the response
        response = self.send(SERVER_IP, "web")

        self.assertFromTheServer(response)
        self.assertEqual(self.processor("gw_a.l2tp").entered, [True])
        self.assertEqual(self.processor("gw_a.ipsec").entered, [True])
        expected = list(THROUGH_THE_TUNNEL)
        expected.insert(5, ("gw_b", IN, REQ, GW_A_IP, GW_B_IP))
        expected.insert(13, ("gw_a", IN, RES, GW_B_IP, GW_A_IP))
        self.assertEqual(self.trace(), expected)


class PathTest(TunnelTestCase):

    def setUp(self) -> None:
        self.configure(gateway("ipsec", ["192.0.2.0/24"]))

    def test_0000_a_session_that_doesnt_pass_the_tunnel_end(self):
        # The client's session to the DMZ doesn't pass gateway B: the request stays out of the tunnel
        session = self._env.configuration.network.create_session("attacker", ["client", "gw_a", "transit", "dmz"],
                                                                 src_service="attacker", dst_service="web")

        response = self.send(DMZ_IP, "web", session)

        self.assertEqual((response.src_ip, response.dst_ip), (DMZ_IP, CLIENT_IP))
        self.assertEqual(self.processor("gw_a.gateway").entered, [False])


class RefusalTest(TunnelTestCase):

    def test_0000_a_tunnel_that_doesnt_exist(self):
        self.configure(gateway("gre", ["10.2.0.0/16"]))

        self.assertIn("doesn't exist", self.terminated())

    def test_0001_a_tunnel_that_doesnt_start_at_the_node(self):
        self.configure(gateway("backwards", ["10.2.0.0/16"]))

        self.assertIn("doesn't start at its node", self.terminated())

    def test_0002_without_declaring_the_operation(self):
        self.configure(gateway("ipsec", ["10.2.0.0/16"], type="test_undeclared_gateway"))

        self.assertIn("without declaring it", self.terminated())


if __name__ == '__main__':
    unittest.main()
