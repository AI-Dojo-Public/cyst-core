"""
Switches.

::

                     s2 --- d (10.0.1.20)
                     |
    a (10.0.1.10) -- s1 -- r1 (10.0.1.1) -- server (10.0.2.2)
    b, c (no address) /|
                      r2 (10.0.1.254) -- e (10.0.3.2)

- a node without an address behind a switch gets the next free one of the network of the router port in its segment,
  with that router as its gateway,
- within a switched segment, a message goes from node to node through the switches, without a router and without
  decreasing its TTL; to another network, through the segment's router,
- a route by a port to a segment with several routers needs a gateway, and goes to that router,
- a node that isn't on the segment is unreachable, for a host as for a router,
- a session's path goes through the switches,
- a switch's traffic processors see the messages passing through, and can drop them,
- what is added after the topology was finished is finished as it is added: addresses, routes; ports aren't replaced.
"""
import unittest

from typing import Any, Dict, List, Optional, Tuple

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import AccessLevel, ActiveServiceConfig, ConnectionConfig, FirewallChainConfig, \
    FirewallChainType, FirewallConfig, FirewallPolicy, InterfaceConfig, NodeConfig, PassiveServiceConfig, \
    RouteConfig, RouterConfig, SwitchConfig
from cyst.api.environment.environment import Environment
from cyst.api.environment.message import Message, MessageType, Response, StatusOrigin, StatusValue
from cyst.api.host.service import ActiveServiceDescription, Service
from cyst.api.network.traffic import TrafficControl, TrafficPoint, TrafficProcessor
from cyst.api.utils.duration import Duration, secs
from cyst.api.environment.errors import ConfigurationError

from cyst.platform.environment.traffic import TrafficControlImpl

from cyst_services.scripted_actor.main import ScriptedActorControl

A_IP = IPAddress("10.0.1.10")
D_IP = IPAddress("10.0.1.20")
SERVER_IP = IPAddress("10.0.2.2")
E_IP = IPAddress("10.0.3.2")


class Probe(TrafficProcessor):
    """Records the requests it sees: where, and with which TTL."""

    def __init__(self, msg, res, id, args):
        self.seen: List[Tuple[TrafficPoint, IPAddress, int]] = []

    async def run(self) -> None:
        pass

    async def process_message(self, message: Message) -> None:
        pass

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        if message.type == MessageType.REQUEST:
            # The TTL isn't in a processor's view; the test reads it from the platform's record
            self.seen.append((control.point, message.dst_ip, TrafficControlImpl.cast_from(control).message.transit.ttl))
        return True, secs(0)


def probe(node: str) -> ActiveServiceConfig:
    return ActiveServiceConfig(type="test_switch_probe", name="probe", owner="root", access_level=AccessLevel.ELEVATED,
                               id=f"{node}.probe")


def actor(node: str) -> ActiveServiceConfig:
    return ActiveServiceConfig(type="scripted_actor", name="actor", owner="user", access_level=AccessLevel.LIMITED,
                               id=f"{node}.actor")


def host(id: str, ip: Optional[str] = None, net: str = "10.0.1.0/24", actors: bool = False) -> NodeConfig:
    web = PassiveServiceConfig(name="web", owner="www", version="1.0.0", local=False, access_level=AccessLevel.LIMITED)
    return NodeConfig(active_services=[actor(id)] if actors else [], passive_services=[web], shell="",
                      traffic_processors=[probe(id)],
                      interfaces=[InterfaceConfig(IPAddress(ip), IPNetwork(net), index=0)] if ip else [], id=id)


def create_configuration(gateway: bool = True, s1_firewall: bool = False, third_router: bool = False) -> List:
    a = host("a", "10.0.1.10", actors=True)
    b = host("b")
    c = host("c")
    d = host("d", "10.0.1.20")
    server = host("server", "10.0.2.2", "10.0.2.0/24", actors=True)
    e = host("e", "10.0.3.2", "10.0.3.0/24")

    firewall = [FirewallConfig(default_policy=FirewallPolicy.ALLOW, chains=[
        FirewallChainConfig(type=FirewallChainType.FORWARD, policy=FirewallPolicy.DENY, rules=[])])]
    s1 = SwitchConfig(traffic_processors=[probe("s1")] + (firewall if s1_firewall else []), id="s1")
    s2 = SwitchConfig(traffic_processors=[probe("s2")], id="s2")

    r1 = RouterConfig(
        interfaces=[InterfaceConfig(IPAddress("10.0.1.1"), IPNetwork("10.0.1.0/24"), index=0),
                    InterfaceConfig(IPAddress("10.0.2.1"), IPNetwork("10.0.2.0/24"), index=1)],
        traffic_processors=[probe("r1")],
        routing_table=[RouteConfig(IPNetwork("10.0.3.0/24"), 0,
                                   gateway=IPAddress("10.0.1.254") if gateway else None)],
        id="r1")
    r2 = RouterConfig(
        interfaces=[InterfaceConfig(IPAddress("10.0.1.254"), IPNetwork("10.0.1.0/24"), index=0),
                    InterfaceConfig(IPAddress("10.0.3.1"), IPNetwork("10.0.3.0/24"), index=1)],
        traffic_processors=[probe("r2")], id="r2")

    r3 = [RouterConfig(interfaces=[InterfaceConfig(IPAddress("10.0.1.253"), IPNetwork("10.0.1.0/24"), index=0)],
                       traffic_processors=[], id="r3")] if third_router else []

    return [a, b, c, d, server, e, s1, s2, r1, r2, *r3,
            *[ConnectionConfig(router, 0, s1, 6) for router in r3],
            ConnectionConfig(r1, 0, s1, 0),
            ConnectionConfig(a, 0, s1, 1),
            ConnectionConfig(b, -1, s1, 2),
            ConnectionConfig(c, -1, s1, 3),
            ConnectionConfig(s1, 4, s2, 0),
            ConnectionConfig(d, 0, s2, 1),
            ConnectionConfig(r2, 0, s1, 5),
            ConnectionConfig(server, 0, r1, 1),
            ConnectionConfig(e, 0, r2, 1)]


def bare_environment() -> Environment:
    env = Environment.create()
    # Bypassing private guards, like test_traffic_processing.py does.
    env._service_store.add_service(ActiveServiceDescription("test_switch_probe", "0.7.0", "Records requests", Probe, frozenset()))
    return env


def environment(**options) -> Environment:
    env = bare_environment()
    env.configure(*create_configuration(**options))
    return env


class SwitchTest(unittest.TestCase):

    def setUp(self) -> None:
        self.configure()

    def configure(self, **options) -> None:
        self._env = environment(**options)
        self._env.control.init()
        self._echo = self._env.resources.action_store.get("cyst:test:echo_success")

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def node(self, id: str):
        return self._env._platform._network.get_node_by_id(id)

    def seen(self, node: str) -> List[Tuple[TrafficPoint, IPAddress, int]]:
        return self._env.infrastructure.service_store.get_active_service(f"{node}.probe").seen

    def send(self, node: str, dst: IPAddress, session=None) -> Response:
        service = self._env.configuration.general.get_object_by_id(f"{node}.actor", Service)
        actor = self._env.configuration.service.get_service_interface(service.active_service, ScriptedActorControl)
        actor.execute_action(str(dst), "web", self._echo, session=session)
        self._env.control.run()
        return actor.get_last_response()

    def assertPassed(self, response: Response) -> None:
        self.assertEqual((response.status.origin, response.status.value), (StatusOrigin.SERVICE, StatusValue.SUCCESS))

    # ------------------------------------------------------------------------------------------------------------------
    def test_0000_addresses_behind_a_switch(self):
        interfaces = [self.node(id).interfaces[0] for id in ("b", "c")]

        self.assertEqual([str(i.ip) for i in interfaces], ["10.0.1.2", "10.0.1.3"])
        self.assertEqual([str(i.gateway) for i in interfaces], ["10.0.1.1", "10.0.1.1"])
        self.assertEqual(str(interfaces[0].net.cidr), "10.0.1.0/24")

    def test_0001_within_the_segment(self):
        self.assertPassed(self.send("a", D_IP))

        self.assertEqual(self.seen("s1"), [(TrafficPoint.FORWARDED, D_IP, 64)])
        self.assertEqual(self.seen("s2"), [(TrafficPoint.FORWARDED, D_IP, 64)])
        self.assertEqual(self.seen("r1"), [])
        self.assertEqual(self.seen("d"), [(TrafficPoint.INCOMING, D_IP, 64)])

    def test_0002_to_another_network(self):
        self.assertPassed(self.send("a", SERVER_IP))

        self.assertEqual(self.seen("r1"), [(TrafficPoint.FORWARDED, SERVER_IP, 64)])
        self.assertEqual(self.seen("server"), [(TrafficPoint.INCOMING, SERVER_IP, 63)])
        self.assertEqual(self.seen("s2"), [])

    def test_0003_by_the_gateway_of_a_route(self):
        # From the server, r1 routes to e's network by its port to s1, to r2 there
        self.assertPassed(self.send("server", E_IP))

        self.assertEqual(self.seen("s1"), [(TrafficPoint.FORWARDED, E_IP, 63)])
        self.assertEqual(self.seen("r2"), [(TrafficPoint.FORWARDED, E_IP, 63)])
        self.assertEqual(self.seen("e"), [(TrafficPoint.INCOMING, E_IP, 62)])

    def test_0004_a_route_without_a_gateway_to_the_only_other_router(self):
        self.configure(gateway=False)

        self.assertPassed(self.send("server", E_IP))
        self.assertEqual(self.seen("r2"), [(TrafficPoint.FORWARDED, E_IP, 63)])

    def test_0005_a_route_without_a_gateway_among_routers_fails(self):
        with self.assertRaisesRegex(ConfigurationError, "needs a gateway"):
            environment(gateway=False, third_router=True)

    def test_0006_not_on_the_segment_from_a_host(self):
        response = self.send("a", IPAddress("10.0.1.99"))

        self.assertEqual((response.status.origin, response.status.value, response.content),
                         (StatusOrigin.NETWORK, StatusValue.FAILURE, "Host unreachable"))
        self.assertEqual(self.seen("s1"), [])

    def test_0007_not_on_the_segment_from_a_router(self):
        response = self.send("server", IPAddress("10.0.1.99"))

        self.assertEqual((response.status.origin, response.status.value, response.content),
                         (StatusOrigin.NETWORK, StatusValue.FAILURE, "Host unreachable"))
        self.assertEqual(self.seen("r1"), [(TrafficPoint.FORWARDED, IPAddress("10.0.1.99"), 64)])
        self.assertEqual(self.seen("s1"), [])

    def test_0008_a_session_through_the_switches(self):
        session = self._env.configuration.network.create_session("user", ["a", "server"], src_service="actor",
                                                                 dst_service="web")

        self.assertEqual([hop.dst.id for hop in session.path_id], ["s1", "r1", "server"])
        self.assertPassed(self.send("a", SERVER_IP, session=session))

    def test_0009_a_switch_can_drop(self):
        self.configure(s1_firewall=True)

        response = self.send("a", D_IP)

        self.assertEqual((response.status.origin, response.status.value), (StatusOrigin.NETWORK, StatusValue.FAILURE))
        self.assertEqual(self.seen("s1"), [(TrafficPoint.FORWARDED, D_IP, 64)])
        self.assertEqual(self.seen("d"), [])

    def test_0010_no_router_to_get_an_address_from(self):
        b = host("b")
        switch = SwitchConfig(id="switch")
        env = bare_environment()

        with self.assertRaisesRegex(ConfigurationError, "has no address"):
            env.configure(b, switch, ConnectionConfig(b, -1, switch, 0))


    def test_0011_built_by_the_api(self):
        env = Environment.create()
        node = env.configuration.node
        network = env.configuration.network

        router = node.create_router("router")
        node.add_interface(router, node.create_interface("10.0.9.1", "255.255.255.0"))
        switch = node.create_switch("switch")
        host = node.create_node("host")
        for n in (router, switch, host):
            network.add_node(n)
        # The host is linked first: its address comes when the environment is initialized
        network.add_connection(host, switch)
        network.add_connection(router, switch, 0)
        env.control.init()

        self.assertEqual((str(host.interfaces[0].ip), str(host.interfaces[0].gateway)), ("10.0.9.2", "10.0.9.1"))
        env.control.cleanup(force=True)
        env.control.commit()

    # ------------------------------------------------------------------------------------------------------------------
    # Added after the topology was finished
    def test_0012_a_node_linked_later_gets_its_address_at_once(self):
        node = self._env.configuration.node
        network = self._env.configuration.network

        f = node.create_node("f")
        network.add_node(f)
        network.add_connection(f, self.node("s2"))

        self.assertEqual((str(f.interfaces[0].ip), str(f.interfaces[0].gateway)), ("10.0.1.4", "10.0.1.1"))
        hops, _ = self._env._platform._network.next_hop(self.node("a"), IPAddress("10.0.1.4"))
        self.assertEqual([hop.dst.id for hop in hops], ["s1", "s2", "f"])

    def test_0013_a_segment_linked_later_gives_addresses_when_it_has_a_router(self):
        node = self._env.configuration.node
        network = self._env.configuration.network

        f = node.create_node("f")
        s3 = node.create_switch("s3")
        for n in (f, s3):
            network.add_node(n)
        network.add_connection(f, s3)
        self.assertIsNone(f.interfaces[0].ip)

        network.add_connection(s3, self.node("s1"))
        self.assertEqual(str(f.interfaces[0].ip), "10.0.1.4")

    def test_0014_a_route_added_later_is_checked(self):
        self.configure(third_router=True)
        node = self._env.configuration.node
        route = node.create_route(IPNetwork("10.0.4.0/24"), 0, 10)

        with self.assertRaisesRegex(ConfigurationError, "needs a gateway"):
            node.add_route(self.node("r1"), route)
        self.assertNotIn(route, node.list_routes(self.node("r1")))

    def test_0015_a_port_is_not_replaced(self):
        node = self._env.configuration.node

        with self.assertRaisesRegex(ConfigurationError, "already has a port 0"):
            node.add_interface(self.node("a"), node.create_interface("10.0.1.30", "255.255.255.0"), 0)


if __name__ == '__main__':
    unittest.main()
