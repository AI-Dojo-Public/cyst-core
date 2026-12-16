"""
The firewall: its chains, and the source address of messages at a router.

- a firewall evaluates requests by the chain of where they are: INPUT at their destination, OUTPUT at their sender,
  FORWARD on the way; responses get back,

- the router's firewall evaluates the source address of the message as it is on the wire, i.e., `message.src_ip`,
  including a rewrite by a traffic processor, not the address of the message's first hop,
- traffic within one subnet passes the router without the firewall; between subnets, the firewall decides,
- a message forwarded at the end of a (proxy) session leaves from the address of the session end's outgoing interface,
  as from a pivot: the router's firewall evaluates that address, and the receiver sees it as the source.
"""
import unittest
from typing import Any, Dict, List, Optional, Tuple

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, RouterConfig, PassiveServiceConfig, ActiveServiceConfig, \
    InterfaceConfig, ConnectionConfig, AccessLevel, FirewallConfig, FirewallChainConfig
from cyst.api.environment.environment import Environment
from cyst.api.environment.message import Message, MessageType, Request, Response, StatusOrigin, StatusValue
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import ActiveServiceDescription, Service
from cyst.api.network.firewall import FirewallRule, FirewallPolicy, FirewallChainType
from cyst.api.network.session import Session
from cyst.api.network.traffic import TrafficProcessor, TrafficControl, TrafficPoint, TrafficOperation
from cyst.api.utils.duration import Duration, secs

from cyst_services.scripted_actor.main import ScriptedActorControl

CLIENT_IP = IPAddress("10.0.0.2")
NATTED_IP = IPAddress("10.0.0.50")
NEIGHBOUR_IP = IPAddress("10.0.0.3")
PIVOT_IP = IPAddress("10.0.1.4")
SERVER_IP = IPAddress("10.0.2.3")


# ----------------------------------------------------------------------------------------------------------------------
# Test processors
# ----------------------------------------------------------------------------------------------------------------------
class SourceNat(TrafficProcessor):
    """Rewrites the source of requests leaving its node, and restores the destination of their responses."""
    operations = {TrafficOperation.REWRITE}

    def __init__(self, msg: EnvironmentMessaging, res: EnvironmentResources, id: str, args: Optional[Dict[str, Any]]):
        self._address = IPAddress(args["address"])
        # Request ID -> the original source
        self._connections: Dict[int, IPAddress] = {}

    async def run(self) -> None:
        pass

    async def process_message(self, message: Message) -> None:
        pass

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        if message.type == MessageType.REQUEST and control.point == TrafficPoint.OUTGOING:
            self._connections[message.id] = message.src_ip
            control.rewrite(src_ip=self._address)
        elif message.type == MessageType.RESPONSE and message.id in self._connections:
            control.rewrite(dst_ip=self._connections.pop(message.id))
        return True, secs(0)


class SourceProbe(TrafficProcessor):
    """Records the source of requests arriving at its node."""

    def __init__(self, msg, res, id, args):
        self.sources: List[IPAddress] = []

    async def run(self) -> None:
        pass

    async def process_message(self, message: Message) -> None:
        pass

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        if message.type == MessageType.REQUEST and control.point == TrafficPoint.INCOMING:
            self.sources.append(message.src_ip)
        return True, secs(0)


TEST_SERVICES = [
    ActiveServiceDescription("test_source_nat", "0.7.0", "Rewrites the source of outgoing requests", SourceNat, frozenset()),
    ActiveServiceDescription("test_source_probe", "0.7.0", "Records the source of incoming requests", SourceProbe, frozenset()),
]


# ----------------------------------------------------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------------------------------------------------
def node(id: str, ip: IPAddress, net: str, active=None, passive=None, processors=None) -> NodeConfig:
    return NodeConfig(active_services=active or [], passive_services=passive or [], shell="",
                      traffic_processors=processors or [], interfaces=[InterfaceConfig(ip, IPNetwork(net))], id=id)


def service(name: str) -> PassiveServiceConfig:
    return PassiveServiceConfig(name=name, owner="root", version="1.0.0", local=False,
                                access_level=AccessLevel.LIMITED)


def allow(src: str, dst: str) -> FirewallRule:
    return FirewallRule(IPNetwork(src), IPNetwork(dst), "*", FirewallPolicy.ALLOW)


def create_configuration(rules: List[FirewallRule], client_nat: bool = False,
                         firewalls: Optional[Dict[str, FirewallConfig]] = None, router_input: bool = False) -> List:
    """
    A client, its neighbour in the same subnet, a pivot, and a server, each in its own port of one router, whose
    firewall denies forwarding unless a rule allows it, and denies traffic to or from the router unless `router_input`.
    A node in `firewalls` has the firewall as its first traffic processor.
    """
    firewalls = firewalls or {}
    attacker = ActiveServiceConfig(type="scripted_actor", name="attacker", owner="attacker",
                                   access_level=AccessLevel.LIMITED, id="client.attacker")
    nat = [ActiveServiceConfig(type="test_source_nat", name="nat", owner="root", access_level=AccessLevel.ELEVATED,
                               configuration={"address": str(NATTED_IP)}, id="client.nat")] if client_nat else []
    probe = ActiveServiceConfig(type="test_source_probe", name="probe", owner="root",
                                access_level=AccessLevel.ELEVATED, id="server.probe")

    def first(id: str) -> List:
        return [firewalls[id]] if id in firewalls else []

    client = node("client", CLIENT_IP, "10.0.0.0/24", active=[attacker], processors=first("client") + nat)
    neighbour = node("neighbour", NEIGHBOUR_IP, "10.0.0.0/24", passive=[service("web")])
    pivot = node("pivot", PIVOT_IP, "10.0.1.0/24", passive=[service("ssh")])
    server = node("server", SERVER_IP, "10.0.2.0/24", passive=[service("web")], processors=first("server") + [probe])

    chains = [FirewallChainConfig(type=FirewallChainType.FORWARD, policy=FirewallPolicy.DENY, rules=rules)]
    if router_input:
        chains.append(FirewallChainConfig(type=FirewallChainType.INPUT, policy=FirewallPolicy.ALLOW, rules=[]))

    router = RouterConfig(
        interfaces=[
            InterfaceConfig(IPAddress("10.0.0.1"), IPNetwork("10.0.0.0/24"), index=0),
            InterfaceConfig(IPAddress("10.0.0.1"), IPNetwork("10.0.0.0/24"), index=1),
            InterfaceConfig(IPAddress("10.0.1.1"), IPNetwork("10.0.1.0/24"), index=2),
            InterfaceConfig(IPAddress("10.0.2.1"), IPNetwork("10.0.2.0/24"), index=3),
        ],
        traffic_processors=[FirewallConfig(default_policy=FirewallPolicy.DENY, chains=chains)],
        id="router",
    )

    return [client, neighbour, pivot, server, router,
            ConnectionConfig(client, 0, router, 0),
            ConnectionConfig(neighbour, 0, router, 1),
            ConnectionConfig(pivot, 0, router, 2),
            ConnectionConfig(server, 0, router, 3)]


class RouterFirewallTestCase(unittest.TestCase):

    def configure(self, rules: List[FirewallRule], client_nat: bool = False,
                  firewalls: Optional[Dict[str, FirewallConfig]] = None, router_input: bool = False) -> None:
        self._env = Environment.create()
        # Bypassing private guards, like test_traffic_processing.py does.
        for description in TEST_SERVICES:
            self._env._service_store.add_service(description)
        self._env.configure(*create_configuration(rules, client_nat, firewalls, router_input))
        self._env.control.init()

        attacker = self._env.configuration.general.get_object_by_id("client.attacker", Service)
        self._attacker = self._env.configuration.service.get_service_interface(attacker.active_service,
                                                                              ScriptedActorControl)
        self._echo = self._env.resources.action_store.get("cyst:test:echo_success")

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def send(self, ip: IPAddress, service: str, session: Optional[Session] = None) -> Response:
        self._attacker.execute_action(str(ip), service, self._echo, session=session)
        self._env.control.run()
        return self._attacker.get_last_response()

    def assertPassed(self, response: Response) -> None:
        self.assertEqual((response.status.origin, response.status.value), (StatusOrigin.SERVICE, StatusValue.SUCCESS))

    def assertBlocked(self, response: Response) -> None:
        self.assertEqual((response.status.origin, response.status.value), (StatusOrigin.NETWORK, StatusValue.FAILURE))

    def server_saw(self) -> List[IPAddress]:
        return self._env.infrastructure.service_store.get_active_service("server.probe").sources


# ----------------------------------------------------------------------------------------------------------------------
# The source the firewall evaluates
# ----------------------------------------------------------------------------------------------------------------------
class MessageSourceTest(RouterFirewallTestCase):

    def test_0000_rule_for_the_sender(self):
        self.configure([allow("10.0.0.2/32", "10.0.2.0/24")])

        self.assertPassed(self.send(SERVER_IP, "web"))

    def test_0001_rule_for_the_rewritten_source(self):
        self.configure([allow("10.0.0.50/32", "10.0.2.0/24")], client_nat=True)

        self.assertPassed(self.send(SERVER_IP, "web"))
        self.assertEqual(self.server_saw(), [NATTED_IP])

    def test_0002_rule_for_the_source_before_the_rewrite(self):
        self.configure([allow("10.0.0.2/32", "10.0.2.0/24")], client_nat=True)

        self.assertBlocked(self.send(SERVER_IP, "web"))
        self.assertEqual(self.server_saw(), [])


# ----------------------------------------------------------------------------------------------------------------------
# Subnets
# ----------------------------------------------------------------------------------------------------------------------
class SubnetTest(RouterFirewallTestCase):

    def test_0000_within_one_subnet_without_a_rule(self):
        self.configure([])

        self.assertPassed(self.send(NEIGHBOUR_IP, "web"))

    def test_0001_between_subnets_without_a_rule(self):
        self.configure([])

        self.assertBlocked(self.send(SERVER_IP, "web"))


# ----------------------------------------------------------------------------------------------------------------------
# The end of a session
# ----------------------------------------------------------------------------------------------------------------------
class SessionEndTest(RouterFirewallTestCase):

    def session(self) -> Session:
        # Sessions ignore the firewall: this one exists although no rule allows client -> pivot.
        return self._env.configuration.network.create_session("attacker", ["client", "router", "pivot"],
                                                              src_service="attacker", dst_service="ssh")

    def test_0000_rule_for_the_session_end(self):
        self.configure([allow("10.0.1.4/32", "10.0.2.0/24")])

        response = self.send(SERVER_IP, "web", session=self.session())

        self.assertPassed(response)
        self.assertEqual((response.src_ip, response.src_service), (SERVER_IP, "web"))
        self.assertEqual(response.dst_ip, CLIENT_IP)
        self.assertEqual(self.server_saw(), [PIVOT_IP])

    def test_0001_rule_for_the_session_start_does_not_apply(self):
        self.configure([allow("10.0.0.2/32", "10.0.2.0/24")])

        self.assertBlocked(self.send(SERVER_IP, "web", session=self.session()))
        self.assertEqual(self.server_saw(), [])


# ----------------------------------------------------------------------------------------------------------------------
# The chains by where the traffic is
# ----------------------------------------------------------------------------------------------------------------------
def firewall(chain: FirewallChainType, policy: FirewallPolicy) -> FirewallConfig:
    """A firewall that lets everything pass, except by the chain."""
    return FirewallConfig(default_policy=FirewallPolicy.ALLOW,
                          chains=[FirewallChainConfig(type=chain, policy=policy, rules=[])])


class ChainTest(RouterFirewallTestCase):
    """INPUT at the destination, OUTPUT at the sender, FORWARD on the way; requests only."""

    def test_0000_input_of_the_destination(self):
        self.configure([allow("10.0.0.0/24", "10.0.2.0/24")],
                       firewalls={"server": firewall(FirewallChainType.INPUT, FirewallPolicy.DENY)})

        self.assertBlocked(self.send(SERVER_IP, "web"))
        self.assertEqual(self.server_saw(), [])

    def test_0001_output_of_the_sender(self):
        self.configure([allow("10.0.0.0/24", "10.0.2.0/24")],
                       firewalls={"client": firewall(FirewallChainType.OUTPUT, FirewallPolicy.DENY)})

        self.assertBlocked(self.send(SERVER_IP, "web"))
        self.assertEqual(self.server_saw(), [])

    def test_0002_responses_pass(self):
        # The server's firewall denies everything it sends, but the response to a request it let in gets back
        self.configure([allow("10.0.0.0/24", "10.0.2.0/24")],
                       firewalls={"server": firewall(FirewallChainType.OUTPUT, FirewallPolicy.DENY)})

        self.assertPassed(self.send(SERVER_IP, "web"))

    def test_0003_input_of_a_router(self):
        # The router's default policy denies the traffic addressed to the router, too
        self.configure([])

        self.assertBlocked(self.send(IPAddress("10.0.0.1"), ""))

    def test_0004_input_of_a_router_allowed(self):
        self.configure([], router_input=True)

        self.assertPassed(self.send(IPAddress("10.0.0.1"), ""))


if __name__ == '__main__':
    unittest.main()
