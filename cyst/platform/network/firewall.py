from typing import Any, Dict, List, NamedTuple, Optional, Tuple
from netaddr import IPAddress, IPNetwork

from cyst.api.host.service import ActiveService, ActiveServiceDescription
from cyst.api.environment.message import Message, MessageType
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.network.firewall import Firewall, FirewallChainType, FirewallRule, FirewallPolicy
from cyst.api.network.traffic import TrafficControl, TrafficPoint, TrafficProcessor
from cyst.api.utils.duration import Duration, secs



class FirewallImpl(TrafficProcessor, Firewall):

    class FirewallChain:
        def __init__(self, type: FirewallChainType, policy: FirewallPolicy = FirewallPolicy.DENY) -> None:
            self._type = type
            self._default_policy = policy
            self._rules: List[FirewallRule] = []

        @property
        def default_policy(self) -> FirewallPolicy:
            return self._default_policy

        @property
        def type(self) -> FirewallChainType:
            return self._type

        def set_default_policy(self, policy: FirewallPolicy) -> None:
            self._default_policy = policy

        def add_rule(self, rule: FirewallRule) -> None:
            self._rules.append(rule)

        def remove_rule(self, index: int) -> None:
            del self._rules[index]

        def list_rules(self) -> List[FirewallRule]:
            return self._rules

        def evaluate(self, src_ip: IPAddress, dst_ip: IPAddress, dst_service: str) -> bool:
            for rule in self._rules:
                if src_ip in rule.src_net and dst_ip in rule.dst_net and (rule.service == "*" or dst_service == rule.service):
                    if rule.policy == FirewallPolicy.ALLOW:
                        return True
                    elif rule.policy == FirewallPolicy.DENY:
                        return False

            return self._default_policy == FirewallPolicy.ALLOW

    def __init__(self, env: EnvironmentMessaging = None, args: Optional[Dict[str, Any]] = None) -> None:
        """
        :param args: The firewall's configuration: `default_policy`, the policy of the chains (deny by default), and
            `chains`, the chains' configurations (a list of FirewallChainConfig), which set their policies and rules.
        """
        self._msg = env
        args = args or {}
        default_policy = args.get("default_policy", FirewallPolicy.DENY)

        self._chains = {
            FirewallChainType.INPUT: FirewallImpl.FirewallChain(FirewallChainType.INPUT, default_policy),
            FirewallChainType.OUTPUT: FirewallImpl.FirewallChain(FirewallChainType.OUTPUT, default_policy),
            FirewallChainType.FORWARD: FirewallImpl.FirewallChain(FirewallChainType.FORWARD, default_policy)
        }

        for chain in args.get("chains", []):
            self.set_default_policy(chain.type, chain.policy)
            for rule in chain.rules:
                self.add_rule(chain.type, rule)

    async def run(self):
        pass

    def add_rule(self, chain: FirewallChainType, rule: FirewallRule) -> None:
        self._chains[chain].add_rule(rule)

    def remove_rule(self, chain: FirewallChainType, index: int) -> None:
        self._chains[chain].remove_rule(index)

    def list_rules(self, chain: Optional[FirewallChainType] = None) -> List[Tuple[FirewallChainType, FirewallPolicy, List[FirewallRule]]]:
        if not chain:
            return [(x.type, x.default_policy, x.list_rules()) for x in self._chains.values()]

        return NotImplemented  #MYPY:  Case not Handled

    def set_default_policy(self, chain: FirewallChainType, policy: FirewallPolicy) -> None:
        self._chains[chain].set_default_policy(policy)

    def get_default_policy(self, chain: FirewallChainType) -> FirewallPolicy:
        return self._chains[chain].default_policy

    def evaluate(self, chain: FirewallChainType, src_ip: IPAddress, dst_ip: IPAddress,
                 dst_service: str) -> bool:
        return self._chains[chain].evaluate(src_ip, dst_ip, dst_service)

    async def process_message(self, message: Message) -> None:
        pass

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        # Stateful: a response is let back; a session is established regardless of firewalls on its way
        # A known gap: whether the message is in a tunnel isn't in a processor's view, so this reads the platform's
        # record, which a firewall plugin couldn't. Imported here: traffic needs node, which needs this module.
        from cyst.platform.environment.traffic import TrafficControlImpl
        if message.type != MessageType.REQUEST or TrafficControlImpl.cast_from(control).message.transit.in_tunnel:
            return True, secs(0)

        chain = _CHAINS[control.point]
        # The router switches a request between two hosts of the network it arrived from
        if chain == FirewallChainType.FORWARD and control.ingress is not None:
            ingress = next(port for port in control.ports if port.index == control.ingress)
            if ingress.net is not None and message.dst_ip in ingress.net:
                return True, secs(0)

        return self.evaluate(chain, message.src_ip, message.dst_ip, message.dst_service), secs(0)


# The chain for the requests at each traffic point
_CHAINS = {
    TrafficPoint.INCOMING: FirewallChainType.INPUT,
    TrafficPoint.OUTGOING: FirewallChainType.OUTPUT,
    TrafficPoint.FORWARDED: FirewallChainType.FORWARD,
}


def create_firewall(msg: EnvironmentMessaging, res: EnvironmentResources, id: str, args: Optional[Dict[str, Any]]) -> ActiveService:
    fw = FirewallImpl(msg, args)
    return fw


service_description = ActiveServiceDescription(
    name="firewall",
    version="0.7.0",
    description="An implementation of a firewall service",
    creation_fn=create_firewall,
    required_capabilities=frozenset()
)