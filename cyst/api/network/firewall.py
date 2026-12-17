from abc import ABC, abstractmethod
from dataclasses import dataclass
from deprecated.sphinx import versionchanged
from enum import Enum
from typing import List, Optional, Tuple
from netaddr import IPAddress, IPNetwork


class FirewallPolicy(Enum):
    """
    Represents a firewall policy, which dictates how network traffic is handled.

    Possible values:
        :ALLOW: The traffic is allowed to pass.
        :DENY: The traffic is dropped.
    """
    ALLOW = 0,
    DENY = 1


@versionchanged(version="0.7.0", reason="Frozen, a value.")
@dataclass(frozen=True)
class FirewallRule:
    """
    Represents a firewall rule, which applies a firewall policy based on source and destination.

    :param src_net: A source network of a traffic.
    :type src_net: IPNetwork

    :param dst_net: A destination network of a traffic.
    :type dst_net: IPNetwork

    :param service: A name of the destination service.
    :type service: str

    :param policy: A policy that should be applied.
    :type policy: FirewallPolicy
    """
    src_net: IPNetwork
    dst_net: IPNetwork
    service: str
    policy: FirewallPolicy


@versionchanged(version="0.7.0", reason="The chains follow where the traffic is relative to the firewall's node.")
class FirewallChainType(Enum):
    """
    A firewall chain represents a set of rules that are applied to a network traffic. The type depends on the direction
    of the traffic, i.e., on where it is relative to the firewall's node (see
    :class:`cyst.api.network.traffic.TrafficPoint`).

    Possible values:
        :INPUT: The traffic is destined to the firewall's node (it is incoming there).
        :OUTPUT: The traffic originates at the firewall's node (it is outgoing from there).
        :FORWARD: The traffic is passing through the firewall's node.
    """
    INPUT = 0,
    OUTPUT = 1,
    FORWARD = 2


@versionchanged(version="0.7.0", reason="A firewall is a traffic processor. Removed add_local_ip and remove_local_ip.")
class Firewall(ABC):
    """
    Firewall is represented as a collection of chains, with a default policy that is applied, unless specified
    otherwise.

    As a traffic processor, a firewall evaluates the requests at its node by the chain of where they are: INPUT for
    those addressed to the node, OUTPUT for those the node sends, FORWARD for those passing through it. A request is
    evaluated as it is on the wire at the node, with the rewrites of the traffic processors before the firewall. A
    denied request is dropped.

    The firewall is stateful: responses aren't evaluated, as the response to a request that was let through is always
    let back. Neither are messages travelling in a session, which is established regardless of firewalls on its way.
    A request passing a router between two hosts of one network doesn't meet the FORWARD chain: the router
    switches it.
    """
    @abstractmethod
    def list_rules(self, chain: Optional[FirewallChainType] = None) -> List[Tuple[FirewallChainType, FirewallPolicy,
                                                                                  List[FirewallRule]]]:
        """
        List rules registered in the firewall.

        :param chain: If specified, lists only rules associated with the given chain.
        :type chain: Optional[FirewallChainType]

        :return: A collection of rules with associated chain and the default policy.
        """

    @abstractmethod
    def add_rule(self, chain: FirewallChainType, rule: FirewallRule) -> None:
        """
        Adds a rule to a given chain.

        :param chain: The chain to apply the rule to.
        :type chain: FirewallChainType

        :param rule: The rule to add.
        :type rule: FirewallRule
        """

    @abstractmethod
    def remove_rule(self, chain: FirewallChainType, index: int) -> None:
        """
        Removes a rule from a given chain.

        :param chain: The chain to remove the rule from.
        :type chain: FirewallChainType

        :param index: An index of the rule within the chain.
        :type index: int
        """

    @abstractmethod
    def set_default_policy(self, chain: FirewallChainType, policy: FirewallPolicy) -> None:
        """
        Sets a default policy for a given chain.

        :param chain: The chain to set default policy at.
        :type chain: FirewallChainType

        :param policy: The default policy to set.
        :type policy: FirewallPolicy
        """

    @abstractmethod
    def get_default_policy(self, chain: FirewallChainType) -> FirewallPolicy:
        """
        Gets the default policy for a given chain.

        :param chain: The chain to get the policy from.
        :type chain: FirewallChainType

        :return: The default policy.
        """

    @versionchanged(version="0.7.0", reason="Added the chain parameter, and it returns only whether the traffic passes.")
    @abstractmethod
    def evaluate(self, chain: FirewallChainType, src_ip: IPAddress, dst_ip: IPAddress,
                 dst_service: str) -> bool:
        """
        Evaluates, whether a traffic with given source and destination will pass through or not, according to the rules
        of the chain.

        :param chain: The chain to evaluate the traffic by.
        :type chain: FirewallChainType

        :param src_ip: The source IP of the traffic.
        :type src_ip: IPAddress

        :param dst_ip: The destination IP of the traffic.
        :type dst_ip: IPAddress

        :param dst_service: The destination service of the traffic.
        :type dst_service: str

        :return: True if the traffic passes, False otherwise.
        """
