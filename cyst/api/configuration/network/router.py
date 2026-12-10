from dataclasses import dataclass, field
from deprecated.sphinx import versionchanged
from typing import List, Union, Optional
from uuid import uuid4
from serde import serialize, coerce

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.configuration.host.service import ActiveServiceConfig
from cyst.api.configuration.network.elements import InterfaceConfig, RouteConfig
from cyst.api.configuration.network.firewall import FirewallConfig


@versionchanged(version="0.7.0", reason="A router is a node with the routing processor. Without a firewall, it lets all traffic pass.")
@serialize(type_check=coerce)
@dataclass
class RouterConfig(ConfigItem):
    """ Configuration of a network router.

    A router is a node that forwards messages between networks. It gets the routing processor, which forwards the
    traffic passing through the router by the networks of its ports and by its routing table. A router is the gateway
    of the hosts linked to it, and gives an address to those that don't have one. Hosts linked to the router's ports
    of one network reach each other through the router; to link many nodes of one network, use a switch (see
    :class:`cyst.api.configuration.network.switch.SwitchConfig`).

    Without a firewall, a router lets all traffic pass. With one, its chains decide: FORWARD the traffic the router
    forwards, INPUT the traffic to the router, OUTPUT the traffic from it (see :class:`cyst.api.network.firewall.Firewall`).

    :param interfaces: The router's ports.
    :type interfaces: List[Union[InterfaceConfig, str]]

    :param traffic_processors: Active services acting as traffic processors, and at most one firewall. They process
        the traffic after the routing processor, in their order.
    :type traffic_processors: List[Union[FirewallConfig, ActiveServiceConfig, str]]

    :param routing_table: Static routes to networks that aren't on the router's ports, which are routed without them.
    :type routing_table: List[RouteConfig]
    """
    interfaces: List[Union[InterfaceConfig, str]]
    traffic_processors: List[Union[FirewallConfig, ActiveServiceConfig, str]]
    routing_table: List[RouteConfig] = field(default_factory=list)  # TODO: check if such a default is ok
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__router"
    id: str = ""

