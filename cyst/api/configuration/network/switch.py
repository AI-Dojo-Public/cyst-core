from dataclasses import dataclass, field
from deprecated.sphinx import versionadded
from typing import List, Union
from uuid import uuid4
from serde import serialize, coerce

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.configuration.host.service import ActiveServiceConfig
from cyst.api.configuration.network.firewall import FirewallConfig


@versionadded(version="0.7.0")
@serialize(type_check=coerce)
@dataclass
class SwitchConfig(ConfigItem):
    """ Configuration of a network switch.

    A switch links the nodes of one network into a switched segment: a message between two nodes of the segment passes
    the switches between them, without the routing and without decreasing its TTL. The traffic processors of a switch
    see the messages passing through it, so they can observe them (e.g., as a mirror port does), delay or drop them.

    A switch has ports without addresses, which are created as the switch is connected (a connection's port index of
    the switch, or -1 for the next free one). A node connected to a switch must have an interface for the link; an
    interface without an address gets the next free address of the network of the router port in the switched
    segment, when the environment is initialized.

    :param traffic_processors: A list of either active services that are acting as traffic processors, or firewalls.
    :type traffic_processors: List[Union[FirewallConfig, ActiveServiceConfig, str]]
    """
    traffic_processors: List[Union[FirewallConfig, ActiveServiceConfig, str]] = field(default_factory=list)
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__switch"
    id: str = ""
