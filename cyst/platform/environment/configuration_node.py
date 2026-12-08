from __future__ import annotations

import uuid

from typing import TYPE_CHECKING, List, Optional, Union

from netaddr import IPAddress, IPNetwork

from cyst.api.environment.configuration import NodeConfiguration
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.host.service import ActiveService, Service
from cyst.api.network.elements import Route, Interface, Port
from cyst.api.logic.access import AccessLevel
from cyst.api.network.firewall import FirewallChainType, FirewallPolicy, FirewallRule
from cyst.api.network.node import Node

from cyst.platform.host.service import PassiveServiceImpl, ServiceImpl
from cyst.platform.network.elements import InterfaceImpl, PortImpl
from cyst.platform.network.node import NodeImpl
from cyst.platform.network.routing import RoutingProcessor

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform


class NodeConfigurationImpl(NodeConfiguration):
    def __init__(self, platform: CYSTPlatform):
        self._platform = platform

    def create_node(self, id: str, ip: Union[str, IPAddress] = "", mask: str = "", shell: Service = None) -> Node:
        return _create_node(self._platform, id, ip, mask, shell)

    def create_router(self, id: str, messaging: EnvironmentMessaging) -> Node:
        return _create_router(self._platform, id, messaging)

    def create_switch(self, id: str) -> Node:
        return _create_switch(self._platform, id)

    def create_port(self, ip: Union[str, IPAddress] = "", mask: str = "", index: int = 0,
                    id: str = "") -> Port:
        return _create_port(self._platform, ip, mask, index, id)

    def create_interface(self, ip: Union[str, IPAddress] = "", mask: str = "", index: int = 0,
                         id: str = "") -> Interface:
        return _create_interface(self._platform, ip, mask, index, id)

    def create_route(self, net: IPNetwork, port: int, metric: int, id: str = "",
                     gateway: Optional[IPAddress] = None) -> Route:
        return _create_route(self._platform, net, port, metric, id, gateway)

    def add_interface(self, node: Node, interface: Interface, index: int = -1) -> int:
        node = NodeImpl.cast_from(node)
        # A router has ports, not interfaces: it is the gateway
        if node.forwards:
            return node.add_port(interface.ip, interface.mask, index)
        else:
            return node.add_interface(InterfaceImpl.cast_from(interface), index)

    def set_interface(self, interface: Interface, ip: Union[str, IPAddress] = "", mask: str = "") -> None:
        iface = InterfaceImpl.cast_from(interface)

        if ip:
            iface.set_ip(ip)

        if mask:
            iface.set_mask(mask)

    def add_service(self, node: Node, *service: Service) -> None:
        node = NodeImpl.cast_from(node)

        for srv in service:
            node.add_service(ServiceImpl.cast_from(srv))

    def remove_service(self, node: Node, *service: Service) -> None:
        node = NodeImpl.cast_from(node)

        for srv in service:
            # The sessions that start or end at the service end with it
            for session in list(ServiceImpl.cast_from(srv).sessions.values()):
                self._platform.configuration.network.close_session(session)
            node.remove_service(ServiceImpl.cast_from(srv))

    def set_shell(self, node: Node, service: Service) -> None:
        NodeImpl.cast_from(node).set_shell(service)

    def add_traffic_processor(self, node: Node, processor: ActiveService) -> None:
        node = NodeImpl.cast_from(node)

        node.add_traffic_processor(processor)

    def add_route(self, node: Node, *route: Route) -> None:
        routing = _routing(node, "add a route to")
        for r in route:
            self._platform._network.check_route(NodeImpl.cast_from(node), r)
            routing.add_route(r)

    def add_routing_rule(self, node: Node, rule: FirewallRule) -> None:
        _router(node, "add a routing rule to").firewall.add_rule(FirewallChainType.FORWARD, rule)

    def set_routing_policy(self, node: Node, policy: FirewallPolicy) -> None:
        _router(node, "set a routing policy of").firewall.set_default_policy(FirewallChainType.FORWARD, policy)

    def list_routes(self, node: Node) -> List[Route]:
        return _routing(node, "list the routes of").routes


# ------------------------------------------------------------------------------------------------------------------
# NodeConfiguration
def _create_node(self: CYSTPlatform, id: str, ip: Union[str, IPAddress] = "", mask: str = "", shell: Service = None) -> Node:
    n = NodeImpl(id, "Node", ip, mask, shell)
    self._general_configuration.add_object(id, n)
    return n


def _router(node: Node, attempt: str) -> NodeImpl:
    node = NodeImpl.cast_from(node)
    if not node.forwards:
        raise RuntimeError(f"Attempting to {attempt} a node that isn't a router: {node.id}")
    return node


def _routing(node: Node, attempt: str) -> RoutingProcessor:
    node = NodeImpl.cast_from(node)
    routing = next((p for p in node.traffic_processors if isinstance(p, RoutingProcessor)), None)
    if not routing:
        raise RuntimeError(f"Attempting to {attempt} a node that doesn't route: {node.id}")
    return routing


def _create_router(self: CYSTPlatform, id: str, messaging: EnvironmentMessaging) -> Node:
    # A router is a node that forwards by a routing table
    r = NodeImpl(id, "Router")
    routing = self.configuration.service.create_active_service("routing", "root", "routing", r, AccessLevel.ELEVATED,
                                                               id=f"{id}.routing")
    r.add_traffic_processor(routing.active_service)
    # A passive service representing the router itself, for the purpose of exploitation
    # WARNING: No access policy is created, so the only way to abuse this service is to perform an exploitation
    r.add_service(PassiveServiceImpl("router", "router", "1.2.3", False, AccessLevel.LIMITED))
    self._general_configuration.add_object(id, r)
    return r


def _create_switch(self: CYSTPlatform, id: str) -> Node:
    # A switch is a node that switches
    s = NodeImpl(id)
    switching = self.configuration.service.create_active_service("switching", "root", "switching", s,
                                                                 AccessLevel.ELEVATED, id=f"{id}.switching")
    s.add_traffic_processor(switching.active_service)
    self._general_configuration.add_object(id, s)
    return s


def _create_port(self: CYSTPlatform, ip: Union[str, IPAddress] = "", mask: str = "", index: int = 0, id: str = "") -> Port:
    if not id:
        id = str(uuid.uuid4())
    i = PortImpl(ip, mask, index, id)
    self._general_configuration.add_object(id, i)
    return i


def _create_interface(self: CYSTPlatform, ip: Union[str, IPAddress] = "", mask: str = "", index: int = 0, id: str = "") -> Interface:
    if not id:
        id = str(uuid.uuid4())
    i = InterfaceImpl(ip, mask, index, id)
    self._general_configuration.add_object(id, i)
    return i


def _create_route(self: CYSTPlatform, net: IPNetwork, port: int, metric: int, id: str = "",
                  gateway: Optional[IPAddress] = None) -> Route:
    if not id:
        id = str(uuid.uuid4())
    r = Route(net, port, metric, id, gateway)
    self._general_configuration.add_object(id, r)
    return r
