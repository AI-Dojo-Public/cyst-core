from __future__ import annotations

import uuid

from typing import TYPE_CHECKING, List, Optional, Union

from netaddr import IPAddress, IPNetwork

from cyst.api.environment.configuration import NodeConfiguration
from cyst.api.host.service import ActiveService, Service
from cyst.api.network.elements import Route, Interface, Port
from cyst.api.logic.access import AccessLevel
from cyst.api.network.firewall import FirewallChainType, FirewallPolicy, FirewallRule
from cyst.api.network.node import Node
from cyst.api.environment.errors import ConfigurationError

from cyst.platform.host.service import ServiceImpl
from cyst.platform.network.elements import InterfaceImpl, PortImpl
from cyst.platform.network.firewall import FirewallImpl
from cyst.platform.network.node import NodeImpl
from cyst.platform.network.routing import RoutingProcessor

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform


class NodeConfigurationImpl(NodeConfiguration):
    def __init__(self, platform: CYSTPlatform):
        self._platform = platform

    def create_node(self, id: str, ip: Union[str, IPAddress] = "", mask: str = "", shell: Service = None) -> Node:
        return _create_node(self._platform, id, ip, mask, shell)

    def create_router(self, id: str) -> Node:
        return _create_router(self._platform, id)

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
            srv = ServiceImpl.cast_from(srv)
            # The owner of a passive service is known by its name until the service is on a node; an identity must be
            # valid there
            if srv.passive:
                owner = srv.owner_name
                identities = self._platform._identity_configuration
                srv.set_owner(identities.resolve_owner(node, owner if owner else srv.owner, srv.service_access_level))
            node.add_service(srv)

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

    def list_routes(self, node: Node) -> List[Route]:
        return _routing(node, "list the routes of").routes

    def add_firewall_rule(self, node: Node, chain: FirewallChainType, rule: FirewallRule) -> None:
        _firewall(node, "add a firewall rule to").add_rule(chain, rule)

    def set_firewall_policy(self, node: Node, chain: FirewallChainType, policy: FirewallPolicy) -> None:
        _firewall(node, "set a firewall policy of").set_default_policy(chain, policy)


# ------------------------------------------------------------------------------------------------------------------
# NodeConfiguration
def _create_node(self: CYSTPlatform, id: str, ip: Union[str, IPAddress] = "", mask: str = "", shell: Service = None) -> Node:
    self._general_configuration.ensure_free(id)
    n = NodeImpl(id, ip, mask, shell)
    self._general_configuration.add_object(id, n)
    return n


def _firewall(node: Node, attempt: str) -> FirewallImpl:
    node = NodeImpl.cast_from(node)
    if not node.firewall:
        raise ConfigurationError(f"Attempting to {attempt} a node that doesn't have a firewall: {node.id}")
    return node.firewall


def _routing(node: Node, attempt: str) -> RoutingProcessor:
    node = NodeImpl.cast_from(node)
    routing = next((p for p in node.traffic_processors if isinstance(p, RoutingProcessor)), None)
    if not routing:
        raise ConfigurationError(f"Attempting to {attempt} a node that doesn't route: {node.id}")
    return routing


def _create_router(self: CYSTPlatform, id: str) -> Node:
    # A router is a node that forwards by a routing table
    self._general_configuration.ensure_free(id)
    r = NodeImpl(id)
    routing = self.configuration.service.create_active_service("routing", "root", "routing", r, AccessLevel.ELEVATED,
                                                               id=f"{id}.routing")
    r.add_traffic_processor(routing.active_service)
    self._general_configuration.add_object(id, r)
    return r


def _create_switch(self: CYSTPlatform, id: str) -> Node:
    # A switch is a node that switches
    self._general_configuration.ensure_free(id)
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
