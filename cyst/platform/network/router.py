from cachetools import LRUCache
from enum import Enum
from typing import TYPE_CHECKING, List, Union, Optional, Tuple
from netaddr import IPAddress, IPNetwork

from cyst.api.environment.message import StatusValue, StatusOrigin, MessageType, Status
from cyst.api.host.service import ActiveService
from cyst.api.network.elements import Connection
from cyst.api.network.node import Node
from cyst.api.network.firewall import FirewallPolicy, FirewallRule, FirewallChainType

from cyst.platform.environment.message import MessageImpl, RequestImpl
from cyst.platform.network.node import NodeImpl
from cyst.platform.network.elements import PortImpl, InterfaceImpl, Endpoint, Hop, Resolver
from cyst.platform.network.firewall import FirewallImpl

# TODO: The following is needed to automatically create a passive service representing the router itself for the purpose
#       of exploitation. This ought to be changed in the near future by transforming the router into traffic processor.
from cyst.api.logic.access import AccessLevel
from cyst.platform.host.service import PassiveServiceImpl, ActiveService

if TYPE_CHECKING:
    from cyst.platform.network.network import Network


class Router(NodeImpl):

    def __init__(self, id: str) -> None:

        super(Router, self).__init__(id, "Router")

        self._ports: List[PortImpl] = []
        # Requests that passed the router, to detect cycles. Keyed by the destination too, because a request rewritten
        # by a traffic processor (e.g., a load balancer) can legitimately pass the router again.
        self._passed_requests: LRUCache = LRUCache(64)

        self._fw: Optional[FirewallImpl] = None

        # create and add a passive service representing a router itself
        # WARNING: No access policy is created, so the only way to abuse this service is to perform an exploitation
        service = PassiveServiceImpl("router", "router", "1.2.3", False, AccessLevel.LIMITED)
        self.add_service(service)


    # Override adding of traffic processor to register firewall for routing
    def add_traffic_processor(self, value: ActiveService) -> None:
        self._traffic_processors.append(value)
        if isinstance(value, FirewallImpl):
            for port in self._ports:
                if port.ip is not None:
                    value.add_local_ip(port.ip)
            self._fw = value

    # MYPY: Inheritance issue, parent has Interface, this one PortImpl, both inherit from Port.
    # Maybe create Interface(Port) as it should be its extension or add separate ports property to Node?
    @property
    def interfaces(self) -> List[PortImpl]:
        return self._ports

    # Port removal not supported, but they can be overwritten by using already used port index
    # Otherwise the port index is just incremented
    def add_port(self, ip: Union[str, IPAddress] = "", mask: str = "", index: int = -1) -> int:
        new_index = index
        if index == -1:
            new_index = len(self._ports)

        if isinstance(ip, str):
            # Empty port configuration
            if ip == "":
                self._ports.append(PortImpl(index=new_index))
                return new_index

            ip = IPAddress(ip)

        self._ports.append(PortImpl(ip, mask, new_index))
        if self._fw:
            self._fw.add_local_ip(ip)
        return new_index

    def port_net(self, index: int) -> Optional[IPNetwork]:
        return self._ports[index].net

    def _connect_node(self, node: NodeImpl, connection: Connection, router_index: int = -1, node_index: int = 0, net: str = "") -> Tuple[bool, Union[str, Tuple[int, int]]]:
        # If both a specific router index and network designation si provided, bail out
        if router_index != -1 and net:
            return False, "Cannot specify both router index and network designation"

        # No router port was selected, new one is dynamically added
        new_router_index = router_index
        if router_index == -1:
            # Net designation was provided, use it for the port
            if net:
                network = IPNetwork(net)
                new_router_index = self.add_port(next(network.iter_hosts()), str(network.netmask))
            # otherwise add and unconfigured port
            else:
                new_router_index = self.add_port()

        new_node_index = node_index
        router_port = self._ports[new_router_index]
        if new_node_index != -1:
            node_interface = node.interfaces[new_node_index] if node.interfaces else None
        else:
            node_interface = None

        # Get DHCP status
        dhcp = False if node_interface and node_interface.ip else True

        assigned_ip = None

        if dhcp:
            if new_router_index == -1 or not router_port.net:
                return False, "Trying to connect a node to a router port that does not support automatic address assignment"

            # Find a suitable host from router's network
            taken = {port.endpoint.ip for port in self._ports if port.endpoint}
            for h in router_port.net.iter_hosts():
                if h != router_port.ip and h not in taken:
                    assigned_ip = h
                    break

            if not assigned_ip:
                return False, "Do not have any more addresses to allocate in the range {}".format(str(router_port.net))

            node_interface = InterfaceImpl(assigned_ip, str(router_port.net.netmask))
            new_node_index = node.add_interface(node_interface)

        else:
            # If the router does not have network configured, accept the one by the connected node
            if not router_port.net:
                router_port.set_ip(node_interface.gateway)
                router_port.set_net(node_interface.net)

                if self._fw:
                    self._fw.add_local_ip(node_interface.gateway)

            # Check if there is a conflict between router's IP and expected IP from connected node
            if node_interface.gateway != router_port.ip:
                return False, "The connected node expects gateway to have an IP {}, but it has an IP {}".format(str(node_interface.gateway), str(router_port.ip))

            assigned_ip = node_interface.ip

        # Set endpoints on both ends
        router_port.connect_endpoint(Endpoint(node.id, new_node_index, node_interface.ip), connection)
        node_interface.connect_gateway(router_port.ip, connection, self.id, new_router_index)

        return True, (new_router_index, new_node_index)

    def _connect_router(self, router: 'Router', connection: Connection, remote_port_index: int = -1, local_port_index: int = -1) -> Tuple[bool, Union[str, Tuple[int, int]]]:

        # Create missing ports if needed
        remote_port = remote_port_index
        local_port = local_port_index

        if remote_port == -1:
            remote_port = router.add_port()

        if local_port == -1:
            local_port = self.add_port()

        self._ports[local_port].connect_endpoint(Endpoint(router.id, remote_port), connection)
        router._ports[remote_port].connect_endpoint(Endpoint(self.id, local_port), connection)

        # After routers' connection, routes must be added manually

        return True, (remote_port, local_port)

    def add_routing_rule(self, rule: FirewallRule) -> None:
        # This can be brittle, but we assume that FW is always preprocessor no. 1
        self._fw.add_rule(FirewallChainType.FORWARD, rule)

    def remove_routing_rule(self, index) -> None:
        self._fw.remove_rule(FirewallChainType.FORWARD, index)

    def list_routing_rules(self) -> List[Tuple[FirewallChainType, FirewallPolicy, List[FirewallRule]]]:
        return self._fw.list_rules(FirewallChainType.FORWARD)

    def set_default_routing_policy(self, policy: FirewallPolicy) -> None:
        self._fw.set_default_policy(FirewallChainType.FORWARD, policy)

    def get_default_routing_policy(self) -> FirewallPolicy:
        return self._fw.get_default_policy(FirewallChainType.FORWARD)

    def route(self, message: MessageImpl, network: 'Network') -> Tuple[Optional[Hop], str]:
        """
        Routes a request the router forwards, by its ports and routes (see Network.next_hop). Traffic to a host on its
        ports from another of its networks crosses only if the firewall allows it.

        :return: The hop to forward the request by and an empty string, or None and why the request can't be forwarded.
        """
        # Check for messages running around in circles
        if self._passed_requests.get((message.id, message.dst_ip), -1) != -1:
            return None, "Message stuck in a cycle"

        hop, failure = network.next_hop(self, message.dst_ip)
        if not hop:
            return None, failure

        port = self._ports[hop.src.port]
        # A host on one of the router's ports. The firewall evaluates the message as it is on the wire here: including
        # rewrites on the way, and the addressing of a session it travels in.
        if hop.dst.ip == message.dst_ip and not network.forwards(network.get_node_by_id(hop.dst.id)):
            if message.src_ip not in port.net and                     not self._fw.evaluate(message.src_ip, message.dst_ip, message.dst_service)[0]:
                return None, "Host unreachable"

        self._passed(message, port.index)
        return hop, ""

    def _passed(self, message: MessageImpl, port: int) -> None:
        # Remember the request, to detect it running in circles
        self._passed_requests[(message.id, message.dst_ip)] = message.transit.current.port

    @staticmethod
    def cast_from(o: Node) -> 'Router':
        if isinstance(o, Router):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Node interface")
