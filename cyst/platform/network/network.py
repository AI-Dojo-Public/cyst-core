import networkx as nx

from abc import ABC, abstractmethod
from collections import deque
from netaddr import IPAddress, IPNetwork
from typing import Optional, List, Dict, Tuple, Union

from cyst.api.environment.configuration import GeneralConfiguration
from cyst.api.network.elements import Route
from cyst.api.network.node import Node
from cyst.api.network.traffic import TrafficPort
from cyst.api.environment.errors import ConfigurationError

from cyst.platform.network.elements import Connection, ConnectionImpl, Hop, Endpoint, Resolver, InterfaceImpl, PortImpl
from cyst.platform.network.node import NodeImpl
from cyst.platform.network.session import Session, SessionImpl, SessionKind


class Network(Resolver):
    """
    The platform's network stack, between the nodes and the messages that travel among them:

    - the topology: the nodes, and the links between their ports, made by the rules of linking a node to a router or
      two routers,
    - the routing: where a message for an address leaves a node (by its forwarding processors, or the host rules), and
      whether a hop by a port gets it anywhere, as the link would,
    - the sessions: their paths, built by the routing between their waypoints.

    The topology can grow while the simulation runs: the ways through it are found anew for every message. What is
    checked once the topology is finished (see :func:`finalize`) is checked again only for what is added: a new link
    gives the addresses its switched segment can, and a new route is checked. A new link can still change what was
    checked before, unnoticed: a switch that joins two segments can give a route without a gateway several other
    routers to choose from, or put two networks, or two nodes with one address, on one segment. Sessions keep the paths
    they were built with.

    The objects themselves (nodes, ports, services) are kept by the general configuration; the network only finds them
    there.
    """

    def __init__(self, conf: GeneralConfiguration):
        self._graph = nx.Graph()
        self._conf = conf
        # Sessions created by waypoints, by their ID
        self._sessions: Dict[str, SessionImpl] = {}
        # Whether the topology was finished; what is added later is finished as it is added
        self._finished = False

    def get_session(self, id: str) -> Optional[SessionImpl]:
        return self._sessions.get(id)

    def nodes(self) -> List[NodeImpl]:
        return [self.get_node_by_id(id) for id in self._graph.nodes]

    def add_node(self, node: NodeImpl) -> None:
        # Ignore already present nodes
        if self._graph.has_node(node.id):
            return

        self._graph.add_node(node.id)

    def add_connection(self, n1: NodeImpl, n1_port_index: int, n2: NodeImpl, n2_port_index: int, net: str, connection: Optional[Connection] = None) -> Connection:
        if not n1 or not n2:
            raise ConfigurationError("Could not add connection between nonexistent nodes")

        if not connection:
            connection = ConnectionImpl()

        # A switch just links; a node that forwards is the gateway of a node that doesn't
        success = True
        result = None
        if n1.switches or n2.switches:
            success, result = self._link_to_switch(n1, n1_port_index, n2, n2_port_index, connection, net)
            if success:
                n1_port_index, n2_port_index = result
        elif n1.forwards:
            if n2.forwards:
                success, result = self._link_routers(n1, n2, connection, n2_port_index, n1_port_index)
                if success:
                    n2_port_index, n1_port_index = result
            else:
                success, result = self._link_to_router(n1, n2, connection, n1_port_index, n2_port_index, net)
                if success:
                    n1_port_index, n2_port_index = result
        elif n2.forwards:
            success, result = self._link_to_router(n2, n1, connection, n2_port_index, n1_port_index, net)
            if success:
                n2_port_index, n1_port_index = result
        # Direct connection
        else:
            InterfaceImpl.cast_from(n1.port(n1_port_index)).connect_endpoint(
                Endpoint(n2.id, n2_port_index, n2.port(n2_port_index).ip), connection)
            InterfaceImpl.cast_from(n2.port(n2_port_index)).connect_endpoint(
                Endpoint(n1.id, n1_port_index, n1.port(n1_port_index).ip), connection)

        if not success:
            raise ConfigurationError(f"Could not add connection between nodes {n1.id} and {n2.id}. Reason: {result}")

        connection.hop = Hop(Endpoint(n1.id, n1_port_index, n1.port(n1_port_index).ip),
                             Endpoint(n2.id, n2_port_index, n2.port(n2_port_index).ip))
        self._graph.add_edge(n1.id, n2.id)

        if self._finished:
            self._assign_addresses(strict=False)

        return connection

    @staticmethod
    def _link_to_switch(n1: NodeImpl, n1_index: int, n2: NodeImpl, n2_index: int, connection: Connection,
                        net: str = "") -> Tuple[bool, Union[str, Tuple[int, int]]]:
        """
        Links a switch's port to a node's port, or another switch's. A switch's port is created as it is linked. A
        router's port must have an address, or be created from the network; a host's interface without an address gets
        one when the topology is finished (see :func:`finalize`).
        """
        def port_of(node: NodeImpl, index: int) -> Union[str, int]:
            if node.switches:
                return node.add_port(index=index) if index == -1 or not node.port(index) else index
            if node.forwards:
                if index == -1:
                    if not net:
                        return f"A router {node.id} linked to a switch needs a port with an address, or a network."
                    network = IPNetwork(net)
                    return node.add_port(next(network.iter_hosts()), str(network.netmask))
                return index if node.port(index) else f"The router {node.id} has no port {index}."
            if index == -1 or not node.port(index):
                return node.add_interface(InterfaceImpl(), index)
            return index

        n1_index, n2_index = port_of(n1, n1_index), port_of(n2, n2_index)
        for failure in (n1_index, n2_index):
            if isinstance(failure, str):
                return False, failure

        PortImpl.cast_from(n1.port(n1_index)).connect_endpoint(Endpoint(n2.id, n2_index), connection)
        PortImpl.cast_from(n2.port(n2_index)).connect_endpoint(Endpoint(n1.id, n1_index), connection)
        return True, (n1_index, n2_index)

    @staticmethod
    def _link_to_router(router: NodeImpl, node: NodeImpl, connection: Connection, router_index: int = -1,
                        node_index: int = 0, net: str = "") -> Tuple[bool, Union[str, Tuple[int, int]]]:
        """
        Links a node to a router's port. A node's interface without an address gets one from the port's network; a port
        without a network takes the node's, with the node's gateway as its address.
        """
        # If both a specific router index and network designation si provided, bail out
        if router_index != -1 and net:
            return False, "Cannot specify both router index and network designation"

        # No router port was selected, new one is dynamically added
        new_router_index = router_index
        if router_index == -1:
            # Net designation was provided, use it for the port
            if net:
                network = IPNetwork(net)
                new_router_index = router.add_port(next(network.iter_hosts()), str(network.netmask))
            # otherwise add and unconfigured port
            else:
                new_router_index = router.add_port()

        new_node_index = node_index
        router_port = PortImpl.cast_from(router.port(new_router_index))
        node_interface = node.port(new_node_index) if new_node_index != -1 else None

        # Get DHCP status
        dhcp = False if node_interface and node_interface.ip else True

        assigned_ip = None

        if dhcp:
            if new_router_index == -1 or not router_port.net:
                return False, "Trying to connect a node to a router port that does not support automatic address assignment"

            # Find a suitable host from router's network
            taken = {PortImpl.cast_from(p).endpoint.ip for p in router.interfaces if PortImpl.cast_from(p).endpoint}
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

            # Check if there is a conflict between router's IP and expected IP from connected node
            if node_interface.gateway != router_port.ip:
                return False, "The connected node expects gateway to have an IP {}, but it has an IP {}".format(str(node_interface.gateway), str(router_port.ip))

        # Set endpoints on both ends
        router_port.connect_endpoint(Endpoint(node.id, new_node_index, node_interface.ip), connection)
        node_interface.connect_gateway(router_port.ip, connection, router.id, new_router_index)

        return True, (new_router_index, new_node_index)

    @staticmethod
    def _link_routers(router: NodeImpl, other: NodeImpl, connection: Connection, remote_port_index: int = -1,
                      local_port_index: int = -1) -> Tuple[bool, Union[str, Tuple[int, int]]]:
        """Links two routers' ports. Routes between them are added separately."""
        remote_port = remote_port_index
        local_port = local_port_index

        if remote_port == -1:
            remote_port = other.add_port()

        if local_port == -1:
            local_port = router.add_port()

        PortImpl.cast_from(router.port(local_port)).connect_endpoint(Endpoint(other.id, remote_port), connection)
        PortImpl.cast_from(other.port(remote_port)).connect_endpoint(Endpoint(router.id, local_port), connection)

        return True, (remote_port, local_port)

    def get_node_by_id(self, id: str = "") -> Optional[NodeImpl]:
        if not id:
            return None
        else:
            return self._conf.get_object_by_id(id, NodeImpl)

    def resolve_ip(self, id: str, port: int) -> IPAddress:
        node = self.get_node_by_id(id)
        if not node:
            raise ConfigurationError("Nonexistent node id provided for resolving")

        if not node.port(port):
            raise ConfigurationError("Nonexistent port id provided for resolving")

        return node.port(port).ip

    # ------------------------------------------------------------------------------------------------------------------
    # Routing
    @staticmethod
    def forwards(node: NodeImpl) -> bool:
        """Whether the node forwards traffic passing through it, as a router does."""
        return node.forwards

    def traffic_ports(self, node: NodeImpl) -> List[TrafficPort]:
        """The node's ports, as its traffic processors see them."""
        return [TrafficPort(port.index, port.ip, port.net, port.endpoint is not None,
                            self.neighbour_ip(port) if port.endpoint else None)
                for port in (PortImpl.cast_from(p) for p in node.interfaces)]

    def next_hop(self, node: NodeImpl, dst: IPAddress) -> Tuple[Optional[List[Hop]], str]:
        """
        The hops a message for the destination takes from the node to the next node that isn't a switch: one hop on a
        link between two nodes, or the hops through the switches of a switched segment.

        A node that forwards leaves by the port its forwarding processors choose (the last one that chooses decides). A
        host leaves by what its interfaces reach:

        1. the destination on the link of an interface,
        2. the network of an interface (the most specific one): to the router at the other end of the interface, which
           switches for the network; otherwise, the destination is in a network the host is on, but isn't there,
        3. its first interface, to its default gateway.

        :return: The hops, or None and why the destination can't be reached.
        """
        if node.forwards:
            ports = self.traffic_ports(node)
            chosen = None
            for forwarder in node.forwarders:
                next_hop = forwarder.route(dst, ports)
                if next_hop is not None:
                    chosen = next_hop
            if chosen is None:
                return None, self.not_routable(dst)
            return self.hop_by_port(node, chosen.port, dst, chosen.via)

        interfaces = [PortImpl.cast_from(p) for p in node.interfaces]
        linked = [p for p in interfaces if p.endpoint]

        for interface in linked:
            hops = self._to_address(node, interface, dst)
            if hops:
                return hops, ""

        on_network = [p for p in linked if p.net and dst in p.net]
        if on_network:
            on_network.sort(key=lambda p: p.net.prefixlen, reverse=True)
            for interface in on_network:
                neighbour = self.get_node_by_id(interface.endpoint.id)
                if not neighbour.switches and self.forwards(neighbour):
                    return [self.hop(node, interface)], ""
            return None, "Host unreachable"

        if interfaces and interfaces[0].endpoint:
            gateway = interfaces[0]
            if not self.get_node_by_id(gateway.endpoint.id).switches:
                return [self.hop(node, gateway)], ""
            hops = self._to_router(node, gateway, getattr(gateway, "gateway", None))
            if hops:
                return hops, ""
            return None, "Host unreachable"

        return None, self.not_routable(dst)

    def hop_by_port(self, node: NodeImpl, index: int, dst: IPAddress,
                    via: Optional[IPAddress] = None) -> Tuple[Optional[List[Hop]], str]:
        """
        The hops from the node by its port to the node on the port's link the message for the destination goes to: the
        destination, or the next router (`via`, or the only other router of a switched segment). On a link between two
        nodes, the neighbour takes the message only if it is the destination or forwards; on a switched segment, the
        node is found by its address. A message that has nobody to go to on the link can't reach its destination.

        :return: The hops, or None and why the destination can't be reached.
        """
        port = node.port(index)
        if not port or not port.endpoint:
            return None, self.not_routable(dst)
        port = PortImpl.cast_from(port)
        neighbour = self.get_node_by_id(port.endpoint.id)

        if not neighbour.switches:
            if dst not in neighbour.ips and not self.forwards(neighbour):
                return None, "Host unreachable"
            return [self.hop(node, port)], ""

        # A destination in the port's network is on the link, or nowhere; another one is behind the next router
        if via is None:
            hops = self._to_address(node, port, dst)
            if not hops and (port.net is None or dst not in port.net):
                hops = self._to_router(node, port, None)
        else:
            hops = self._to_router(node, port, via)
        if hops:
            return hops, ""
        return None, "Host unreachable"

    @staticmethod
    def not_routable(dst: IPAddress) -> str:
        return f"Network address {dst} not routable"

    def hop(self, node: NodeImpl, port: PortImpl) -> Hop:
        """The hop from the node through its port to the neighbour."""
        neighbour = port.endpoint
        return Hop(Endpoint(node.id, port.index, port.ip), Endpoint(neighbour.id, neighbour.port, self.neighbour_ip(port)))

    def neighbour_ip(self, port: PortImpl) -> Optional[IPAddress]:
        # A link between routers or to a switch doesn't record the neighbour's address; its port has it
        if port.endpoint.ip is not None:
            return port.endpoint.ip
        neighbour = self.get_node_by_id(port.endpoint.id)
        neighbour_port = neighbour.port(port.endpoint.port) if neighbour else None
        return neighbour_port.ip if neighbour_port else None

    # ------------------------------------------------------------------------------------------------------------------
    # Links and switched segments
    # A port's link reaches one node, or, through switches, every node of a switched segment. Nodes on a link find each
    # other by their addresses, as by ARP; the switches' tables are the shortest ways through the segment.
    def on_link(self, node: NodeImpl, port: PortImpl) -> Dict[Tuple[str, int], List[Hop]]:
        """
        The nodes that aren't switches on the port's link, by their ID and the index of their port on the link, each
        with the hops to it.
        """
        reached: Dict[Tuple[str, int], List[Hop]] = {}
        first = self.hop(node, port)
        queue = deque([[first]])
        switches = set()
        while queue:
            hops = queue.popleft()
            last = hops[-1].dst
            neighbour = self.get_node_by_id(last.id)
            if not neighbour.switches:
                if neighbour.id != node.id and (neighbour.id, last.port) not in reached:
                    reached[(neighbour.id, last.port)] = hops
                continue
            if neighbour.id in switches:
                continue
            switches.add(neighbour.id)
            for other in (PortImpl.cast_from(p) for p in neighbour.interfaces):
                if other.endpoint and other.index != last.port:
                    queue.append(hops + [self.hop(neighbour, other)])
        return reached

    def _to_address(self, node: NodeImpl, port: PortImpl, address: IPAddress) -> Optional[List[Hop]]:
        """The hops to the node on the port's link that has the address there; on a plain link, anywhere."""
        for (id, index), hops in self.on_link(node, port).items():
            other = self.get_node_by_id(id)
            if other.port(index).ip == address or (len(hops) == 1 and address in other.ips):
                return hops
        return None

    def _to_router(self, node: NodeImpl, port: PortImpl, address: Optional[IPAddress]) -> Optional[List[Hop]]:
        """The hops to the router with the address on the port's link, or to its only other router without one."""
        if address is not None:
            return self._to_address(node, port, address)
        routers = self._routers_on_link(node, port)
        return next(iter(routers.values())) if len(routers) == 1 else None

    def _routers_on_link(self, node: NodeImpl, port: PortImpl) -> Dict[Tuple[str, int], List[Hop]]:
        return {key: hops for key, hops in self.on_link(node, port).items()
                if self.forwards(self.get_node_by_id(key[0]))}

    # ------------------------------------------------------------------------------------------------------------------
    # Finishing the topology
    def finalize(self) -> None:
        """
        Finishes what depends on the whole topology, once the nodes are linked: an interface without an address that is
        linked to a switch gets the next free address of the network of the router port in its switched segment, and
        a route without a gateway by a port to a switched segment needs that segment's only other router.

        What is added later is finished as it is added: see :func:`add_connection` and :func:`check_route`.
        """
        self._assign_addresses(strict=True)
        from cyst.platform.network.routing import RoutingProcessor
        for node in self.nodes():
            for routing in (p for p in node.traffic_processors if isinstance(p, RoutingProcessor)):
                for route in routing.routes:
                    self._check_route(node, route)
        self._finished = True

    def _assign_addresses(self, strict: bool) -> None:
        """
        Gives addresses to the interfaces without one that are linked to a switch. Strictly, every one must get one;
        otherwise, an interface whose switched segment has no router yet waits for one to be linked.
        """
        for node in self.nodes():
            if node.switches or node.forwards:
                continue
            for port in (PortImpl.cast_from(p) for p in node.interfaces):
                if port.ip is not None or not port.endpoint or not self.get_node_by_id(port.endpoint.id).switches:
                    continue
                if not strict and not self._routers_on_link(node, port):
                    continue
                self._assign_address(node, InterfaceImpl.cast_from(port))

    def _assign_address(self, node: NodeImpl, interface: InterfaceImpl) -> None:
        routers = [self.get_node_by_id(id).port(index) for id, index in self._routers_on_link(node, interface)]
        networks = {port.net.cidr for port in routers if port.net is not None}
        if len(networks) != 1:
            raise ConfigurationError(f"The interface {interface.index} of the node {node.id} has no address, and its "
                                     f"switched segment doesn't have the router port of exactly one network to get one "
                                     f"from (it has {len(networks)}).")
        network = networks.pop()
        # The default gateway: the segment's router, or of several, the one at the network's first address
        gateways = {port.ip for port in routers if port.net is not None}
        first = next(iter(network.iter_hosts()))
        if len(gateways) > 1 and first not in gateways:
            raise ConfigurationError(f"The interface {interface.index} of the node {node.id} has no address, and its "
                                     f"switched segment has several routers, none at the first address of {network} to "
                                     f"be its default gateway.")
        gateway = gateways.pop() if len(gateways) == 1 else first
        taken = {p.ip for n in self.nodes() for p in n.interfaces if p.ip is not None and p.ip in network}
        address = next((host for host in network.iter_hosts() if host not in taken), None)
        if address is None:
            raise ConfigurationError(f"There is no free address in {network} for the interface {interface.index} of "
                                     f"the node {node.id}.")
        interface.set_ip(address)
        interface.set_net(IPNetwork(f"{address}/{network.prefixlen}"))
        interface.set_gateway(gateway)

    def check_route(self, node: NodeImpl, route: Route) -> None:
        """
        Checks a route the router gets once the topology is finished, as :func:`finalize` checks the routes before.
        """
        if self._finished:
            self._check_route(node, route)

    def _check_route(self, node: NodeImpl, route: Route) -> None:
        """A route without a gateway by a port to a switched segment needs that segment's only other router."""
        port = node.port(route.port)
        if route.gateway is not None or not port or not port.endpoint or \
                not self.get_node_by_id(port.endpoint.id).switches:
            return
        routers = self._routers_on_link(node, PortImpl.cast_from(port))
        if len(routers) != 1:
            raise ConfigurationError(f"The route to {route.net} of the router {node.id} leads by the port {route.port} "
                                     f"to a switched segment with {len(routers)} other routers; the route needs a "
                                     f"gateway.")

    def _path_between(self, src: NodeImpl, dst: NodeImpl) -> Optional[List[Hop]]:
        """The hops from one node to another: the link between them, or the hops the nodes' routing takes."""
        for port in (PortImpl.cast_from(p) for p in src.interfaces):
            if port.endpoint and port.endpoint.id == dst.id:
                return [self.hop(src, port)]

        for ip in dst.ips:
            path: List[Hop] = []
            node = src
            visited = {src.id}
            while node.id != dst.id:
                hops, _ = self.next_hop(node, ip)
                if not hops or hops[-1].dst.id in visited:
                    break
                path.extend(hops)
                visited.add(hops[-1].dst.id)
                node = self.get_node_by_id(hops[-1].dst.id)
            if node.id == dst.id:
                return path

        return None

    # ------------------------------------------------------------------------------------------------------------------
    # Sessions
    # The path between consecutive waypoints is the link between them, or the hops the nodes' routing takes from one to
    # the other. If the path can't be constructed in the waypoints' order, it is tried in reverse and turned around.
    def create_session(self, owner: str, waypoints: List[Union[str, Node]], src_service: Optional[str],
                       dst_service: Optional[str], parent: Optional[Session], reverse: bool, id: Optional[str],
                       kind: SessionKind = SessionKind.PROXY) -> Session:
        if len(waypoints) < 2:
            raise ConfigurationError("The session path needs at least two ids")

        nodes = [self.get_node_by_id(w) if isinstance(w, str) else NodeImpl.cast_from(w) for w in waypoints]

        path: List[Hop] = []
        session_reversed = False
        session_constructed = False
        for order in (nodes, list(reversed(nodes))):
            path = []
            for src, dst in zip(order, order[1:]):
                segment = self._path_between(src, dst)
                if segment is None:
                    break
                path.extend(segment)
            else:
                session_constructed = True
                break
            session_reversed = True

        if not session_constructed:
            raise ConfigurationError(f"Could not find connection between the waypoints {waypoints} to establish a "
                                     f"session")

        # If the session was constructed from the end to front, we need to reverse the path
        if session_reversed:
            path.reverse()
            for i in range(0, len(path)):
                path[i] = path[i].swap()

        session = SessionImpl(owner, parent, path, src_service, dst_service, self, id, kind)
        self._sessions[session.id] = session
        return session  # MYPY: Services can be None, they are optional
