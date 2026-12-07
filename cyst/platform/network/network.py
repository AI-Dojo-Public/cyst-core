import networkx as nx

from abc import ABC, abstractmethod
from netaddr import IPAddress, IPNetwork
from typing import Optional, List, Dict, Tuple, Union

from cyst.api.environment.configuration import GeneralConfiguration
from cyst.api.network.node import Node
from cyst.api.network.traffic import TrafficPort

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

    The objects themselves (nodes, ports, services) are kept by the general configuration; the network only finds them
    there.
    """

    def __init__(self, conf: GeneralConfiguration):
        self._graph = nx.Graph()
        self._conf = conf
        # Sessions created by waypoints, by their ID
        self._sessions: Dict[str, SessionImpl] = {}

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
            raise Exception("Could not add connection between nonexistent nodes")

        if not connection:
            connection = ConnectionImpl()

        # A node that forwards is the gateway of a node that doesn't
        success = True
        result = None
        if n1.forwards:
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
            raise Exception("Could not add connection between nodes {} and {}. Reason: {}".format(n1.id, n2.id, result))

        connection.hop = Hop(Endpoint(n1.id, n1_port_index, n1.port(n1_port_index).ip),
                             Endpoint(n2.id, n2_port_index, n2.port(n2_port_index).ip))
        self._graph.add_edge(n1.id, n2.id)

        return connection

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
                router.add_local_ip(node_interface.gateway)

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
            raise ValueError("Nonexistent node id provided for resolving")

        if not node.port(port):
            raise ValueError("Nonexistent port id provided for resolving")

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

    def next_hop(self, node: NodeImpl, dst: IPAddress) -> Tuple[Optional[Hop], str]:
        """
        The hop a message for the destination leaves the node by. A node that forwards leaves by the port its
        forwarding processors choose (the last one that chooses decides). A host leaves by what its interfaces reach:

        1. the neighbour on an interface, if it is the destination,
        2. the network of an interface (the most specific one): through the interface if the neighbour forwards;
           otherwise, the destination is in a network the host is on, but isn't there,
        3. its first interface (its default gateway).

        :return: The hop, or None and why the destination can't be reached.
        """
        if node.forwards:
            ports = self.traffic_ports(node)
            chosen = None
            for forwarder in node.forwarders:
                port = forwarder.route(dst, ports)
                if port is not None:
                    chosen = port
            if chosen is None:
                return None, self.not_routable(dst)
            return self.hop_by_port(node, chosen, dst)

        interfaces = [PortImpl.cast_from(p) for p in node.interfaces]
        linked = [p for p in interfaces if p.endpoint]

        for interface in linked:
            if self.neighbour_ip(interface) == dst:
                return self.hop(node, interface), ""

        on_network = [p for p in interfaces if p.net and dst in p.net]
        if on_network:
            on_network.sort(key=lambda p: p.net.prefixlen, reverse=True)
            for interface in on_network:
                if interface.endpoint and self.forwards(self.get_node_by_id(interface.endpoint.id)):
                    return self.hop(node, interface), ""
            return None, "Host unreachable"

        if interfaces and interfaces[0].endpoint:
            return self.hop(node, interfaces[0]), ""

        return None, self.not_routable(dst)

    def hop_by_port(self, node: NodeImpl, index: int, dst: IPAddress) -> Tuple[Optional[Hop], str]:
        """
        The hop from the node by its port toward the destination. As on a link, the message gets only to a neighbour
        that is the destination or forwards: a neighbour that is neither doesn't take it, and the destination is
        unreachable.

        :return: The hop, or None and why the destination can't be reached.
        """
        port = node.port(index)
        if not port or not port.endpoint:
            return None, self.not_routable(dst)
        neighbour = self.get_node_by_id(port.endpoint.id)
        if dst not in neighbour.ips and not self.forwards(neighbour):
            return None, "Host unreachable"
        return self.hop(node, PortImpl.cast_from(port)), ""

    @staticmethod
    def not_routable(dst: IPAddress) -> str:
        return f"Network address {dst} not routable"

    @staticmethod
    def hop(node: NodeImpl, port: PortImpl) -> Hop:
        """The hop from the node through its port to the neighbour."""
        return Hop(Endpoint(node.id, port.index, port.ip), port.endpoint)

    def neighbour_ip(self, port: PortImpl) -> Optional[IPAddress]:
        # A link between routers doesn't record the neighbour's address; its port has it
        if port.endpoint.ip is not None:
            return port.endpoint.ip
        neighbour = self.get_node_by_id(port.endpoint.id)
        neighbour_port = neighbour.port(port.endpoint.port) if neighbour else None
        return neighbour_port.ip if neighbour_port else None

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
                hop, _ = self.next_hop(node, ip)
                if not hop or hop.dst.id in visited:
                    break
                path.append(hop)
                visited.add(hop.dst.id)
                node = self.get_node_by_id(hop.dst.id)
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
            raise ValueError("The session path needs at least two ids")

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
            raise RuntimeError(f"Could not find connection between the waypoints {waypoints} to establish a session")

        # If the session was constructed from the end to front, we need to reverse the path
        if session_reversed:
            path.reverse()
            for i in range(0, len(path)):
                path[i] = path[i].swap()

        session = SessionImpl(owner, parent, path, src_service, dst_service, self, id, kind)
        self._sessions[session.id] = session
        return session  # MYPY: Services can be None, they are optional
