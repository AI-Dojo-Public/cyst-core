import networkx as nx

from abc import ABC, abstractmethod
from netaddr import IPAddress
from typing import Optional, List, Dict, Tuple, Union

from cyst.api.environment.configuration import GeneralConfiguration
from cyst.api.network.node import Node

from cyst.platform.network.elements import Connection, ConnectionImpl, Hop, Endpoint, Resolver, InterfaceImpl, PortImpl
from cyst.platform.network.router import Router
from cyst.platform.network.node import NodeImpl
from cyst.platform.network.session import Session, SessionImpl, SessionKind


# TODO: The network is largely useless after moving the object store into configuration. I should probably think about
#       whether to keep it or not
class Network(Resolver):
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

        success = True
        result = None
        if isinstance(n1, Router):
            if isinstance(n2, Router):
                success, result = n1._connect_router(n2, connection, n2_port_index, n1_port_index)
                if success:
                    n2_port_index, n1_port_index = result
            else:
                success, result = n1._connect_node(n2, connection, n1_port_index, n2_port_index, net)
                if success:
                    n1_port_index, n2_port_index = result
        elif isinstance(n2, Router):
            success, result = n2._connect_node(n1, connection, n2_port_index, n1_port_index, net)
            if success:
                n2_port_index, n1_port_index = result
        # Direct connection
        else:
            InterfaceImpl.cast_from(n1.interfaces[n1_port_index]).connect_endpoint(
                Endpoint(n2.id, n2_port_index, n2.interfaces[n2_port_index].ip), connection)
            InterfaceImpl.cast_from(n2.interfaces[n2_port_index]).connect_endpoint(
                Endpoint(n1.id, n1_port_index, n1.interfaces[n1_port_index].ip), connection)

        if not success:
            raise Exception("Could not add connection between nodes {} and {}. Reason: {}".format(n1.id, n2.id, result))

        connection.hop = Hop(Endpoint(n1.id, n1_port_index, n1.interfaces[n1_port_index].ip),
                             Endpoint(n2.id, n2_port_index, n2.interfaces[n2_port_index].ip))
        self._graph.add_edge(n1.id, n2.id)

        return connection

    def get_node_by_id(self, id: str = "") -> Optional[NodeImpl]:
        if not id:
            return None
        else:
            return self._conf.get_object_by_id(id, NodeImpl)

    def resolve_ip(self, id: str, port: int) -> IPAddress:
        node = self.get_node_by_id(id)
        if not node:
            raise ValueError("Nonexistent node id provided for resolving")

        if port >= len(node.interfaces):
            raise ValueError("Nonexistent port id provided for resolving")

        return node.interfaces[port].ip

    # ------------------------------------------------------------------------------------------------------------------
    # Routing
    def forwards(self, node: NodeImpl) -> bool:
        """Whether the node forwards traffic that passes it. For now, routers do."""
        return node.type == "Router"

    def next_hop(self, node: NodeImpl, dst: IPAddress) -> Tuple[Optional[Hop], str]:
        """
        The hop a message for the destination leaves the node by, by what the node's ports reach:

        1. the neighbour on a port, if it is the destination,
        2. the network of a port (the most specific one): through the port if the neighbour forwards; otherwise, the
           destination is in a network the node is on, but isn't there,
        3. the node's static routes, in their order,
        4. the first interface of a node that doesn't forward (its default gateway).

        :return: The hop, or None and why the destination can't be reached.
        """
        ports = [PortImpl.cast_from(p) for p in node.interfaces]
        linked = [p for p in ports if p.endpoint]

        for port in linked:
            if self._neighbour_ip(port) == dst:
                return self._hop(node, port), ""

        on_network = [p for p in ports if p.net and dst in p.net]
        if on_network:
            on_network.sort(key=lambda p: p.net.prefixlen, reverse=True)
            for port in on_network:
                if port.endpoint and self.forwards(self.get_node_by_id(port.endpoint.id)):
                    return self._hop(node, port), ""
            return None, "Host unreachable"

        for route in node.list_routes():
            if dst in route.net and route.port < len(ports) and ports[route.port].endpoint:
                return self._hop(node, ports[route.port]), ""

        if not self.forwards(node) and ports and ports[0].endpoint:
            return self._hop(node, ports[0]), ""

        return None, "Network address {} not routable".format(dst)

    @staticmethod
    def _hop(node: NodeImpl, port: PortImpl) -> Hop:
        return Hop(Endpoint(node.id, port.index, port.ip), port.endpoint)

    def _neighbour_ip(self, port: PortImpl) -> Optional[IPAddress]:
        # A link between routers doesn't record the neighbour's address; its port has it
        if port.endpoint.ip is not None:
            return port.endpoint.ip
        neighbour = self.get_node_by_id(port.endpoint.id)
        return neighbour.interfaces[port.endpoint.port].ip if neighbour else None

    def _path_between(self, src: NodeImpl, dst: NodeImpl) -> Optional[List[Hop]]:
        """The hops from one node to another: the link between them, or the hops the nodes' routing takes."""
        for port in (PortImpl.cast_from(p) for p in src.interfaces):
            if port.endpoint and port.endpoint.id == dst.id:
                return [self._hop(src, port)]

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
