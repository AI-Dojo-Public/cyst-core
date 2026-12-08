from netaddr import IPAddress
from typing import List, Union, Optional, Tuple, Dict

from cyst.api.host.service import Service, ActiveService
from cyst.api.network.node import Node
from cyst.api.network.elements import Interface
from cyst.api.network.traffic import ForwardingProcessor, TrafficOperation, TrafficProcessor

from cyst.platform.network.elements import InterfaceImpl, PortImpl
from cyst.platform.network.firewall import FirewallImpl
from cyst.platform.network.switching import SwitchingProcessor
from cyst.platform.host.service import ServiceImpl


class NodeImpl(Node):
    def __init__(self, id: str, type: str = "Node", ip: Union[str, IPAddress] = "", mask: str = "", shell: Service = None):
        self._id: str = id
        self._type: str = type
        # Interfaces of an end node, which know their gateway, or ports of a router, which is the gateway; by their index
        self._ports: Dict[int, PortImpl] = {}
        self._services: Dict[str, ServiceImpl] = {}
        self._ip: Optional[IPAddress] = None
        if ip:
            self._ports[0] = InterfaceImpl(ip, mask, 0)
        self._shell = shell
        self._traffic_processors: List[ActiveService] = []
        self.mounts: List = []

    @property
    def id(self) -> str:
        return self._id

    # ------------------------------------------------------------------------------------------------------------------
    # Node interface
    @property
    def type(self) -> str:
        return self._type

    @property
    def interfaces(self) -> List[Interface]:
        return [self._ports[index] for index in sorted(self._ports)]

    @property
    def services(self) -> Dict[str, Service]:
        return self._services

    # Gateway returns both the IP address of the gateway and the port index
    def gateway(self, ip: Union[str, IPAddress] = "") -> Optional[Tuple[IPAddress, int]]:
        # If no IP is specified the the first gateway is used as a default gateway
        interfaces = self.interfaces
        if not interfaces:
            return None

        # Explicit query for default gateway
        if not ip:
            return interfaces[0].gateway, interfaces[0].index

        # Checking all available routes for exact one
        for iface in interfaces:
            if iface.routes(ip):
                return iface.gateway, iface.index

        # Using a default one
        return interfaces[0].gateway, interfaces[0].index
    # ------------------------------------------------------------------------------------------------------------------

    @property
    def ips(self) -> List[IPAddress]:
        # A set is used because a router can have multiple interfaces with the same IP address
        result = set()
        for i in self.interfaces:
            result.add(i.ip)
        return list(result)

    def port(self, index: int) -> Optional[PortImpl]:
        """The port or the interface with the index, if the node has it."""
        return self._ports.get(index)

    def _index(self, index: int) -> int:
        """The index a new port gets: the given one, if it is free, or the lowest free one."""
        if index != -1:
            if index in self._ports:
                raise RuntimeError(f"The node {self._id} already has a port {index}.")
            return index
        free = 0
        while free in self._ports:
            free += 1
        return free

    # Ports and interfaces can't be removed or replaced: the paths of messages and sessions lead through them
    def add_interface(self, i: InterfaceImpl, index: int = -1) -> int:
        # TODO Currently there is no control of interface overlaps. Question is whether it matters...
        index = self._index(index)
        i.set_index(index)
        self._ports[index] = i
        return index

    def add_port(self, ip: Union[str, IPAddress] = "", mask: str = "", index: int = -1) -> int:
        """Adds a port, which a router has instead of an interface: it doesn't have a gateway, it is one."""
        index = self._index(index)

        if isinstance(ip, str):
            # Empty port configuration
            if ip == "":
                self._ports[index] = PortImpl(index=index)
                return index

            ip = IPAddress(ip)

        self._ports[index] = PortImpl(ip, mask, index)
        return index

    @property
    def forwards(self) -> bool:
        """Whether the node forwards traffic passing through it: it has a traffic processor that forwards."""
        return bool(self.forwarders)

    @property
    def switches(self) -> bool:
        """Whether the node is a switch: it links the nodes of one network into a switched segment."""
        return any(isinstance(p, SwitchingProcessor) for p in self._traffic_processors)

    @property
    def forwarders(self) -> List[ForwardingProcessor]:
        """The node's traffic processors that forward, in their order."""
        return [p for p in self._traffic_processors if isinstance(p, ForwardingProcessor)]

    @property
    def firewall(self) -> Optional[FirewallImpl]:
        return next((p for p in self._traffic_processors if isinstance(p, FirewallImpl)), None)

    @property
    def shell(self) -> Optional[Service]:
        return self._shell

    def set_shell(self, value: Service) -> None:
        self._shell = value

    def add_service(self, service: Service) -> None:
        s = ServiceImpl.cast_from(service)
        # Passive services are identified by their type, active by their name,
        if s.passive:
            self._services[s.type] = s
        else:
            self._services[s.name] = s

        s.set_node(self._id)
        # TODO: create a mechanism for reasonable running of active services
        # Initiate active services
        # if not s.passive:
        #    s.active_service.run()

    def remove_service(self, service: Service) -> None:
        s = ServiceImpl.cast_from(service)
        # Passive services are identified by their type, active by their name,
        if s.passive and s.type in self._services:
            del self._services[s.type]
        elif not s.passive and s.name in self._services:
            del self._services[s.name]

    def add_traffic_processor(self, value: ActiveService) -> None:
        if not isinstance(value, TrafficProcessor):
            raise RuntimeError(f"The service {type(value).__name__} can't be a traffic processor of the node "
                               f"{self._id}: it isn't a TrafficProcessor.")
        # The platform asks a processor that forwards where it would send a message, to build the paths of sessions
        if TrafficOperation.FORWARD in value.operations and not isinstance(value, ForwardingProcessor):
            raise RuntimeError(f"The traffic processor {type(value).__name__} of the node {self._id} declares "
                               f"forwarding, but isn't a ForwardingProcessor.")
        # A switch passes the traffic of one network on, without routing it
        if (isinstance(value, SwitchingProcessor) and self.forwards) or \
                (isinstance(value, ForwardingProcessor) and self.switches):
            raise RuntimeError(f"The node {self._id} can't both switch and forward.")
        self._traffic_processors.append(value)

    @property
    def traffic_processors(self) -> List[ActiveService]:
        return self._traffic_processors

    def __str__(self) -> str:
        return "Node: [Shell: {}, Services: {}, Interfaces: {}]".format(self.shell, self.services, self.interfaces)

    @staticmethod
    def cast_from(o: Node) -> 'NodeImpl':
        if isinstance(o, NodeImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Node interface")
