from abc import ABC, abstractmethod
from dataclasses import dataclass
from deprecated.sphinx import versionadded, versionchanged
from typing import List, Optional, Dict, Mapping, Tuple
from netaddr import IPAddress

from cyst.api.host.service import Service, ServiceDescription
from cyst.api.network.elements import Interface, InterfaceDescription


@versionadded(version="0.7.0")
@dataclass(frozen=True)
class NodeDescription:
    """
    A node as an agent learns of it, e.g., by `cyst:host:inspect`: a snapshot of its interfaces and passive services,
    taken when the response was made. Agents get descriptions, never the node itself.

    :param interfaces: The node's interfaces, in their order on the node.
    :type interfaces: Tuple[InterfaceDescription, ...]

    :param services: The node's passive services, by their names. Active services aren't listed.
    :type services: Mapping[str, ServiceDescription]

    :param shell: The name of the node's shell service, if it has one.
    :type shell: Optional[str]
    """
    interfaces: Tuple[InterfaceDescription, ...]
    services: Mapping[str, ServiceDescription]
    shell: Optional[str]

    @property
    def ips(self) -> List[IPAddress]:
        """
        The addresses of the node's interfaces, as :attr:`Node.ips` gives them.

        :return: The addresses.
        """
        return [interface.ip for interface in self.interfaces if interface.ip is not None]


@versionchanged(version="0.7.0", reason="Removed type and gateway.")
class Node(ABC):
    """
    A network node is a main building block of simulation topology. It is modelled as a collection of services and a
    set of network interfaces. What a node does with the traffic passing through it, e.g., whether it routes or
    switches, is given by its traffic processors.
    """

    @property
    @abstractmethod
    def services(self) -> Dict[str, Service]:
        """
        Returns a collection of service instances, which are present at the node.

        :rtype: Dict[str, Service]
        """

    @property
    @abstractmethod
    def shell(self) -> Optional[Service]:
        """
        Returns a designated shell service (if there is one).

        :rtype: Optional[Service]
        """

    @property
    @abstractmethod
    def interfaces(self) -> List[Interface]:
        """
        Returns network interfaces of the node.

        :rtype: List[Interface]
        """

    @property
    @abstractmethod
    def ips(self) -> List[IPAddress]:
        """
        Returns a list of IP addresses, which are set across all interfaces of the node.

        :rtype: List[IPAddress]
        """
