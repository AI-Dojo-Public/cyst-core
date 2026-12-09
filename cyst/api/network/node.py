from abc import ABC, abstractmethod
from deprecated.sphinx import versionchanged
from typing import List, Optional, Dict
from netaddr import IPAddress

from cyst.api.host.service import Service
from cyst.api.network.elements import Interface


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
