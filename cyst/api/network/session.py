from abc import abstractmethod, ABC
from deprecated.sphinx import versionadded, versionchanged
from enum import Enum, auto
from netaddr import IPAddress
from typing import List, Optional, Tuple


@versionadded(version="0.7.0")
class SessionKind(Enum):
    """
    What kind of tunnel a session is. The kind decides what a message in the session looks like where the session ends:

    :PROXY: The session's end terminates the tunnel and makes the connection onwards itself, as an SSH server
        forwarding a port, a SOCKS proxy, or a shell running a command does. A message leaves the end from the end's
        address and service; the destination sees the end, not the session's start.
    :ROUTED: At the session's end, the message leaves the tunnel and is routed on, as a VPN gateway does. It keeps
        the source it has inside the tunnel, unless something at the end changes it (e.g., a VPN gateway's traffic
        processor giving it the peer's tunnel address).
    """
    PROXY = auto()
    ROUTED = auto()


@versionchanged(version="0.7.0", reason="Sessions are tunnels and can be closed. Replaced enabled with closed.")
class Session(ABC):
    """
    A session represents a virtual connection between two nodes in the infrastructure, i.e., a tunnel. The session
    ignores the routing limitations imposed by router configuration. On its path, a message in the session carries the
    session's addressing, from its start to its end; only at the end is the message's own addressing visible again.
    Only a service on the session's start node can send messages through it.
    """
    @property
    @abstractmethod
    def owner(self) -> str:
        """
        Returns the owner of the session. This method is being slowly phased away.

        :rtype: str
        """

    @property
    @abstractmethod
    def id(self) -> str:
        """
        Returns a unique identifier of the session.

        :rtype: str
        """

    @property
    @abstractmethod
    def parent(self) -> Optional['Session']:
        """
        Returns the parent session of this session (if there is one). Sessions can be chained together and a message
        traverses this chain sequentially.

        :rtype: Optional[Session]
        """

    @property
    @abstractmethod
    def path(self) -> List[Tuple[Optional[IPAddress], Optional[IPAddress]]]:
        """
        Returns a path trough the infrastructure, on which the session lies. The path is modelled as a set of "hops",
        i.e., tuples of IP addresses representing a source and destination of one connection. Note that a destination
        of preceding hop does not have to be the same as the source of the next hop. These can often differ, especially
        when a session is crossing between different networks.

        :rtype: List[Tuple[Optional[IPAddress], Optional[IPAddress]]]
        """

    @property
    @abstractmethod
    def end(self) -> Tuple[IPAddress, str]:
        """
        Returns the ultimate destination of the session. The result includes both the IP address of the node, and the
        service the session is linked to.

        :rtype: Tuple[IPAddress, str]
        """

    @property
    @abstractmethod
    def start(self) -> Tuple[IPAddress, str]:
        """
        Returns the start of the session. If the session has a parent, then a start of the parent is returned.
        The result includes both the IP address of the node, and the service the session is linked to.

        :rtype: Tuple[IPAddress, str]
        """

    @versionadded(version="0.7.0", reason="Replaces enabled.")
    @property
    @abstractmethod
    def closed(self) -> bool:
        """
        Returns whether the session is closed: it was closed, or a session it runs inside (its parent, at any depth)
        was. A closed session stays closed. Requests can't be sent in a closed session, and messages in it when it was
        closed are lost at the end of its tunnel.

        :return: Whether the session is closed.
        """

    @versionadded(version="0.7.0")
    @property
    @abstractmethod
    def kind(self) -> SessionKind:
        """
        Returns the kind of the session: what a message in it looks like where the session ends.

        :return: The kind of the session.
        """
