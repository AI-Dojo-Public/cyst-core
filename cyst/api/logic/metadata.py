from __future__ import annotations
from deprecated.sphinx import versionadded, versionchanged

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum, IntEnum, auto
from typing import TYPE_CHECKING, Any, Callable, Dict, List, NamedTuple, Optional, Type, TypeVar, Union
from flags import Flags
from netaddr import IPAddress

from cyst.api.utils.duration import Duration
from cyst.api.environment.plugins import PluginDescription

if TYPE_CHECKING:
    from cyst.api.environment.message import MessageType

T = TypeVar("T")


class TCPFlags(Flags):
    """
    TCP protocol flags. Can be used separately or combined together by means of the OR operator. Example:

    .. code-block:: python

        f1 = TCPFlags.R
        f2 = TCPFlags.S | TCPFlags.A

    Possible values:
        :S: SYN
        :A: ACK
        :R: RESET
        :P: PUSH
        :U: UPDATE
        :F: FIN

    """
    S = ()
    A = ()
    R = ()
    P = ()
    U = ()
    F = ()


class Protocol(Enum):
    """
    A communication protocol used in the messages.

    Possible values:
        :UDP: UDP Protocol.
        :TCP: TCP Protocol.
        :ICMP: ICMP Protocol.
    """
    UDP = auto()
    TCP = auto()
    ICMP = auto()


class FlowDirection(Enum):
    """
    Direction of the flow.

    Possible values:
        :REQUEST: The flow was create from a message of the request type.
        :RESPONSE: The flow was created from a message of the response type.
    """
    REQUEST = auto()
    RESPONSE = auto()


@versionchanged(version="0.7.0", reason="The duration is a Duration.")
@dataclass
class Flow:
    """
    Flow (in network terminology) represents an aggregation of packets. However, because the simulation engine is not
    modelling the communication at the packet level, but rather a flow-level, the flow describes one message. It adds
    statistical and L2/L3 layer information on top of abstract message description.

    :param id: Identifier of the flow. It is the same as the ID of the message it was created from. TODO: There is a
        discrepancy, as the message id is int. What the hell is the purpose of Flow id?
    :type id: str

    :param direction: A direction of the flow.
    :type direction: FlowDirection

    :param packet_count: A number of packets aggregated into the flow.
    :type packet_count: int

    :param duration: How long it took for the flow to realize, in the platform's time.
    :type duration: Duration

    :param flags: A set of TCP flags.
    :type flags: TCPFlags

    :param protocol: A protocol type.
    :type protocol: Protocol
    """
    id: str
    direction: FlowDirection
    packet_count: int
    duration: Duration
    flags: TCPFlags
    protocol: Protocol


@dataclass
class FlowMetadata:
    """
    Network-level information that could be observed if one took a look at the packets exchanged between message
    source and destination. It is the schema of the built-in metadata extension `cyst:flow`.

    :param src_ip: A source IP of the message. Does not necessarily have to be the same as message source IP, as the
        provider can put there anything it thinks is the source (e.g., seeing through the proxy or NAT).
    :type src_ip: Optional[IPAddress]

    :param dst_ip: A destination IP of the message. Does not necessarily have to be the same as message destination IP,
        as the provider can put there anything it thinks is the ultimate destination.
    :type dst_ip: Optional[IPAddress]

    :param dst_service: A destination service of the message. Does not necessarily have to be the same as message
        destination service, as the provider can put there anything it thinks is the ultimate destination (e.g.,
        final result of port knocking, understanding port forwarding).
    :type dst_service: Optional[str]

    :param flows: A list of flows associated with the message.
    :type flows: List[Flow]
    """
    src_ip: Optional[IPAddress] = None
    dst_ip: Optional[IPAddress] = None
    dst_service: Optional[str] = None
    flows: List[Flow] = field(default_factory=list)


class Visibility(Enum):
    """
    Who can read the values of a metadata extension.

    Possible values:
        :OBSERVABLE: Readable through :class:`Metadata`, i.e., by agents, behavioral models and services.
        :HIDDEN: Write-only through :class:`Metadata`. Readable only through
            :class:`cyst.api.environment.platform_interface.PlatformMetadata`, i.e., by platforms and the core. Intended
            for information that must exist on a message but must not be observable inside the simulation, such as
            ground truth for evaluation.
    """
    OBSERVABLE = auto()
    HIDDEN = auto()


class Inheritance(Enum):
    """
    What a child message (a response, or a request created with an original request) inherits from its parent's value
    of a metadata extension.

    Possible values:
        :COPY: The child gets a deep copy of the parent's value.
        :COMPUTE: The extension's `inherit` function computes the child's value from the parent's value.
        :NONE: The child starts without a value.
    """
    COPY = auto()
    COMPUTE = auto()
    NONE = auto()


@versionadded(version="0.7.0")
@dataclass
class Protection:
    """
    How a service protects the sessions ending at it, e.g., SSH or a VPN (see
    :class:`cyst.api.configuration.host.service.ServiceParameter`): such a session is sealed with a key (see
    :class:`cyst.api.logic.sealing.Seal`), so that only its ends and whoever has the key see what travels in it. The
    platform also sets it as the built-in extension ``cyst:protection`` on the messages in such a session, as one can
    see that traffic is protected without reading it.

    Only sessions are protected: a single request has no known other end until it arrives, so plain HTTPS without a
    session is in the clear for now.

    :param forward_secrecy: Whether the key is made for the session and exists only while it lasts, as with SSH or
        WireGuard, so that a key of the service obtained later opens nothing. Without it, the service's own long-term
        key seals it.
    :type forward_secrecy: bool
    """
    forward_secrecy: bool = True


@versionadded(version="0.7.0")
class Depth(IntEnum):
    """
    How deep into a message one has to look to see something: a layer of the message as it travels. A traffic processor
    sees down to its depth (see :class:`cyst.api.network.traffic.TrafficProcessor`), and a metadata extension is
    observable from its depth on (see :class:`MetadataExtensionDescription`). Deeper is greater.

    Possible values:
        :NETWORK: The addresses, as a router sees them.
        :TRANSPORT: Also the services, the stand-in for ports, as an L4 load balancer sees them.
        :APPLICATION: Also the application's protocol, e.g., HTTP and its tokens, as a proxy that terminates it sees
            them.
    """
    NETWORK = 1
    TRANSPORT = 2
    APPLICATION = 3


class ExtensionInfo(NamedTuple):
    """
    A metadata extension enabled in the current run.

    :param name: The name of the extension.
    :type name: str

    :param visibility: The visibility of the extension's values.
    :type visibility: Visibility

    :param depth: The depth from which the extension is observable.
    :type depth: Depth
    """
    name: str
    visibility: Visibility
    depth: Depth = Depth.APPLICATION


@dataclass
class MetadataExtensionDescription(PluginDescription):
    """
    A description of a metadata extension, which should be registered into the system.

    :param name: A unique name of the extension, namespaced like actions, e.g., "fr:truth".
    :type name: str

    :param version: A version of the extension, identifying the revision of its schema and semantics.
    :type version: str

    :param description: A short description of the extension.
    :type description: str

    :param schema: The type of the extension's values. Every value must be an instance of this type, and the type can
        be used instead of the name to address the extension. It must be unique among the registered extensions.
        Values can end up in a data store, e.g., copied into tracked entries, so the type should be plain data, e.g., a
        dataclass.
    :type schema: Type

    :param visibility: Who can read the extension's values.
    :type visibility: Visibility

    :param inheritance: What a child message inherits from its parent's value, keyed by the child's message type.
        Message types not listed inherit nothing, and by default nothing is inherited. Inheriting an observable
        extension by a response carries back to the sender whatever was set on the request along its path, so it has to
        be a deliberate choice.
    :type inheritance: Dict[MessageType, Inheritance]

    :param inherit: A function computing the child's value from the parent's value and the child's message type. It
        is required, if any message type inherits by `Inheritance.COMPUTE`.
    :type inherit: Optional[Callable[[Any, MessageType], Any]]

    :param merge: A function combining the existing value with a new one, `merge(existing, new)`, when a metadata
        provider sets the extension and it already has a value, e.g., from another provider or from the agent before
        sending. If not provided, the new value replaces the existing one. Values set directly by agents or platforms
        are never merged.
    :type merge: Optional[Callable[[Any, Any], Any]]

    :param enabled_by_default: Whether the extension is enabled in a run that does not configure it. The built-in
        extensions are, plugin extensions normally are not and are enabled through
        :class:`cyst.api.configuration.logic.metadata.MetadataConfig` or the `CYST_METADATA_EXTENSIONS` environment
        variable.
    :type enabled_by_default: bool

    :param depth: How deep into a message one has to look to observe the extension's values: a traffic processor sees
        them only if its depth is at least this one, e.g., HTTP headers only from APPLICATION. Agents, behavioral models
        and services see them regardless. Not used with hidden extensions, which nobody inside the simulation sees.
    :type depth: Depth
    """
    name: str
    version: str
    description: str
    schema: Type
    visibility: Visibility = Visibility.OBSERVABLE
    inheritance: Dict[MessageType, Inheritance] = field(default_factory=dict)
    inherit: Optional[Callable[[Any, MessageType], Any]] = None
    merge: Optional[Callable[[Any, Any], Any]] = None
    enabled_by_default: bool = False
    depth: Depth = Depth.APPLICATION

    @property
    @versionadded(version="0.7.0")
    def key(self) -> str:
        """
        The key of the plugin, unique within its plugin group: its name. See
        :class:`cyst.api.environment.plugins.PluginDescription`.

        :return: The key.
        """
        return self.name


class Metadata(ABC):
    """
    Metadata of a message: a container of values of metadata extensions. Which extensions a message carries is decided
    by the core, based on the extensions enabled for the run. The container is attached to a message when it is created
    and is never replaced. Only the values inside can change.

    Metadata carry two kinds of information, and nothing else:

    - Observables of the message itself, as they can be seen at the point where the message is being handled, e.g.,
      addresses or flows. Who can see them follows from who handles the message: its sender, its destination, and the
      traffic processors on its path. To observe traffic of others, a component has to be on its path, like a network
      probe.
    - Hidden values for evaluation, e.g., ground truth about who performed an action. They are not meant to be
      observed by anyone within the simulation.

    Conclusions of observers, such as IDS alerts, are not metadata. They are produced by a service and travel as
    messages to whoever should receive them. Attached to a message, they would reach every later handler of it,
    depending on placement and processing order of services.

    An extension is addressed either by its name, or by its schema type. Values of hidden extensions can be written
    through this interface, but not read. Neither their content, nor whether they have been set, is revealed.

    Setting a value stores a copy of it. Getting a value returns the stored object itself, for cost: treat it as
    read-only and change values only through :func:`set`.

    Metadata are sealed once their message is sent: values are set by the message's creator before sending, and by the
    metadata providers at sending. After that, :func:`set` fails. Only the platform changes values of a sent message
    (:class:`cyst.api.environment.platform_interface.PlatformMetadata`), and traffic processors change observable ones
    through :func:`cyst.api.network.traffic.TrafficControl.set_metadata`. So nobody who handles the message on its way
    can change what it carries, hidden values in particular.
    """

    @abstractmethod
    def extensions(self) -> List[ExtensionInfo]:
        """
        Lists the metadata extensions enabled in the current run.

        :return: The extensions of both visibilities, with their names and visibility.
        """

    @abstractmethod
    def has(self, extension: Union[str, Type[T]]) -> bool:
        """
        Checks whether an extension is enabled in the current run, regardless of its visibility. It does not say
        whether a value has been set.

        :param extension: The name or the schema type of the extension.
        :type extension: Union[str, Type[T]]

        :return: True if the extension is enabled, False if it is disabled or not installed.
        """

    @abstractmethod
    def get(self, extension: Union[str, Type[T]]) -> Optional[T]:
        """
        Gets the value of an observable extension.

        :param extension: The name or the schema type of the extension.
        :type extension: Union[str, Type[T]]

        :return: The value, or None if it has not been set, the extension is hidden, or the extension is not enabled.
            It is the stored object itself, not a copy, and is to be treated as read-only. Changing it in place
            bypasses the checks of :func:`set`.
        """

    @abstractmethod
    def set(self, extension: Union[str, Type[T]], value: Optional[T]) -> None:
        """
        Sets the value of an extension of any visibility, before the message is sent. A copy of the value is stored,
        so changing the object afterwards does not affect the metadata. Setting None removes the value. If the
        extension is not enabled in the current run, nothing happens.

        :param extension: The name or the schema type of the extension.
        :type extension: Union[str, Type[T]]

        :param value: The new value. It must be an instance of the extension's schema type.
        :type value: Optional[T]

        :raises TypeError: If the value does not match the schema of an enabled extension.
        :raises RuntimeError: If the metadata are sealed, i.e., the message has been sent.
        """
