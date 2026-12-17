from abc import ABC, abstractmethod
from dataclasses import dataclass
from deprecated.sphinx import versionadded, versionchanged
from enum import IntEnum
from semver import VersionInfo
from typing import Set, Callable, Dict, Any, Optional, FrozenSet

from cyst.api.environment.message import Message
from cyst.api.logic.access import AccessLevel
from cyst.api.logic.identity import Identity
from cyst.api.logic.metadata import Protection
from cyst.api.utils.tag import Tag
from cyst.api.environment.plugins import Plugin, PluginDescription


class Service(ABC):
    """
    Service represents an abstraction of any notable process that is running on a node. Services exist in two flavors:
    passive and active. Active services can initiate request-response exchange and manage their own response processing.
    Passive services exist only as a descriptions of their properties and their responses are evaluated by the
    environment.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """
        The name of the service. This name is unique within a node and serves as a destination name for messages.

        :rtype: str
        """

    @versionchanged(version="0.7.0", reason="The owner is an Identity, not its name.")
    @property
    @abstractmethod
    def owner(self) -> Identity:
        """
        The owner of the service, i.e., the identity it runs as.

        :return: The owner.
        """

    @versionchanged(version="0.7.0", reason="It caps the privileges of the service's own context.")
    @property
    @abstractmethod
    def service_access_level(self) -> AccessLevel:
        """
        The cap of the privileges of the context the service runs as: its own context has the owner's privileges in
        the node's scope, at most this level.

        :return: The access level.
        """

    @property
    @versionchanged(version="0.6.0", reason="Changed to return Optional ")
    @abstractmethod
    def passive_service(self) -> Optional['PassiveService']:
        """
        If the service is a passive one, this function gives access to its :class:`PassiveService` interface.

        :rtype: Optional[PassiveService]
        """

    @property
    @versionchanged(version="0.6.0", reason="Changed to return Optional ")
    @abstractmethod
    def active_service(self) -> Optional['ActiveService']:
        """
        If the service is an active one, this function gives access to its :class:`ActiveService` interface.

        :rtype: Optional[ActiveService]
        """


@versionadded(version="0.7.0")
@dataclass(frozen=True)
class ServiceDescription:
    """
    A passive service as an agent learns of it, e.g., by inspecting a node (see
    :class:`cyst.api.network.node.NodeDescription`): a snapshot, like what `ss -tlnp` and a banner show.

    :param name: The service's name.
    :type name: str

    :param owner: The name of the identity the service runs as.
    :type owner: str

    :param version: The service's version.
    :type version: VersionInfo

    :param local: Whether the service is reachable only from its node.
    :type local: bool
    """
    name: str
    owner: str
    version: VersionInfo
    local: bool


class ActiveService(Plugin, ABC):
    """
    Active service is used to model any active actor within the simulation. Every agent that is being run in the
    simulation must implement this interface.
    """

    @abstractmethod
    async def run(self) -> None:
        """
        Starts the service. This function si automatically called by the environment at the initialization.
        """

    @versionchanged(version="0.7.0", reason="Returns None.")
    @abstractmethod
    async def process_message(self, message: Message) -> None:
        """
        This function is called by the environment whenever a message arrives at the service. The service creates and
        sends any responses itself. To model the time the processing takes, it sends them with a delay, or waits using
        the :class:`cyst.api.environment.clock.Clock`. An exception raised here is a fault of the run.

        :param message: The message to process.
        :type message: Message

        :return: None
        """


@versionadded(version="0.7.0")
class ActiveServiceWrapper(ABC):
    """
    A wrapper is an active service that receives the messages of another active service, e.g., to do common work on
    them before they reach an agent. A class implementing it implements :class:`ActiveService` as well, and it is
    registered and created like any other active service.

    A wrapper is joined to a service either in the configuration (see
    :class:`cyst.api.configuration.host.service.ActiveServiceConfig`), or during the run (see
    :meth:`cyst.api.environment.configuration.ServiceConfiguration.wrap_active_service`). The environment then:

    - calls wrap() once, after both services are created and deployed, and before either's run() is called;
    - calls the wrapper's run(), and after it returns, the wrapped service's run();
    - holds the messages for both services until both run() calls have returned;
    - delivers the messages addressed to the wrapped service to the wrapper's process_message() instead, including
      the signal of the run's end. What the wrapped service asked for itself, its timeouts and the results of external
      resources, goes to it directly.

    The wrapper can absorb, change or forward any message, except for the signal of the run's end, which it must
    forward unchanged to the wrapped service. Messages the wrapper sends itself are sent as from the wrapper. A wrapper
    can't be wrapped, and it wraps only one service.
    """

    @abstractmethod
    def wrap(self, service: ActiveService) -> None:
        """
        Gives the wrapper the service it wraps. The wrapper only stores it; an exception raised here is a fault of the
        run.

        :param service: The wrapped service. The wrapper forwards messages by calling its process_message().
        :type service: ActiveService

        :return: None
        """


@versionchanged(version="0.7.0", reason="Mandatory version and required_capabilities.")
@dataclass
class ActiveServiceDescription(PluginDescription):
    """
    This is a description of an active service. It is used to register a new active service into the system.

    :param name: The name the active service is registered under, unique among the registered services. It is the
        type of the services created from it (see :class:`cyst.api.configuration.host.service.ActiveServiceConfig`),
        not the name of any of them.
    :type name: str

    :param version: The version of the plugin's own code, not of the package that distributes it. It changes only
        when the plugin's code does. It is an opaque string: it is compared, never interpreted.
    :type version: str

    :param description: A short description of the service purpose and function.
    :type description: str

    :param creation_fn: A function that is able to create instances of the service. In addition to environment
        interfaces, the id and configuration dictionary is passed to service as well.
    :type creation_fn: Callable[[EnvironmentMessaging, EnvironmentResources, str, Optional[Dict[str, Any]]], ActiveService]

    :param required_capabilities: The capabilities the infrastructure must provide for the service to run, e.g., to
        deploy it. An empty set means the service needs nothing. The capabilities are opaque strings: they are compared,
        never interpreted.
    :type required_capabilities: FrozenSet[str]
    """

    name: str
    version: str
    description: str
    # TODO services are currently called with Dict[str, Any] for configuration. In the future, they should provide some
    #      information about their configuration
    creation_fn: Callable[['cyst.api.environment.messaging.EnvironmentMessaging',
                           'cyst.api.environment.resources.EnvironmentResources',
                           str, Optional[Dict[str, Any]]], ActiveService]
    required_capabilities: FrozenSet[str]

    @property
    @versionadded(version="0.7.0")
    def key(self) -> str:
        """
        The key of the plugin, unique within its plugin group: its name, i.e., the type of the service. See
        :class:`cyst.api.environment.plugins.PluginDescription`.

        :return: The key.
        """
        return self.name


class ServiceState(IntEnum):
    """
    Service state represents the state of a service.

    Possible values:
        :INIT: A state that used when service is created and before environment was started.
        :RUNNING: A default state that is set when the environment has started.
        :PAUSED: A state in which service can't be accessed, but can be reactivated.
        :ZOMBIE: A state in which service can't be accessed and can't be reactivated.
    """
    INIT = 0
    RUNNING = 1
    PAUSED = 2
    ZOMBIE = 3


class PassiveService(Service, ABC):
    """
    Passive service is used to model an arbitrary service running on a node, which only passively reacts to the actions
    by other actors within a simulation.
    """

    @property
    @abstractmethod
    def version(self) -> VersionInfo:
        """
        The version of the service.

        :rtype: VersionInfo
        """

    @property
    @abstractmethod
    def state(self) -> ServiceState:
        """
        The state of the service.

        :rtype: ServiceState
        """

    @property
    @abstractmethod
    def tags(self) -> Set[Tag]:
        """
        Set of tags describing the service. It should provide high-level specification of service purpose. In the
        future, we expect to have a complete domain of services, from which the tags could be chosen. This will also
        be beneficial for automated generation of simulation scenarios.

        :rtype: Set[Tag]
        """

    @property
    @abstractmethod
    def enable_session(self) -> bool:
        """
        Returns, whether the service enables creation of sessions.

        :rtype: bool
        """

    @versionadded(version="0.7.0")
    @property
    @abstractmethod
    def protection(self) -> Optional[Protection]:
        """
        Returns how the sessions ending at the service are protected, if they are (see
        :class:`cyst.api.configuration.host.service.ServiceParameter`).

        :return: The protection, or None.
        """

    @versionadded(version="0.7.0")
    @property
    @abstractmethod
    def enable_data(self) -> bool:
        """
        Returns whether the service serves data actions to requests that don't come through a session ending on its
        node (see :class:`cyst.api.configuration.host.service.ServiceParameter`).

        :return: Whether it serves data actions.
        """

    @property
    @abstractmethod
    def local(self) -> bool:
        """
        Returns whether the service is accessible from the network, or if the only way to address it is from the same
        node.

        :rtype: bool
        """
