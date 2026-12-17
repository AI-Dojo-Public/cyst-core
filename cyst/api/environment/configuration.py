import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from deprecated.sphinx import versionadded, versionchanged
from typing import Any, Iterable, List, Mapping, Optional, Union, Dict, TypeVar, Type, Tuple
from netaddr import IPAddress, IPNetwork

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.configuration import ServiceParameter
from cyst.api.environment.message import Message, Request
from cyst.api.environment.physical import PhysicalAccess, PhysicalLocation, PhysicalConnection
from cyst.api.host.service import Service, PassiveService, ActiveService
from cyst.api.logic.action import ActionParameterDomain
from cyst.api.logic.context import Context, ContextKind
from cyst.api.logic.access import AccessLevel, CredentialType, CredentialSecurity, Credential, \
    AuthenticationProviderType, AuthenticationProvider, AccessScheme, AuthenticationTarget, Verification, Inbox, \
    StoredCredential
from cyst.api.logic.data import Data, DataAccess, Mount, Volume
from cyst.api.logic.identity import Group, Identity, IdentityGrant, IdentityState, Scope, ScopeType
from cyst.api.logic.privilege import Privileges
from cyst.api.logic.sealing import Sealed
from cyst.api.logic.exploit import VulnerableService, ExploitCategory, ExploitLocality, ExploitParameter, ExploitParameterType, Exploit
from cyst.api.network.elements import Connection, Interface, Route
from cyst.api.network.firewall import FirewallChainType, FirewallRule, FirewallPolicy
from cyst.api.network.session import Session, SessionKind
from cyst.api.network.node import Node
from cyst.api.utils.duration import Duration


ActiveServiceInterfaceType = TypeVar('ActiveServiceInterfaceType')
ConfigurationObjectType = TypeVar('ConfigurationObjectType')
ObjectType = TypeVar('ObjectType')


class EnvironmentConfiguration(ABC):
    """
    This interface is a collection of configuration interfaces for the environment, that are split according to
    their general functionality.
    """

    @property
    @abstractmethod
    def general(self) -> 'GeneralConfiguration':
        """
        General configuration enables retrieval of objects and their configurations. As such it enables manipulation with
        all objects that are present in the simulation run.

        :rtype: GeneralConfiguration
        """

    @property
    @abstractmethod
    def node(self) -> 'NodeConfiguration':
        """
        Node configuration enables creation and manipulation with nodes, including routers and switches.

        :rtype: NodeConfiguration
        """

    @property
    @abstractmethod
    def service(self) -> 'ServiceConfiguration':
        """
        Service configuration enables management of passive and active services.

        :rtype: ServiceConfiguration
        """

    @property
    @abstractmethod
    def network(self) -> 'NetworkConfiguration':
        """
        Network configuration enables placing nodes inside the topology and manipulation with connection and sessions.
        Currently, it is mostly additive, but it will include all manipulation options in the future.

        :rtype: NetworkConfiguration
        """

    @property
    @abstractmethod
    def exploit(self) -> 'ExploitConfiguration':
        """
        This interface provides means to manipulate with exploits.

        :rtype: ExploitConfiguration
        """

    @property
    @abstractmethod
    def action(self) -> 'ActionConfiguration':
        """
        Action configuration enables creation of action parameter domains. While the actions are fully declarative in their
        description and their semantics stem from the interpretation given by behavioral models, action parameters enable
        fine-tuning of actions, that is accessible to automatic tools in a uniform manner.

        :rtype: ActionConfiguration
        """

    @property
    @abstractmethod
    def access(self) -> 'AccessConfiguration':
        """
        Access configuration enables manipulation of authentication and authorization primitives, creation of access schemes
        and evaluation of authentication tokens.

        :rtype: AccessConfiguration
        """

    @property
    @abstractmethod
    def physical(self) -> 'PhysicalConfiguration':
        """
        Physical configuration enables manipulation with physical locations, their assets, and users within them.

        :rtype: PhysicalConfiguration
        """

    @property
    @abstractmethod
    def data(self) -> 'DataConfiguration':
        """
        Data configuration enables manipulation with volumes, their mounts, and the data in them.

        :return: The data configuration.
        """

    @versionadded(version="0.7.0")
    @property
    @abstractmethod
    def identity(self) -> 'IdentityConfiguration':
        """
        Identity configuration enables manipulation with scopes, the trust between them, and the identities in them.

        :return: The identity configuration.
        """

    @versionadded(version="0.7.0")
    @property
    @abstractmethod
    def context(self) -> 'ContextConfiguration':
        """
        Context configuration enables finding the context a request is performed under, and changing contexts by
        their fixed operations.

        :return: The context configuration.
        """


class GeneralConfiguration(ABC):
    """
    General configuration enables retrieval of objects and their configurations. As such it enables manipulation with
    all objects that are present in the simulation run.
    """
    @abstractmethod
    def get_configuration(self) -> List[ConfigItem]:
        """
        Get the entire configuration of the environment in form of a list containing top level configuration objects,
        i.e., nodes, connections, and exploits. There are no inter-object references, they are all resolved, so there
        is a potential duplication.

        :return: A complete environment configuration.
        """

    @abstractmethod
    def save_configuration(self, indent: Optional[int]) -> str:
        """
        Serializes a configuration into a string representation, that can be saved and later loaded and passed to the
        configure() method.

        :param indent: The indentation level for pretty-printing. If not provided, the configuration is serialized onto
                       one line. If indent is set to 0, only line breaks are inserted. If indent is set to 1 or more
                       the text is indented accordingly.
        :type indent: Optional[int]

        :return: A string representation of the environment's configuration.
        """

    @abstractmethod
    def load_configuration(self, config: str) -> List[ConfigItem]:
        """
        Deserializes a string configuration into corresponding configuration items. These are currently not guaranteed
        to work across versions.

        :param config: The serialized configuration.
        :type config: str

        :return: A list of configuration items that can be fed to the configure() function.
        """

    @versionadded(version="0.7.0", reason="Replaces get_configuration_by_id(), which looked items up by ref too.")
    @abstractmethod
    def get_configuration_by_ref(self, ref: str,
                                 configuration_type: Type[ConfigurationObjectType]) -> ConfigurationObjectType:
        """
        Gets a configuration item by its ref, as the environment processed it, e.g., with its parameters filled in and
        its ID derived. The configuration given to configure() stays unchanged.

        :param ref: The ref of the configuration item.
        :type ref: str

        :param configuration_type: The type of the configuration item. While not technically necessary, given the
            state of Python's type system, it is there to satisfy static typing inspection.
        :type configuration_type: Type[TypeVar('ConfigurationObjectType')]

        :return: The configuration item.

        :raises KeyError: If no configuration item has the ref.
        :raises TypeError: If the configuration item is not of the type.
        """

    @versionchanged(version="0.7.0", reason="Documented; a wrong type raises TypeError.")
    @abstractmethod
    def get_object_by_id(self, id: str, object_type: Type[ObjectType]) -> ObjectType:
        """
        Gets an object of the simulated infrastructure by its ID, e.g., a node, a router, or a service. IDs are unique in
        a run, see :class:`cyst.api.configuration.configuration.ConfigItem`.

        A service can be got as a :class:`cyst.api.host.service.Service`, or as its active or passive service.

        :param id: The ID of the object.
        :type id: str

        :param object_type: The type of the object.
        :type object_type: Type[TypeVar('ObjectType')]

        :return: The object.

        :raises KeyError: If no object has the ID.
        :raises TypeError: If the object is not of the type.
        """

    @abstractmethod
    def get_object_id(self, obj: Any) -> str:
        """
        Gets the ID of an object of the simulated infrastructure, i.e., the inverse of get_object_by_id. IDs are
        deliberately not a part of the interfaces that agents can reach, such as Node, so that agents can't read them.

        Objects that have an ID are, e.g., nodes, routers, services (accessed through the Service interface, not through
        the ActiveService implementation), and authentication tokens.

        :param obj: The object.
        :type obj: Any

        :return: The ID of the object.

        :raises ValueError: If the object does not have an ID.
        """


class NodeConfiguration(ABC):
    """
    Node configuration enables creation and manipulation with nodes, including routers and switches.
    """
    @abstractmethod
    def create_node(self, id: str, ip: Union[str, IPAddress] = "", mask: str = "", shell: Service = None) -> Node:
        """
        Create a node within a simulation. The node itself is empty and must be filled with services before it can
        interact with the environment. The same goes for its network connection, unless provided in the constructor.

        :param id: A unique identification of the node within the simulation. An ID already used in the run
            raises ValueError.
        :type id: str

        :param ip: An IP address this node should use. Setting this parameter automatically creates the appropriate
            network interface. The address can be passed as a string or as an IPAddress, into which it is internally
            converted from the string.
        :type ip: Union[str, IPAddress]

        :param mask: A network mask to use. This will be used for setting the gateway and routing policy on the node.
            If the mask is not selected, it gets negotiated during a connection with the router (TODO: check).
        :type mask: str

        :param shell: A service that will be acting as a system shell.
        :type shell: Service

        :return: An instance of a node in the simulation.
        """

    @versionchanged(version="0.7.0", reason="Removed the messaging parameter.")
    @abstractmethod
    def create_router(self, id: str) -> Node:
        """
        Create a router within simulation: a node with the routing processor, which forwards the traffic passing
        through it between networks, by the networks of its ports and its routes (see :func:`add_route`). A router is
        the gateway of the hosts linked to it. Without a firewall, it lets all traffic pass.

        :param id: A unique identification of the node within simulation.  An ID already used in the run
            raises ValueError.
        :type id: str

        :return: An instance of a router in the simulation.
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def create_switch(self, id: str) -> Node:
        """
        Create a switch within simulation: a node that links the nodes of one network into a switched segment. Its
        ports have no addresses; they are created as the switch is connected (see :class:`cyst.api.configuration.network.switch.SwitchConfig`).

        :param id: A unique identification of the node within simulation.  An ID already used in the run
            raises ValueError.
        :type id: str

        :return: An instance of a switch in the simulation.
        """

    @abstractmethod
    def create_port(self, ip: Union[str, IPAddress] = "", mask: str = "", index: int = 0, id: str = "") -> Interface:
        """
        Create a network port, which can then be used to connect routers to routers.

        :param ip: An IP address of the port. If not set, it will be a port without IP and the routing will have to be
            explicitly specified.
        :type ip: Union[str, IPAddress]

        :param mask: A network mask of the port. It is used to signal the network range serviced by the router.
        :type mask: str

        :param index: An index the port should have. If a value -1 is selected, the interface is assigned a lowest
            possible index.
        :type index: int

        :param id: A unique identification of the interface within the simulation. If no value is provided, the system
                   will generate a unique one.
        :type id: str

        :return: An instance of a network port.
        """
        pass

    @abstractmethod
    def create_interface(self, ip: Union[str, IPAddress] = "", mask: str = "", index: int = 0, id: str = "") -> Interface:
        """
        Create a network interface, which can then be used to connect nodes to routers or routers to routers.

        :param ip: An IP address of the interface. If not set, it will act as a DHCP interface for nodes and an IP-less
            port for routers.
        :type ip: Union[str, IPAddress]

        :param mask: A network mask of the interface. In case of a node interface it will be used for setting the
            gateway and routing policy on the node. If the mask is not selected, it gets negotiated during a connection
            with the router. In case of router port, the mask is used to determine the pool for DHCP addresses.
        :type mask: str

        :param index: An index the port should have, once assigned to a node. If a value -1 is selected, the interface
            is assigned a lowest possible index.
        :type index: int

        :param id: A unique identification of the interface within the simulation. If no value is provided, the system
                   will generate a unique one.
        :type id: str

        :return: An instance of a network interface.
        """

    @versionchanged(version="0.7.0", reason="Added the gateway parameter.")
    @abstractmethod
    def create_route(self, net: IPNetwork, port: int, metric: int, id: str = "",
                     gateway: Optional[IPAddress] = None) -> Route:
        """
        Create a route, which determines through which port messages directed to particular network get sent.

        :param net: A destination network, which is being routed through the specified port.
        :type net: IPNetwork

        :param port: A port index. If a nonexistent port is selected, it will raise an exception, when a message will
            be routed through it.
        :type port: int

        :param metric: A metric for the route. Routes with lower metric get selected when there is an overlap in
            their networks. In case of metric equivalence, more specific routes are selected.
        :type metric: int

        :param id: A unique identification of the route within the simulation. If no value is provided, the system
                   will generate a unique one.
        :type id: str

        :param gateway: The address of the next router on the port's link. Needed only if the port leads to a switched
            segment with more than one other router.
        :type gateway: Optional[IPAddress]

        :return: A route to be used in router.
        """

    @abstractmethod
    def add_interface(self, node: Node, interface: Interface, index: int = -1) -> int:
        """
        Assigns a network interface instance to a node.

        :param node: A node instance to assign the interface to.
        :type node: Node

        :param interface: An interface instance to be assigned.
        :type interface: Interface

        :param index: An index to give the interface. If left at -1, a lowest possible index is given to the interface.
            If an already occupied index is given, an exception is thrown.

        :return: An index, where the interface was assigned.
        """

    @abstractmethod
    def set_interface(self, interface: Interface, ip: Union[str, IPAddress] = "", mask: str = "") -> None:
        """
        Sets parameters of an interface instance.

        :param interface: The instance of the interface.
        :type interface: Interface

        :param ip: A new IP address to use. Setting this to an empty string will effectively erase the IP address from
            the interface. In that case, it can only work in routers with explicit routing.
        :type ip: Union[str, IPAddress]

        :param mask: A new network mask.
        :type mask: str

        :return: None
        """

    @abstractmethod
    def add_service(self, node: Node, *service: Service) -> None:
        """
        Add a service to the node. The engine expects that there aren't two services of the same name on one node. In
        such case, the effects are undefined.

        :param node: An instance of a node to assign the service to.
        :type node: Node

        :param service: One or more service instances to assign.
        :type service: Service

        :return: None
        """

    @abstractmethod
    def remove_service(self, node: Node, *service: Service) -> None:
        """
        Remove a service from the node.

        :param node: An instance of a node to remove the service from.
        :type node: Node

        :param sertice: One or more service instances to remove.
        :type service: Service

        :return: None
        """

    @abstractmethod
    def set_shell(self, node: Node, service: Service) -> None:
        """
        Set given service as a shell. Unlike the method add_service, set_shell does not produce undefined results, when
        a service already present at the node is set as a shell.

        :param node: An instance of a node to set shell at.
        :type node: Node

        :param service: An instance of a service to set.
        :type service: Service

        :return: None
        """

    @versionchanged(version="0.7.0", reason="Only a TrafficProcessor can be added.")
    @abstractmethod
    def add_traffic_processor(self, node: Node, processor: ActiveService) -> None:
        """
        Add a service to a traffic processor queue. Traffic processors see the messages coming to the node, leaving
        it, and passing through it (see :class:`cyst.api.network.traffic.TrafficProcessor`). There can be multiple
        traffic processors on one node and their order depends on the order of add_traffic_processor calls. The first
        one added, processes the traffic first, and so on...

        Only a TrafficProcessor can be added. A processor that forwards must be a
        :class:`cyst.api.network.traffic.ForwardingProcessor`, and a node can't both switch and forward.

        :param node: An instance of the node where traffic processor should be added.
        :type node: Node

        :param processor: An instance of an active service which will act as a traffic processor.
        :type processor: ActiveService

        :raises RuntimeError: If the processor can't be added to the node.

        :return: None
        """

    @versionchanged(version="0.7.0", reason="Works on any node that routes, and raises on others.")
    @abstractmethod
    def add_route(self, node: Node, *route: Route) -> None:
        """
        Add static routes to a node that routes, i.e., has the routing processor, as a router does. The networks of
        the node's ports are routed without them.

        :param node: The node to add the routes to.
        :type node: Node

        :param route: One or more network routes to add.
        :type route: Route

        :raises RuntimeError: If the node doesn't route, or a route without a gateway leads to a switched segment with
            more than one other router.
        """

    @versionchanged(version="0.7.0", reason="Works on any node that routes, and raises on others.")
    @abstractmethod
    def list_routes(self, node: Node) -> List[Route]:
        """
        List the static routes of a node that routes, in the order they are tried.

        :param node: The node to get the routes from.
        :type node: Node

        :return: A list of routes.

        :raises RuntimeError: If the node doesn't route.
        """

    @versionadded(version="0.7.0", reason="Replaces add_routing_rule.")
    @abstractmethod
    def add_firewall_rule(self, node: Node, chain: FirewallChainType, rule: FirewallRule) -> None:
        """
        Add a rule to a chain of a node's firewall. Which traffic each chain evaluates is described at
        :class:`cyst.api.network.firewall.Firewall`; for a router, the FORWARD chain decides the traffic it forwards.

        :param node: The node whose firewall gets the rule.
        :type node: Node

        :param chain: The chain to add the rule to.
        :type chain: FirewallChainType

        :param rule: The rule.
        :type rule: FirewallRule

        :raises RuntimeError: If the node doesn't have a firewall.
        """

    @versionadded(version="0.7.0", reason="Replaces set_routing_policy.")
    @abstractmethod
    def set_firewall_policy(self, node: Node, chain: FirewallChainType, policy: FirewallPolicy) -> None:
        """
        Set the default policy of a chain of a node's firewall: what happens to traffic that no rule of the chain
        matches.

        :param node: The node whose firewall gets the policy.
        :type node: Node

        :param chain: The chain to set the policy of.
        :type chain: FirewallChainType

        :param policy: The policy.
        :type policy: FirewallPolicy

        :raises RuntimeError: If the node doesn't have a firewall.
        """


class ServiceConfiguration(ABC):
    """
    Service configuration enables management of passive and active services.
    """
    @versionchanged(version="0.7.0", reason="IDs are unique in a run; an empty one is derived from the node and the name.")
    @versionchanged(version="0.7.0", reason="The owner can be an Identity.")
    @abstractmethod
    def create_active_service(self, type: str, owner: Union[Identity, str], name: str, node: Node,
                              service_access_level: AccessLevel = AccessLevel.LIMITED,
                              configuration: Optional[Dict[str, Any]] = None, id: str = "") -> Optional[Service]:
        """
        Creates an active service. These include anything from traffic processors to agents.

        :param type: The type of the service: the name its :class:`cyst.api.host.service.ActiveServiceDescription` is
            registered under. It selects the class that is instantiated.
        :type type: str

        :param owner: The owner of the service, i.e., the identity it runs as: an identity, which must be valid in the
            node's scope, or a name in the node's scope, where it is created if it doesn't exist.
        :type owner: Union[Identity, str]

        :param name: The name of the service on the node, unique there. Messages are addressed to it, together with the
            node's IP address. A name starting with "__" is numbered, e.g., "__agent" becomes "agent_0".
        :type name: str

        :param node: An instance of a node where the service will reside in the end. There is a technical limitation
            that lies behind this requirement. If it weren't there, everything would be done in the add_service() call.
        :type node: Node

        :param service_access_level: The cap of the privileges of the context the service runs as: its own context
            has the owner's privileges in the node's scope, at most this level. An owner created from a name holds
            this level, the highest of the services that name it.
        :type service_access_level: AccessLevel

        :param configuration: A dictionary of configuration parameters. There are no limitations to the param/value
            pairs, as they are directly passed to function creation function. (see cyst.api.host.service.ActiveServiceDescription)
        :type configuration: Optional[Dict[str, Any]]

        :param id: The ID of the service, unique among all objects of the run. If empty, it is derived as
            `<node ID>.<name>`. A name starting with "__" is numbered first, e.g., "__agent" becomes "agent_0", so that
            the derived ID is unique.
        :type id: str

        :return: An instance of an active service, or null if failed to create one.

        :raises ValueError: If the ID is already used in the run.
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def wrap_active_service(self, wrapper: Service, service: Service) -> None:
        """
        Joins a wrapper to an active service, see :class:`cyst.api.host.service.ActiveServiceWrapper`. From the start
        of both services on, the messages for the service go to the wrapper.

        Both services must be created on the same node, and neither may have started yet. A service created during the
        run starts once the run loop takes it up, so the two are created and joined without an await in between.

        Example:

        .. code-block:: python

            agent = env.configuration.service.create_active_service("my_agent", "attacker", "agent", node, id="slot-7")
            wrapper = env.configuration.service.create_active_service("my_wrapper", "attacker", "__wrapper", node)
            env.configuration.node.add_service(node, agent, wrapper)
            env.configuration.service.wrap_active_service(wrapper, agent)

        :param wrapper: The wrapper. Its active service implements :class:`cyst.api.host.service.ActiveServiceWrapper`.
        :type wrapper: Service

        :param service: The active service to wrap.
        :type service: Service

        :return: None

        :raises TypeError: If the wrapper doesn't implement the wrapper interface.
        :raises ValueError: If either is not an active service, the two aren't on the same node, the wrapper and the
            service are the same, or either is already joined to another.
        :raises RuntimeError: If either service has already started.
        """

    @abstractmethod
    def get_service_interface(self, service: ActiveService, control_interface_type: Type[ActiveServiceInterfaceType]) -> ActiveServiceInterfaceType:
        """
        Active services can provide an interface, which enables a finer control over their function than a rather
        limited cyst.api.host.service.ActiveService interface.

        Due to python's handling of types and interfaces, you can always just call the functions of the service
        directly, without going through the hassle of interface acquisition, but such approach would not pass through
        a static verification.

        Example:

        .. code-block:: python

            from cyst.api.environment.environment import Environment
            from cyst.services.scripted_attacker.main import ScriptedAttackerControl

            env = Environment.create()
            node = env.configuration.node.create_node("node1")
            service = env.configuration.service.create_active_service("attacker1", "attacker", "scripted_attacker", node)
            ctrl = env.configuration.service.get_service_interface(service.active_service, ScriptedAttackerControl)

            ctrl.execute_action(...)

        :param service: An instance of an active service. Please consult the example and the Service interface to
            prevent unwanted surprises (.active_service).
        :type service: ActiveService

        :param control_interface_type: A type of the interface that should be obtained from the service. Note that a
            service can provide multiple interfaces.
        :type control_interface_type: Type[TypeVar('ActiveServiceInterfaceType')]

        :return: An interface of a service.
        """

    @abstractmethod
    def get_service_type(self, service: Service) -> str:
        """
        Returns a type of given service.

        :param service: A service instance.
        :type service: Service

        :return: A service type under which it is registered in the system, i.e., the `type` attribute of ActiveService,
            or a "PassiveService" string if it is a passive service.
        """

    @versionchanged(version="0.7.0", reason="The owner can be an Identity.")
    @abstractmethod
    def create_passive_service(self, type: str, owner: Union[Identity, str], version: str = "0.0.0",
                               local: bool = False, service_access_level: AccessLevel = AccessLevel.LIMITED,
                               id: str = "") -> Service:
        """
        Create a passive service.

        :param type: A type of the service, such as lighttpd or bash. The type is relevant for mapping exploits.
        :type type: str

        :param owner: The owner of the service, i.e., the identity it runs as: an identity, or a name in the scope of
            the node the service is added to, where it is created if it doesn't exist.
        :type owner: Union[Identity, str]

        :param version: The version of the service. The format of the version should be compatible with semantic
            versioning scheme. TODO: Extend the signature to Union[str, VersionInfo]
        :type version: str

        :param local: An indication, whether the service is accessible from outside the node.
        :type local: bool

        :param service_access_level: The cap of the privileges of the context the service runs as: its own context
            has the owner's privileges in the node's scope, at most this level. An owner created from a name holds
            this level, the highest of the services that name it.
        :type service_access_level: AccessLevel

        :param id: A unique ID within the simulation. An ID is generated if not provided.
        :type id: str

        :return: An instance of passive service.
        """

    @abstractmethod
    def update_service_version(self, service: PassiveService, version: str = "0.0.0") -> None:
        """
        Changes the service version to a new value. This function is primarily meant as a way to simulate updates
        or patching of already running services.

        :param service: An instance of the passive service.
        :type service: PassiveService

        :param version: A new value of the version. The format of the version should be compatible with semantic
            versioning scheme. TODO: Extend the signature to Union[str, VersionInfo]
        :type version: str

        :return: None
        """

    @abstractmethod
    def set_service_parameter(self, service: PassiveService, parameter: ServiceParameter, value: Any) -> None:
        """
        Sets a parameter of an existing passive service. The parameters are chosen from a parametrization domain
        defined by the ServiceParameter flags.

        :param service: An instance of the passive service.
        :type service: PassiveService

        :param parameter: A type of the parameter to set.
        :type parameter: ServiceParameter

        :param value: A value of the parameter. For allowed values, consult cyst.api.environment.configuration.ServiceParameter.
        :type value: Any

        :return: None
        """

    @versionchanged(version="0.7.0", reason="The owner is an Identity.")
    @abstractmethod
    def create_data(self, id: Optional[str], owner: Identity, path: str, description: str) -> Data:
        """
        Creates a data. Currently, this is a very rudimentary approach and future updates are expected to provide more
        sophisticated mechanisms for data description and manipulation.

        :param id: An optional identification of the data.
        :type id: Optional[str]

        :param owner: The owner of the data.
        :type owner: Identity

        :param path: A path to the data, which should be unique among all data within one service.
        :type path: str

        :param description: A textual description of the data, which currently enables differentiation between data
            instances.
        :type description: str

        :return: An instance of data.
        """

    @abstractmethod
    def public_data(self, service: PassiveService) -> List[Data]:
        """
        Gets access to the data that should be available on the service without the need for authentication. This can
        be used both to get and set the data.

        :param service: An instance of the passive service.
        :type service: PassiveService

        :return: A list of public data instances on the service.
        """

    @abstractmethod
    def private_data(self, service: PassiveService) -> List[Data]:
        """
        Gets access to the data that should be available on the service only after authentication. This can
        be used both to get and set the data.

        :param service: An instance of the passive service.
        :type service: PassiveService

        :return: A list of private data instances on the service.
        """

    @abstractmethod
    def properties(self, service: PassiveService) -> Dict[str, Any]:
        """
        Gets access to the properties of a passive service, i.e., its parameters for processing by behavioral models.
        This can be used both to get and set the properties.

        :param service: An instance of the passive service.
        :type service: PassiveService

        :return: The properties of the service.
        """

    @abstractmethod
    def sessions(self, service: PassiveService) -> List[Session]:
        """
        Gets access to sessions that are connected to the service. These sessions can either be the ones created as
        a part of the initialization process, or those that were created following the activities in the simulation.

        :param service: An instance of the passive service.
        :type service: PassiveService

        :return: A list of sessions connected to the service.
        """

    @abstractmethod
    def provides_auth(self, service: Service, auth_provider: AuthenticationProvider) -> None:
        """
        Adds an authentication provider to a service. A local provider then verifies the identities of the service's
        own scope, or of its node's scope if the service keeps no users of its own.

        TODO
            This function, if it is really intended to stay, must be renamed to something better, such as add_auth_provider.
            Also the parameter type should be checked, because the implementation conflates Service and PassiveService.

        :param service: An instance of the passive service.
        :type service: Service (but should be PassiveService)

        :param auth_provider: An authentication provider to add.
        :type auth_provider: AuthenticationProvider

        :return: None
        """

    @abstractmethod
    def set_scheme(self, service: PassiveService, scheme: AccessScheme) -> None:
        """
        Sets and authentication scheme at the service. More on authentication schemes at the user's documentation or in
        the documentation of cyst.api.logic.access.

        :param service: An instance of the passive service.
        :type service: PassiveService

        :param scheme: An instance of the access scheme.
        :type scheme: AccessScheme

        :return: None
        """


class NetworkConfiguration(ABC):
    """
    Network configuration enables placing nodes inside the topology and manipulation with connection and sessions.
    Currently, it is mostly additive, but it will include all manipulation options in the future.
    """
    @abstractmethod
    def add_node(self, node: Node) -> None:
        """
        Adds a node into the topology. After a node is created, it must be added to the simulation topology. Otherwise
        it will not be included in messaging. Note that this is done implicitly when using declarative configuration,
        so this mostly concerns scenarios, such as honeypot deployment.

        :param node: An instance of the node.
        :type node: Node

        :return: None
        """

    @abstractmethod
    def add_connection(self, source: Node, target: Node, source_port_index: int = -1, target_port_index: int = -1,
                       net: str = "", connection: Optional[Connection] = None) -> Connection:
        """
        Adds a connection between two nodes, provided each one has a network port available. If one of the nodes is
        router, it may trigger DHCP address assignment, depending on the settings of node interfaces.

        :param source: An instance of the source node. Connections are currently bi-directional, so it does not
            matter which one is the source and which one is the destination.
        :type source: Node

        :param target: An instance of the destination node.
        :type target: Node

        :param source_port_index: An index of the interface at the source node. If the index does not point to an
            existing interface, an exception will be thrown.
        :type source_port_index: int

        :param target_port_index: An index of the interface at the destination node. If the index does not point to an
            existing interface, an exception will be thrown.
        :type target_port_index: int

        :param net: A network mask specification, used by a router (if one is present) to determine a correct address
            range. This parameter is not necessary, if all addresses are fully specified in the interfaces.
        :type net: str

        :param connection: An instance of a connection. This parameter enables passing a specific connection instance,
            which has, e.g., specific connection properties. If this parameter is omitted, then a new connection is
            automatically created.
        :type connection: Connection

        :return: An instance of a connection that was established between selected nodes.
        """

    @abstractmethod
    def get_connections(self, node: Node, port_index: Optional[int] = None) -> List[Connection]:
        """
        Gets connections that are connected to the node at the port index, if specified.

        :param node: An instance of the node.
        :type node: Node

        :param port_index: An index of the port.
        :type port_index: Optional[int]

        :return: A list of connections that are connected to the node.
        """

    @versionchanged(version="0.7.0", reason="Added the kind parameter.")
    @abstractmethod
    def create_session(self, owner: str, waypoints: List[Union[str, Node]], src_service: Optional[str] = None,
                       dst_service: Optional[str] = None, parent: Optional[Session] = None, defer: bool = False,
                       reverse: bool = False, id: Optional[str] = None,
                       kind: SessionKind = SessionKind.PROXY) -> Optional[Session]:
        """
        Creates a fixed session in the simulated infrastructure. This session ignores the routing limitations imposed
        by router configuration. However, the creation mechanism checks if there exists a connection between each of
        session waypoints and it selects the appropriate interfaces to realize the connection through.

        :param owner: The owner of the session. This parameter is used to prevent sharing of sessions, but it will
            likely be deprecated in future versions, because it does not work well when appending sessions through
            exploiting.
        :type owner: str

        :param waypoints: A list of node instances or their IDs, which constitute the path of the session. As per
            the description, there has to be a connection between all subsequent tuples of waypoints.
        :type waypoints: List[Union[str, Node]]

        :param src_service: An ID of the service that is the anchor at the origin of the session. This service can
                            tear down the session at will.
        :type src_service: Optional[str]

        :param dst_service: An ID of the service that is the anchor at the destination of the session. This service can
                            tear down the session at will.
        :type dst_service: Optional[str]

        :param parent: A parent session that can be optionally used as a first part/head of the session.
        :type parent: Optional[Session]

        :param defer: I this parameter is set to False, the system attempts to create the session immediately. If set to
            False, the creation is deferred to the environment init phase, when all the waypoints should already be
            instantiated.
        :type defer: bool

        :param reverse: Construct the session in the reverse order, i.e., as if it was constructed as a reverse shell.
        :type reverse: bool

        :param id: An explicit ID of the session. If none is provided, it is autogenerated.
        :type id: str

        :param kind: What kind of tunnel the session is: whether its end forwards messages as itself (a proxy), or
            routes them on (a VPN).
        :type kind: SessionKind

        :return: An instance of a created session (unless deferred, than it always return null)
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def close_session(self, session: Session) -> None:
        """
        Closes a session, and with it every session running inside it, e.g., when an administrator kills a connection or
        revokes a VPN peer. Unlike closing through messaging, which only the services at the session's ends can do, the
        environment can close any session.

        :param session: The session to close.
        :type session: Session

        :return: None
        """

    @abstractmethod
    def append_session(self, original_session: Session, appended_session: Session) -> Session:
        """
        Creates a new session by appending a two sessions together.

        :param original_session: The session that will serve as a beginning of the session. At its endpoint the
            second session will be appended.
        :type original_session: Session

        :param appended_session: The session that will serve as the end of the session. It will be connected to the
            original session with its startpoint.
        :type appended_session: Session

        :return: A new session that is a combination of both the original ones.
        """

    @versionchanged(version="0.7.0", reason="Added the kind parameter.")
    @abstractmethod
    def create_session_from_message(self, message: Message, reverse_direction: bool = False,
                                    kind: SessionKind = SessionKind.PROXY) -> Session:
        """
        Establishes a new session from the path the message travelled. This function is mostly used by behavioral models
        to create new sessions in response to messages coming from attackers.

        :param message: An instance of the message.
        :type message: Message
        :param reverse_direction: Whether the direction of the shell is reversed or not.
        :type reverse_direction: bool
        :param kind: What kind of tunnel the session is: whether its end forwards messages as itself (a proxy), or
            routes them on (a VPN).
        :type kind: SessionKind

        :return: A new session.
        """


class ExploitConfiguration(ABC):
    """
    This interface provides means to manipulate with exploits.
    """
    @abstractmethod
    def create_vulnerable_service(self, id: str, min_version: str = "0.0.0", max_version: str = "0.0.0") -> VulnerableService:
        """
        Create a definition of a vulnerable service, that is used for exploit specification

        :param name: A name of the service. It is an equivalent of PassiveService/PassiveServiceConfig name.
        :type name: str

        :param min_version: A minimum version of the service that is vulnerable. Even though the type supports any string,
            using anything else than string representation of a semantic version will lead to problems.
        :type min_version: str

        :param max_version: A maximum version of the service that is vulnerable. Even though the type supports any string,
            using anything else than string representation of a semantic version will lead to problems.
        :type max_version: str

        :return: A vulnerable service description.
        """

    @abstractmethod
    def create_exploit_parameter(self, exploit_type: ExploitParameterType, value: str = "", immutable: bool = False) -> ExploitParameter:
        """
        Creates an exploit parameter.

        Exploit parameter either represents a specification of an exploit, which can't be modified by a user, but is
        taken into account by exploit evaluation mechanisms (e.g., if the impact is one user or all users), or provides a
        mean for a user to supply additional information necessary for full execution of the exploit (e.g., identity of
        a user to impersonate).

        :param type: A type of the exploit parameter.
        :type type: ExploitParameterType

        :param value: A value of the parameter.
        :type value: Optional[str]

        :param immutable: A flag indicating, whether a user can change the value of the parameter.
        :type immutable: bool

        :return: An instance of exploit parameter.
        """

    @abstractmethod
    def create_exploit(self, id: str = "", services: List[VulnerableService] = None, locality:
                       ExploitLocality = ExploitLocality.NONE, category: ExploitCategory = ExploitCategory.NONE,
                       *parameters: ExploitParameter) -> Exploit:
        """
        Creates a working exploit.
        
        If a definition of exploit exists, then a services it refers to are vulnerable, as long as their version match.
        Patching the service and bumping a version over the max vulnerable version is the only countermeasure.

        :param id: A unique identification of the exploit.
        :type id: str 
        
        :param services: A list of services that are vulnerable to this exploit.
        :type services: List[VulnerableService]
    
        :param locality: Determines if the exploit can be used locally or remotely.
        :type locality: ExploitLocality
    
        :param category: Determines the category of the exploit.
        :type category: ExploitCategory
    
        :param parameters: An optional list of exploit parameters.
        :type parameters: Optional[List[ExploitParameter]]
        
        :return: An instance of the exploit.
        """

    @abstractmethod
    def add_exploit(self, *exploits: Exploit) -> None:
        """
        Adds an exploit to the exploit store, where it can be accessed by the services. Unless an exploit is added to
        the store, it cannot be used, even though it was created.

        :param exploits: One or more exploit instances to be added.
        :type exploits: Exploit

        :return: None
        """

    @abstractmethod
    def clear_exploits(self) -> None:
        """
        Removes all exploits from exploit store.

        :return: None
        """


class ActionConfiguration(ABC):
    """
    Action configuration enables creation of action parameter domains. While the actions are fully declarative in their
    description and their semantics stem from the interpretation given by behavioral models, action parameters enable
    fine-tuning of actions, that is accessible to automatic tools in a uniform manner.
    """
    @abstractmethod
    def create_action_parameter_domain_any(self) -> ActionParameterDomain:
        """
        Create an action parameter domain that can accept any parameter. This domain should be avoided at all costs,
        because it does not provide anything for automated tools to work with.

        :return: An unbounded parameter domain.
        """

    @abstractmethod
    def create_action_parameter_domain_range(self, default: int, min: int, max: int, step: int = 1) -> ActionParameterDomain:
        """
        Creates a parameter domain that is represented by a range of numbers. Ideal for expressing things like port
        ranges.

        :param default: A default value of the domain.
        :type default: int

        :param min: A minimal range value.
        :type min: int

        :param max: A maximal range value.
        :type max: int

        :param step: Enables to include only every step-th number between min and max.
        :type step: int

        :return: A parameter domain consisting of range of numbers.
        """

    @abstractmethod
    def create_action_parameter_domain_options(self, default: Any, options: List[Any]) -> ActionParameterDomain:
        """
        Creates a parameter domain that is represented by a set of possible values. The values are not limited in any
        way, but this enables automated tools to select from them.

        :param default: A default value of the domain.
        :type default: Any

        :param options: A list of values, which constitute the domain.
        :type options: List[Any]

        :return: A parameter domain consisting of set of values.
        """


@versionchanged(version="0.7.0", reason="Credentials replace authentication tokens, and who can authenticate is given "
                                        "by the credentials registered with the factors of a scheme, not by "
                                        "authorization domains.")
class AccessConfiguration(ABC):
    """
    Access configuration enables manipulation of the authentication framework: authentication providers, the
    credentials registered with them, access schemes, and authentication against a service.

    A provider verifies the identities of one scope (see :class:`cyst.api.logic.access.AuthenticationProvider`). A
    credential of an identity of that scope can be registered with it. An identity can authenticate through an access
    scheme of a service if it has a credential registered with each of its factors and presents a proof equal to each;
    authenticating is establishing a context (see :func:`ContextConfiguration.establish`).
    """
    @versionchanged(version="0.7.0", reason="The timeout is a Duration. Tokens became credentials. A remote or proxy "
                                            "provider is given the scope it is the authority of. Added verification.")
    @abstractmethod
    def create_authentication_provider(self, provider_type: AuthenticationProviderType,
                                       credential_type: CredentialType, security: CredentialSecurity,
                                       ip: Optional[IPAddress], timeout: Duration, scope: Optional[Scope] = None,
                                       id: str = "", verification: Verification = Verification.KNOWN
                                       ) -> AuthenticationProvider:
        """
        Authentication provider represents an authentication mechanism that can be employed in services via the access
        scheme mechanism.

        :param provider_type: The type of authentication provider.
        :type provider_type: AuthenticationProviderType

        :param credential_type: The kind of credentials the provider accepts proofs of.
        :type credential_type: CredentialType

        :param security: How the provider stores credentials.
        :type security: CredentialSecurity

        :param ip: An optional IP address, which is intended for remote or federated providers. It represents an IP
            address where this provider can be accessed.
        :type ip: Optional[IPAddress]

        :param timeout: How long, in the platform's time, a pending login waits for the proof of this provider's factor
            after it is challenged, before the attempt is discarded as unsuccessful.
        :type timeout: Duration

        :param scope: The scope whose identities the provider verifies. Required for a remote or proxy provider, e.g.,
            a domain's; a local provider gets the scope of the service it is provided by (see
            :func:`ServiceConfiguration.provides_auth`).
        :type scope: Optional[Scope]

        :param id: A unique identification of the provider within the simulation. If no value is provided, the system
                   will generate a unique one.
        :type id: str

        :param verification: Where the proof comes from: KNOWN, the credential's content, or DELIVERED, generated for
            each challenge and delivered to the identity's inbox the credential's address selects.
        :type verification: Verification

        :return: An authentication provider instance. Raises ValueError for a remote or proxy provider without a scope.
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def create_credential(self, identity: Identity, type: CredentialType, security: CredentialSecurity,
                          content: str = "", address: str = "", crackable: bool = False, *,
                          context: Optional[Context]) -> Credential:
        """
        Creates a credential of an identity. It isn't accepted anywhere until it is registered with providers.

        :param identity: The identity the credential proves.
        :type identity: Identity

        :param type: The kind of the credential.
        :type type: CredentialType

        :param security: How the credential is stored.
        :type security: CredentialSecurity

        :param content: The content, a string standing for the actual bytes, e.g., a password. A proof equal to it is
            accepted. Generated if not provided. The same content in several credentials, e.g., of different
            identities, is a reused password.
        :type content: str

        :param address: For providers that deliver their proofs: the address of the identity's inbox they go to.
        :type address: str

        :param crackable: Whether its hash yields its content to cracking (see :func:`DataConfiguration.crack`).

            .. warning::
                **Underdeveloped.** A placeholder for a model of the strength of credentials and of the cost of
                cracking them (the quality of passwords, hash algorithms, salting, the attacker's resources), which
                doesn't exist yet. It says yes or no, nothing else.
        :type crackable: bool

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            :class:`IdentityConfiguration`). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: The credential. Raises PermissionError if the context isn't allowed to make the change.
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def register_credential(self, provider: AuthenticationProvider, credential: Credential, *,
                            context: Optional[Context]) -> None:
        """
        Registers a credential with a provider, which then accepts proofs equal to its content.

        :param provider: The provider.
        :type provider: AuthenticationProvider

        :param credential: The credential.
        :type credential: Credential

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            :class:`IdentityConfiguration`). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: None. Raises ValueError if the credential is of another kind than the provider accepts, or if its
            identity isn't of the scope the provider verifies. Raises PermissionError if the context isn't allowed to
            make the change.
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def unregister_credential(self, provider: AuthenticationProvider, credential: Credential, *,
                              context: Optional[Context]) -> None:
        """
        Unregisters a credential from a provider.

        :param provider: The provider.
        :type provider: AuthenticationProvider

        :param credential: The credential.
        :type credential: Credential

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            :class:`IdentityConfiguration`). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: None. Raises PermissionError if the context isn't allowed to make the change.
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def credentials(self, identity: Identity) -> List[Credential]:
        """
        Gets the credentials of an identity.

        :param identity: The identity.
        :type identity: Identity

        :return: The credentials.
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def credential_content(self, credential: Credential) -> str:
        """
        Gets the content of a credential, e.g., to reveal it when a model's action dumps it. For a sealed credential,
        it is the proof the stored hash stands for.

        :param credential: The credential.
        :type credential: Credential

        :return: The content.
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def set_credential_content(self, credential: Credential, content: str, *, context: Optional[Context]) -> None:
        """
        Changes the content of a credential, e.g., a password change.

        :param credential: The credential.
        :type credential: Credential

        :param content: The new content.
        :type content: str

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            :class:`IdentityConfiguration`). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: None. Raises PermissionError if the context isn't allowed to make the change.
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def create_inbox(self, identity: Identity, node: Node, address: str, path: str, name: str = "", *,
                     context: Optional[Context]) -> Inbox:
        """
        Gives an identity an inbox: a place on a node where data arrives for it, e.g., the one-time proofs of
        providers whose verification is DELIVERED, known to the identity by an opaque address, e.g., a phone number or
        an email address. A delivered proof is created as data under the path, owned by the identity whose login it is,
        and readable by every identity holding the inbox.

        An inbox is identified by its name within its node: given the name of an existing inbox there, the identity
        becomes another of its holders, e.g., of a shared helpdesk mailbox.

        :param identity: The identity.
        :type identity: Identity

        :param node: The node holding the inbox, e.g., a phone or a mail server.
        :type node: Node

        :param address: The address the identity knows the inbox by.
        :type address: str

        :param path: The path of the inbox, as the node sees it. A volume must be mounted there.
        :type path: str

        :param name: The name of the inbox within its node. Generated, and so unique, if not provided.
        :type name: str

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            :class:`IdentityConfiguration`). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: The inbox. Raises ValueError if an inbox of the name exists on the node with another path. Raises
            PermissionError if the context isn't allowed to make the change.
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def inboxes(self, identity: Identity) -> List[Tuple[str, Inbox]]:
        """
        Gets the inboxes an identity holds, with the addresses it knows them by.

        :param identity: The identity.
        :type identity: Identity

        :return: The addresses and the inboxes.
        """

    @versionadded(version="0.7.0", reason="Replaces disable_authentication_token.")
    @abstractmethod
    def disable_credential(self, provider: AuthenticationProvider, credential: Credential, time: float, *,
                           context: Optional[Context]) -> None:
        """
        Makes a provider refuse a credential until a time of the platform, e.g., a lockout after failed attempts.

        :param provider: The provider.
        :type provider: AuthenticationProvider

        :param credential: The credential.
        :type credential: Credential

        :param time: The time of the platform until which the credential is refused.
        :type time: float

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            :class:`IdentityConfiguration`). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: None. Raises PermissionError if the context isn't allowed to make the change.
        """

    @versionadded(version="0.7.0", reason="Replaces enable_authentication_token.")
    @abstractmethod
    def enable_credential(self, provider: AuthenticationProvider, credential: Credential, *,
                          context: Optional[Context]) -> None:
        """
        Makes a provider accept a disabled credential again.

        :param provider: The provider.
        :type provider: AuthenticationProvider

        :param credential: The credential.
        :type credential: Credential

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            :class:`IdentityConfiguration`). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: None. Raises PermissionError if the context isn't allowed to make the change.
        """

    @versionchanged(version="0.7.0", reason="Added the kind of context the scheme issues.")
    @abstractmethod
    def create_access_scheme(self, id: str = "", issues: ContextKind = ContextKind.CHANNEL) -> AccessScheme:
        """
        Creates an empty access scheme. The access scheme is a sequence of authentication providers, which provides
        means to describe multiple authentication schemes within one service or multi-factor authentication.

        :param id: A unique identification of the scheme within the simulation. If no value is provided, the system
                   will generate a unique one.
        :type id: str

        :param issues: The kind of context a login through the scheme establishes: CHANNEL, bound at the end of a
            session, e.g., SSH, or TOKEN, referenced by an issued token, e.g., a web login or Kerberos.
        :type issues: ContextKind

        :return: An empty access scheme. Raises ValueError for the kind OWN.
        """

    @abstractmethod
    def add_provider_to_scheme(self, provider : AuthenticationProvider, scheme: AccessScheme) -> None:
        """
        Adds an authentication provider to the access scheme, as its next factor.

        :param provider: An authentication provider.
        :type provider: AuthenticationProvider

        :param scheme: An access scheme to add provider to.
        :type scheme: AccessScheme

        :return: None
        """

    @versionchanged(version="0.7.0", reason="Creates credentials of an identity, not tokens of a name, and no longer "
                                            "sets an access level, which privileges give. Takes the context the "
                                            "change is made under.")
    @abstractmethod
    def create_service_access(self, service: Service, identity: Identity, contents: Optional[List[str]] = None, *,
                              context: Optional[Context]) -> List[Credential]:
        """
        A shorthand to let an identity authenticate through the first access scheme of a passive service: creates a
        credential for each of its factors and registers it there.

        :param service: The passive service.
        :type service: Service

        :param identity: The identity, of the scopes the factors verify.
        :type identity: Identity

        :param contents: The contents of the credentials, one for each factor. Generated if not provided.
        :type contents: Optional[List[str]]

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            :class:`IdentityConfiguration`). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: The credentials, one for each factor. Raises ValueError if the service has no access scheme. Raises
            PermissionError if the context isn't allowed to make the change.
        """


class PhysicalConfiguration(ABC):
    """
    Physical configuration enables manipulation with physical locations, their assets, and users within them.
    """

    @abstractmethod
    def create_physical_location(self, location_id: str | None) -> PhysicalLocation:
        """
        Creates a new physical location. This location is empty an inaccessible.

        :param location_id: An identification of a location. If not provided, the id is autogenerated.
        :type location_id: str | None

        :return: A physical location handle.
        """

    @abstractmethod
    def get_physical_location(self, location_id: str) -> PhysicalLocation | None:
        """
        Returns a physical location handle by given id.

        :param location_id: An identification of a location.
        :type location_id: str

        :return: A physical location handle if it exists with the given id, or None otherwise.
        """

    @abstractmethod
    def get_physical_locations(self) -> List[PhysicalLocation]:
        """
        Returns all physical locations that are present in the current run.

        :return: List of physical locations.
        """

    @abstractmethod
    def remove_physical_location(self, location_id: str) -> None:
        """
        Removes a physical locations. Physical connections associated with it are removed as well. If there are assets
        and users at the physical location, there are moved to a limbo with other unassigned assets.

        :param location_id: An id of the location.
        :type location_id: str

        :return: None. Throws when attempting to remove nonexistent location.
        """

    @abstractmethod
    def create_physical_access(self, identity: str, time_from: datetime | None, time_to: datetime | None) -> PhysicalAccess:
        """
        Creates a physical access specification. This specification can be used multiple times for different locations.

        :param identity: The identity of the user for which the access is being made. The identity is not checked for
            existence, therefore, access for non-existent users can be made.
        :type identity: str

        :param time_from: A specification of a time of a day (the date part is ignored) from which the access is granted.
            If no time is provided, then 00:00:00 is assumed.
        :type time_from: datetime | None

        :param time_to: A specification of a time of a day (the date part is ignored) to which the access is granted.
            If no time is provided, then 23:59:59 is assumed.
        :type time_to: datetime | None

        :return: A physical access handle.
        """

    @abstractmethod
    def add_physical_access(self, location_id: str, access: PhysicalAccess) -> None:
        """
        Adds physical access to a given location. Accesses may overlap, asi it does not matter, because they all
        represent an ALLOW rule.

        :param location_id: The ID of a location where to add the access. Throws if nonexistent.
        :type location_id: str

        :param access: A physical access handle.
        :type access: PhysicalAccess

        :return: None
        """

    @abstractmethod
    def get_physical_accesses(self, location_id: str) -> List[PhysicalAccess]:
        """
        Lists all accesses that are in effect at a given location.

        :param location_id: The ID of a location to list accesses from. Throws if nonexistent.
        :type location_id: str

        :return: Physical access handles for the given location.
        """
        pass

    @abstractmethod
    def remove_physical_access(self, location_id: str, access: PhysicalAccess) -> None:
        """
        Removes physical access from the given location.

        :param location_id: The ID of a location to remove accesses from. Throws if nonexistent.
        :type location_id: str

        :param access: A physical access handle.
        :type access: PhysicalAccess

        :return: None
        """

    @abstractmethod
    def add_physical_connection(self, origin: str, destination: str, travel_time: Duration) -> None:
        """
        Creates a new physical connection between two locations. If such connection already exists, a new connection
        is not created.

        :param origin: An id of a location which is the first endpoint of the connection. Throws if nonexistent.
        :type origin: str

        :param destination: An id of a location which is the second endpoint of the connection. Throws if nonexistent.
        :type destination: str

        :param travel_time: A duration needed to traverse the connection.
        :type travel_time: Duration

        :return: None
        """

    @abstractmethod
    def remove_physical_connection(self, origin: str, destination: str) -> None:
        """
        Removes a physical connection between two locations. If the connection does not exist, this is no-op.

        :param origin: An id of a location which is the first endpoint of the connection. Throws if nonexistent.
        :type origin: str

        :param destination: An id of a location which is the second endpoint of the connection. Throws if nonexistent.
        :type destination: str

        :return: None
        """

    @abstractmethod
    def get_physical_connections(self, origin: str, destination: str | None) -> List[PhysicalConnection]:
        """
        Get a list of physical connections between locations.

        :param origin: An id of a location which is one of the endpoints of the physical connection. Throws if
            nonexistent.
        :type origin: str

        :param destination: An id of a location which is another one of the endpoints of the physical connections. If
            no destination is specified, then this function returns all physical connections from/to an origin. Throws
            is nonexistent.
        :type destination: str

        :return: A list of physical connections.
        """

    @abstractmethod
    def place_asset(self, location_id: str, asset: str) -> None:
        """
        Add an asset to a location. For this purpose, users are treated as assets, much like nodes and others. This is
        a deus ex machina function. The asset appears in the location instantaneously. The function only controls if the
        asset is already present elsewhere. In such case the asset is removed from the other location and placed in this
        one. If the asset is already assigned to the given location, nothing happens.

        :param location_id: An ID of a location where to place the asset. Throws if nonexistent.
        :type location_id: str

        :param asset: An ID of the asset to add to a location.
        :type asset: str

        :return: None
        """

    @abstractmethod
    def remove_asset(self, location_id: str, asset: str) -> None:
        """
        Removes an asset from a location. For this purpose, users are treated as assets, much like nodes and others.
        This is a deus ex machina function. The asset is removed from the location instantaneously and is placed in a
        limbo.

        :param location_id: An ID of a location from which to remove the asset. Throws if nonexistent.
        :type location_id: str

        :param asset: An ID of the asset to remove from a location.
        :type asset: str

        :return: None
        """

    @abstractmethod
    def move_asset(self, origin: str, destination: str, asset: str) -> Tuple[bool, str, str]:
        """
        Moves an asset between two locations. For this purpose, users are treated as assets, much like nodes and others.
        Before the move, it is checked, whether there is a physical connection between the locations. If so, then the
        asset traverses the connection for given duration, and if it is the User, it is checked, whether they have
        access rights.

        All assets are traversing the connection for the same time, so for example, if you want to mimic a moving of
        a piece of hardware between two locations, do not forget to add reasonable delays before and after the move to
        simulate packing and unpacking.

        :param origin: An id of a location which is the first endpoint of the connection. Throws if nonexistent.
        :type origin: str

        :param destination: An id of a location which is the second endpoint of the connection. Throws if nonexistent.
        :type destination: str

        :param asset: An ID of the asset to move between locations.
        :type asset: str

        :return: A tuple representing (<was the move successful?>, <what is the location of asset after the move>, <a problem description if there was any>)
        """

    @abstractmethod
    def get_assets(self, location_id: str) -> List[str]:
        """
        Get the list of assets present at the specified location.

        :param location_id: A name of a location from which to get the assets. Throws if nonexistent.
        :type location_id: str

        :return: A list of assets.
        """

    @abstractmethod
    def get_location(self, asset: str) -> str:
        """
        Get the location of a given asset.

        :param asset: The ID of the asset for which you want the location.
        :type asset: str

        :return: The id of a location, or an empty string if the asset is in limbo.
        """


@versionchanged(version="0.7.0", reason="Data and volumes can be sealed with keys, and data can store credentials.")
class DataConfiguration(ABC):
    """
    Data configuration enables behavioral models to work with data at the level of volumes and mounts: to find data by
    path as a node or a service sees it, to read, create, change and delete it, and to check access to it.

    A service sees the mounts of its node and its own mounts. A path is resolved through the visible mounts, the longest
    matching mount point first. Reading, creating, changing, and deleting data, and setting its times, take the context
    they are made under, and refuse what the context has no right to (see :func:`check_access`); with no context, the
    environment itself acts, e.g., when a scenario is set up, and only read-only mounts are enforced. Finding and
    listing data are lookups of metadata, which need no rights. Operations during the run set the timestamps of data
    as a filesystem does.

    The content of data, a string standing for the actual bytes, e.g., a hash, is obtained only by :func:`read`, which
    sets the access time. :class:`cyst.api.logic.data.Data` objects returned by the other functions are metadata only,
    so they can be handed to agents. A model that reveals content to an agent, or acts on it, reads it. The free
    properties of data, which behavioral models keep with it, are obtained by :func:`properties`.

    Data can be sealed with keys, as encrypted files are, and volumes, as encrypted disks are. A key is given by its
    content, a string: a key credential's content (see :class:`cyst.api.logic.access.CredentialType`), or any string,
    e.g., one ransomware chose, which is then a key nobody holds. Keys with equal contents are the same key. Sealed data
    open with the key, or under a context whose identity holds the key, i.e., has it as its credential; otherwise
    reading them gives a :class:`cyst.api.logic.sealing.Sealed` value, which can be written elsewhere and opened there.
    The environment itself, with no context, holds no keys. Sealing doesn't show in the metadata, as it doesn't in a
    listing of files.

    Data can also store credentials, e.g., /etc/shadow. Reading them gives their entries
    (:class:`cyst.api.logic.access.StoredCredential`), which follow the credentials.

    Errors follow Python's OS exceptions: PermissionError for a write through a read-only mount, or for what the
    context has no right to, FileExistsError, and FileNotFoundError. A key that doesn't open what it is given for
    raises :class:`cyst.api.environment.errors.InvalidKeyError`.
    """

    @abstractmethod
    def create_volume(self, id: str = "", persistent: bool = True) -> Volume:
        """
        Creates an empty volume.

        :param id: The ID of the volume. Generated if not provided.
        :type id: str

        :param persistent: Whether the volume survives a restart.
        :type persistent: bool

        :return: The volume.
        """

    @abstractmethod
    def delete_volume(self, volume: Volume) -> None:
        """
        Deletes a volume with all its data.

        :param volume: The volume. It must not be mounted anywhere.
        :type volume: Volume

        :return: None. Raises RuntimeError if the volume is mounted.
        """

    @abstractmethod
    def wipe_volume(self, volume: Volume) -> None:
        """
        Deletes all data in a volume, e.g., an ephemeral volume when its node restarts.

        :param volume: The volume.
        :type volume: Volume

        :return: None
        """

    @versionchanged(version="0.7.0", reason="Sealed volumes need their key.")
    @abstractmethod
    def mount(self, volume: Volume, path: str, read_only: bool = False, node: Optional[Node] = None,
              service: Optional[Service] = None, key: Optional[str] = None, *,
              context: Optional[Context] = None) -> Mount:
        """
        Mounts a volume on a node, where all its services see it, or on a passive service, where only that service sees
        it. Exactly one of node and service must be provided. A volume sealed with a key, e.g., an encrypted disk, is
        mounted only with the key's content, or under a context whose identity holds the key; through the mount, its
        data are as if it weren't sealed. Mounts in the configuration are unlocked by the configuration.

        :param volume: The volume.
        :type volume: Volume

        :param path: The mount point, an absolute path.
        :type path: str

        :param read_only: Whether data can't be created, changed, or deleted through the mount.
        :type read_only: bool

        :param node: The node to mount the volume on.
        :type node: Optional[Node]

        :param service: The passive service to mount the volume on.
        :type service: Optional[Service]

        :param key: The content of the volume's key, if it is sealed.
        :type key: Optional[str]

        :param context: The context the volume is mounted under, whose identity may hold the volume's key. None for
            the environment itself, which holds no keys.
        :type context: Optional[Context]

        :return: The mount. Raises PermissionError if the volume is sealed and neither the key nor the context's
            identity opens it, and InvalidKeyError if the key doesn't open it.
        """

    @abstractmethod
    def unmount(self, mount: Mount) -> None:
        """
        Removes a mount.

        :param mount: The mount.
        :type mount: Mount

        :return: None
        """

    @abstractmethod
    def mounts(self, node: Node, service: Optional[Service] = None) -> List[Mount]:
        """
        Gets the mounts visible to a node, or to a service on it.

        :param node: The node.
        :type node: Node

        :param service: A service on the node. If provided, its own mounts are included.
        :type service: Optional[Service]

        :return: The visible mounts.
        """

    @abstractmethod
    def resolve(self, node: Node, path: str, service: Optional[Service] = None) -> Optional[Data]:
        """
        Finds data by its full path, as a node or a service on it sees it, like `stat`. A lookup without side effects,
        which gives metadata only; to read the content, use :func:`read`.

        :param node: The node.
        :type node: Node

        :param path: The full path.
        :type path: str

        :param service: A service on the node.
        :type service: Optional[Service]

        :return: The data, or None if there is none at the path.
        """

    @versionchanged(version="0.7.0", reason="Takes a key; gives sealed values and stored credentials.")
    @abstractmethod
    def read(self, node: Node, path: str, service: Optional[Service] = None, key: Optional[str] = None, *,
             context: Optional[Context]) -> Union[str, Sealed, Tuple[StoredCredential, ...]]:
        """
        Reads data: finds it as :func:`resolve` does, sets its access time, and returns its content. This is the only
        way to get the content of data. Data sealed with a key give their content if the key opens them, or if the
        context's identity holds the key, as a user's own encrypted files open for the user; otherwise they give the
        sealed value. Data that store credentials give their entries.

        :param node: The node.
        :type node: Node

        :param path: The full path.
        :type path: str

        :param service: A service on the node.
        :type service: Optional[Service]

        :param key: The content of the key to open sealed data with. No key isn't a failure: the sealed value is given.
        :type key: Optional[str]

        :param context: The context the data is accessed under, e.g., the first context of an actor's request (see
            :func:`ContextConfiguration.get_contexts`), which must have the right to it (see :func:`check_access`).
            None for the environment itself, which may access anything, but holds no keys.
        :type context: Optional[Context]

        :return: The content: a string standing for the actual bytes, a sealed value, or the entries of stored
            credentials. Raises FileNotFoundError if there is no data at the path, PermissionError if the context may
            not read it, and InvalidKeyError if the data are sealed with a key and the key given is another.
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def crack(self, node: Node, path: str, service: Optional[Service] = None, *,
              context: Optional[Context]) -> Union[str, Sealed, Tuple[StoredCredential, ...]]:
        """
        Cracks the hashes in data: reads the data as :func:`read` does, and gives what it gives, with the hashes of
        crackable credentials replaced by their contents (see
        :class:`cyst.api.configuration.logic.access.CredentialConfig`), whether the data are a hash or store
        credentials. The data don't change. Hashes are typically cracked offline, after the data were written on the
        attacker's own node.

        .. warning::
            **Underdeveloped.** Whether a hash yields is a yes or no of the credential's configuration, a placeholder
            for a model of the strength of credentials and of the cost of cracking them.

        :param node: The node.
        :type node: Node

        :param path: The full path.
        :type path: str

        :param service: A service on the node.
        :type service: Optional[Service]

        :param context: The context the data is accessed under, which must have the right to read it (see
            :func:`check_access`). None for the environment itself, which may access anything, but holds no keys.
        :type context: Optional[Context]

        :return: The content, with crackable hashes cracked. Raises FileNotFoundError if there is no data at the path,
            and PermissionError if the context may not read it.
        """

    @abstractmethod
    def list(self, node: Node, prefix: str, service: Optional[Service] = None) -> List[Tuple[str, Data]]:
        """
        Lists data under a path prefix, as a node or a service on it sees it, like `ls -l`. A lookup without side
        effects, which gives metadata only; listing doesn't change the access times of the data.

        :param node: The node.
        :type node: Node

        :param prefix: The path prefix, e.g., a directory.
        :type prefix: str

        :param service: A service on the node.
        :type service: Optional[Service]

        :return: The full paths and the data.
        """

    @versionchanged(version="0.7.0", reason="The owner can be an Identity. The content can be sealed, with a key.")
    @abstractmethod
    def create(self, node: Node, path: str, owner: Union[Identity, str],
               content: Union[str, Sealed, Tuple[StoredCredential, ...]], size: int,
               service: Optional[Service] = None, description: str = "",
               access: Optional[Mapping[Union[Identity, Group], Iterable[DataAccess]]] = None,
               properties: Optional[Dict[str, Any]] = None, key: Optional[str] = None, *,
               context: Optional[Context]) -> Data:
        """
        Creates data at a full path. All its timestamps are set to the current time. Under a context, the owner is the
        context's identity, unless the context holds DATA_WRITE_ANY, as only root gives files to others; an anonymous
        context can't create data.

        :param node: The node.
        :type node: Node

        :param path: The full path.
        :type path: str

        :param owner: The owner: an identity, or a name in the node's scope, where it is created if it doesn't exist.
        :type owner: Union[Identity, str]

        :param content: The content, a string standing for the actual bytes, or what :func:`read` gave: a sealed value,
            or entries of stored credentials, which are written as they are. Obtainable later only by :func:`read`.
        :type content: Union[str, Sealed, Tuple[StoredCredential, ...]]

        :param size: The size of the content, in bytes.
        :type size: int

        :param service: A service on the node.
        :type service: Optional[Service]

        :param description: What the data is.
        :type description: str

        :param access: The access list: identities and groups, e.g., Everyone, and their rights.
        :type access: Optional[Mapping[Union[Identity, Group], Iterable[DataAccess]]]

        :param properties: Free properties of the data.
        :type properties: Optional[Dict[str, Any]]

        :param key: The content of a key to seal the content with.
        :type key: Optional[str]

        :param context: The context the data is created under, e.g., the first context of an actor's request (see
            :func:`ContextConfiguration.get_contexts`). None for the environment itself, which may create anything.
        :type context: Optional[Context]

        :return: The data. Raises FileExistsError if there is data at the path, FileNotFoundError if no mount covers
            the path, and PermissionError if the mount is read-only or the context may not create the data.
        """

    @versionchanged(version="0.7.0", reason="The content can be sealed, with a key.")
    @abstractmethod
    def write(self, node: Node, path: str, content: Union[str, Sealed, Tuple[StoredCredential, ...]], size: int,
              service: Optional[Service] = None, key: Optional[str] = None, *, context: Optional[Context]) -> Data:
        """
        Changes the content of data. Its modification and change times are set to the current time.

        :param node: The node.
        :type node: Node

        :param path: The full path.
        :type path: str

        :param content: The new content, a string standing for the actual bytes, or what :func:`read` gave: a sealed
            value, e.g., a copied ciphertext, or entries of stored credentials, which are written as they are.
        :type content: Union[str, Sealed, Tuple[StoredCredential, ...]]

        :param size: The new size, in bytes.
        :type size: int

        :param service: A service on the node.
        :type service: Optional[Service]

        :param key: The content of a key to seal the content with.
        :type key: Optional[str]

        :param context: The context the data is accessed under, e.g., the first context of an actor's request (see
            :func:`ContextConfiguration.get_contexts`), which must have the right to it (see :func:`check_access`).
            None for the environment itself, which may access anything.
        :type context: Optional[Context]

        :return: The data. Raises FileNotFoundError if there is none at the path, and PermissionError if the mount is
            read-only or the context may not write it.
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def encrypt(self, node: Node, path: str, key: str, service: Optional[Service] = None, *,
                context: Optional[Context]) -> Data:
        """
        Seals data in place with a key, e.g., as ransomware does: the data stay the same, with their owner and access
        list, and their content is sealed, also if it already was. Their modification and change times are set to the
        current time.

        :param node: The node.
        :type node: Node

        :param path: The full path.
        :type path: str

        :param key: The content of the key.
        :type key: str

        :param service: A service on the node.
        :type service: Optional[Service]

        :param context: The context the data is accessed under, which must have the right to write it (see
            :func:`check_access`). None for the environment itself, which may access anything.
        :type context: Optional[Context]

        :return: The data. Raises FileNotFoundError if there is none at the path, and PermissionError if the mount is
            read-only or the context may not write it.
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def decrypt(self, node: Node, path: str, key: Optional[str] = None, service: Optional[Service] = None, *,
                context: Optional[Context]) -> Data:
        """
        Opens the outermost seal of data in place, the reverse of :func:`encrypt`, with the key, or under a context
        whose identity holds the key. Their modification and change times are set to the current time.

        :param node: The node.
        :type node: Node

        :param path: The full path.
        :type path: str

        :param key: The content of the key. Not needed if the context's identity holds it.
        :type key: Optional[str]

        :param service: A service on the node.
        :type service: Optional[Service]

        :param context: The context the data is accessed under, which must have the right to write it (see
            :func:`check_access`). None for the environment itself, which may access anything, but holds no keys.
        :type context: Optional[Context]

        :return: The data. Raises FileNotFoundError if there is none at the path, PermissionError if the mount is
            read-only or the context may not write it, and InvalidKeyError if the data aren't sealed with a key that
            the key given or the context's identity opens.
        """

    @abstractmethod
    def delete(self, node: Node, path: str, service: Optional[Service] = None, *, context: Optional[Context]) -> None:
        """
        Deletes data.

        :param node: The node.
        :type node: Node

        :param path: The full path.
        :type path: str

        :param service: A service on the node.
        :type service: Optional[Service]

        :param context: The context the data is accessed under, e.g., the first context of an actor's request (see
            :func:`ContextConfiguration.get_contexts`), which must have the right to it (see :func:`check_access`).
            None for the environment itself, which may access anything.
        :type context: Optional[Context]

        :return: None. Raises FileNotFoundError if there is no data at the path, and PermissionError if the mount is
            read-only or the context may not write the data.
        """

    @abstractmethod
    def set_times(self, data: Data, created: Optional[float] = None, modified: Optional[float] = None,
                  accessed: Optional[float] = None, *, context: Optional[Context]) -> None:
        """
        Sets timestamps of data, e.g., to model timestomping. The change time is always set to the current time, and it
        can't be set otherwise.

        :param data: The data.
        :type data: Data

        :param created: The creation time. Unchanged if not provided.
        :type created: Optional[float]

        :param modified: The modification time. Unchanged if not provided.
        :type modified: Optional[float]

        :param accessed: The access time. Unchanged if not provided.
        :type accessed: Optional[float]

        :param context: The context the data is accessed under, e.g., the first context of an actor's request (see
            :func:`ContextConfiguration.get_contexts`), which must have the right to write the data (see
            :func:`check_access`). None for the environment itself, which may access anything.
        :type context: Optional[Context]

        :return: None. Raises PermissionError if the context may not write the data.
        """

    @versionchanged(version="0.7.0", reason="Takes the context the data is accessed under, not a name and an access "
                                            "level.")
    @abstractmethod
    def check_access(self, data: Data, access: DataAccess, *, context: Optional[Context]) -> bool:
        """
        Checks whether data can be accessed under a context, e.g., the first context of a request (see
        :func:`ContextConfiguration.get_contexts`), without accessing it: the rule the operations on data apply. The
        owner can always read and write. The privileges DATA_READ_ANY and DATA_WRITE_ANY of
        :mod:`cyst.api.logic.privilege`, implied by ELEVATED, give the rights to any data; the privileges are the
        context's. Otherwise, the access list decides: an entry for the context's identity, or for a group it is a
        member of, Everyone included. An anonymous context is a member of Everyone only if its scope allows anonymous
        access.

        :param data: The data.
        :type data: Data

        :param access: The right.
        :type access: DataAccess

        :param context: The context. A context that isn't ACTIVE, e.g., a pending one, gives no access at all. None for
            the environment itself, which may access anything.
        :type context: Optional[Context]

        :return: Whether the access is allowed.
        """

    @abstractmethod
    def properties(self, data: Data) -> Dict[str, Any]:
        """
        Gets access to the free properties of data, under namespaced keys, i.e., what behavioral models keep with it.
        They are not a part of the Data interface, because they are not for agents. This can be used both to get and
        set the properties.

        :param data: The data.
        :type data: Data

        :return: The properties of the data.
        """


@versionadded(version="0.7.0")
class IdentityConfiguration(ABC):
    """
    Identity configuration enables behavioral models to work with scopes, identities and groups: to create scopes and
    set the trust between them, to create, find, rename, disable and delete identities, to manage groups and their
    members, and to set and evaluate privileges.

    Every node has its own scope, the scope of its local accounts. A passive service has its own scope only if it keeps
    its own users. Shared scopes, domains and sites, are created explicitly. An identity can be used in its own scope
    and in the scopes that trust it; trust is not transitive.

    The identities of a scope are those the environment knows of: the configured ones and the ones created since. A
    platform backed by real systems may know of fewer than exist there.

    Changes of identities, groups, privileges, and scopes, and of credentials and inboxes (see
    :class:`AccessConfiguration`), take the context they are made under, e.g., the context of the request an actor
    makes them with, as a real system refuses useradd to an ordinary user. With no context, the environment itself
    makes the change, e.g., when a scenario is set up, and nothing is checked. A context must be ACTIVE, and in the
    scope of the change, i.e., of the identity, group, or credential changed, or the scope changed or added to:

    - the scope's own settings, i.e., its trust, identity grants, and anonymous access, need ELEVATED;
    - the rest needs the privilege IDENTITY_MANAGE of :mod:`cyst.api.logic.privilege`, which ELEVATED implies, e.g., of
      an account operator;
    - nobody reaches above themselves: identities and groups with privileges the context's don't cover can't be
      changed, nor can privileges be given that the context's don't cover;
    - anyone may manage their own credentials and inboxes, except enabling and disabling credentials.

    The context's privileges count in its own scope. In another scope, e.g., a domain, those of its identity there
    count, unless the context holds fewer than its identity, e.g., a restricted token.
    """

    @abstractmethod
    def create_scope(self, type: ScopeType, name: str, id: str = "") -> Scope:
        """
        Creates a shared scope, a domain or a site. The scopes of nodes and services are created with them.

        :param type: The kind of the scope, DOMAIN or SITE.
        :type type: ScopeType

        :param name: The name of the scope, as it is visible, e.g., a domain's name.
        :type name: str

        :param id: The ID of the scope. Generated if not provided.
        :type id: str

        :return: The scope. Raises ValueError for a NODE, SERVICE or WORLD type.
        """

    @abstractmethod
    def get_scope(self, node: Node, service: Optional[Service] = None) -> Optional[Scope]:
        """
        Gets the own scope of a node, or of a passive service on it.

        :param node: The node.
        :type node: Node

        :param service: A passive service on the node. If provided, its own scope is returned instead of the node's.
        :type service: Optional[Service]

        :return: The scope, or None if the service keeps no users of its own.
        """

    @abstractmethod
    def add_trust(self, scope: Scope, trusted: Scope, *, context: Optional[Context]) -> None:
        """
        Makes a scope accept the identities of another scope, e.g., a node joining a domain.

        :param scope: The scope that trusts.
        :type scope: Scope

        :param trusted: The scope whose identities are accepted.
        :type trusted: Scope

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            the class's description). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: None. Raises PermissionError if the context isn't allowed to make the change.
        """

    @abstractmethod
    def remove_trust(self, scope: Scope, trusted: Scope, *, context: Optional[Context]) -> None:
        """
        Makes a scope stop accepting the identities of another scope.

        :param scope: The scope that trusts.
        :type scope: Scope

        :param trusted: The scope whose identities are no longer accepted.
        :type trusted: Scope

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            the class's description). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: None. Raises PermissionError if the context isn't allowed to make the change.
        """

    @abstractmethod
    def trusts(self, scope: Scope) -> List[Scope]:
        """
        Gets the scopes whose identities a scope accepts.

        :param scope: The scope.
        :type scope: Scope

        :return: The trusted scopes, not including the scope itself.
        """

    @abstractmethod
    def create_identity(self, scope: Scope, name: str, identifier: str = "", enabled: bool = True, *,
                        context: Optional[Context]) -> Identity:
        """
        Creates an identity in a scope.

        :param scope: The scope.
        :type scope: Scope

        :param name: The name of the identity, unique among the scope's identities.
        :type name: str

        :param identifier: The identifier of the identity, unique among the scope's identities. If not provided, the
            scope assigns one it has never assigned before. An identifier of a deleted identity can be given, e.g., to
            model the reuse of a UID: what refers to the deleted identity then refers to the new one.
        :type identifier: str

        :param enabled: Whether the identity can be used.
        :type enabled: bool

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            the class's description). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: The identity. Raises ValueError if the scope already has an identity of the name or the identifier.
            Raises PermissionError if the context isn't allowed to make the change.
        """

    @abstractmethod
    def get_identity(self, scope: Scope, name: str) -> Optional[Identity]:
        """
        Finds an identity of a scope by its name.

        :param scope: The scope.
        :type scope: Scope

        :param name: The name of the identity.
        :type name: str

        :return: The identity, or None if the scope has none of the name.
        """

    @abstractmethod
    def get_identity_by_identifier(self, scope: Scope, identifier: str) -> Optional[Identity]:
        """
        Finds an identity of a scope by its identifier.

        :param scope: The scope.
        :type scope: Scope

        :param identifier: The identifier of the identity.
        :type identifier: str

        :return: The identity, or None if the scope has none of the identifier.
        """

    @abstractmethod
    def identities(self, scope: Scope) -> List[Identity]:
        """
        Gets the identities of a scope that the environment knows of. Deleted identities are not among them.

        :param scope: The scope.
        :type scope: Scope

        :return: The identities.
        """

    @abstractmethod
    def rename_identity(self, identity: Identity, name: str, *, context: Optional[Context]) -> None:
        """
        Renames an identity. It stays the same identity, with the same identifier, so what refers to it is unaffected.

        :param identity: The identity.
        :type identity: Identity

        :param name: The new name, unique among the scope's identities.
        :type name: str

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            the class's description). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: None. Raises ValueError if the scope already has an identity of the name, or if the identity is
            deleted. Raises PermissionError if the context isn't allowed to make the change.
        """

    @abstractmethod
    def delete_identity(self, identity: Identity, *, context: Optional[Context]) -> None:
        """
        Deletes an identity from its scope. What refers to it, e.g., data it owns, keeps referring to it, as files keep
        the UID of a deleted user; the identity no longer has a name.

        :param identity: The identity.
        :type identity: Identity

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            the class's description). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: None. Raises PermissionError if the context isn't allowed to make the change.
        """

    @abstractmethod
    def set_enabled(self, identity: Identity, enabled: bool, *, context: Optional[Context]) -> None:
        """
        Enables or disables an identity. A disabled identity exists, but no one can start acting as it.

        :param identity: The identity.
        :type identity: Identity

        :param enabled: Whether the identity can be used.
        :type enabled: bool

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            the class's description). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: None. Raises ValueError if the identity is deleted. Raises PermissionError if the context isn't allowed
            to make the change.
        """

    @abstractmethod
    def state(self, identity: Identity) -> IdentityState:
        """
        Gets the state of an identity: enabled, disabled, or deleted.

        :param identity: The identity.
        :type identity: Identity

        :return: The state.
        """

    @abstractmethod
    def is_valid_in(self, identity: Identity, scope: Scope) -> bool:
        """
        Checks whether an identity can be used in a scope: whether it is the identity's own scope, or a scope that
        trusts it. Whether the identity is enabled is not considered.

        :param identity: The identity.
        :type identity: Identity

        :param scope: The scope.
        :type scope: Scope

        :return: Whether the identity can be used in the scope.
        """


    @abstractmethod
    def set_anonymous_access(self, scope: Scope, allowed: bool, *, context: Optional[Context]) -> None:
        """
        Sets whether anonymous callers, i.e., those who presented no identity, count as members of Everyone in a scope,
        e.g., Windows' "Everyone includes Anonymous" or null sessions. It is not allowed unless set.

        :param scope: The scope.
        :type scope: Scope

        :param allowed: Whether anonymous callers are members of Everyone.
        :type allowed: bool

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            the class's description). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: None. Raises PermissionError if the context isn't allowed to make the change.
        """

    @abstractmethod
    def anonymous_access(self, scope: Scope) -> bool:
        """
        Checks whether anonymous callers count as members of Everyone in a scope.

        :param scope: The scope.
        :type scope: Scope

        :return: Whether anonymous access is allowed.
        """

    @abstractmethod
    def add_identity_grant(self, scope: Scope, grant: IdentityGrant, *, context: Optional[Context]) -> None:
        """
        Adds an identity grant to a scope: who may assume which identity there, and with whose proof, e.g., a line of
        sudoers. A node's scope starts with a default grant, unless configured otherwise: anyone may assume any of its
        identities with that identity's proof, as su allows. It can be removed like any other.

        :param scope: The scope.
        :type scope: Scope

        :param grant: The grant. Its subject must be of the scope or of a scope it trusts, and its target of the scope.
        :type grant: IdentityGrant

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            the class's description). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: None. Raises ValueError if the subject or the target can't be used in the scope. Raises PermissionError
            if the context isn't allowed to make the change.
        """

    @abstractmethod
    def remove_identity_grant(self, scope: Scope, grant: IdentityGrant, *, context: Optional[Context]) -> None:
        """
        Removes an identity grant from a scope.

        :param scope: The scope.
        :type scope: Scope

        :param grant: The grant.
        :type grant: IdentityGrant

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            the class's description). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: None. Raises PermissionError if the context isn't allowed to make the change.
        """

    @abstractmethod
    def identity_grants(self, scope: Scope) -> List[IdentityGrant]:
        """
        Gets the identity grants of a scope.

        :param scope: The scope.
        :type scope: Scope

        :return: The grants.
        """

    # ------------------------------------------------------------------------------------------------------------------
    # Groups
    @property
    @abstractmethod
    def everyone(self) -> Group:
        """
        The well-known group Everyone: any established identity, including a guest. The identity Anonymous is its
        member only in a scope that allows anonymous access. It is the same group in every scope.

        :return: The group.
        """

    @property
    @abstractmethod
    def anonymous(self) -> Identity:
        """
        The well-known identity Anonymous: the identity of the contexts of requests that carry none (see
        :class:`cyst.api.logic.context.ContextKind`). It is a member of Everyone only in a scope that allows anonymous
        access, holds no privileges, and can't be changed. It is the same identity in every scope.

        :return: The identity.
        """

    @abstractmethod
    def create_group(self, scope: Scope, name: str, identifier: str = "", *, context: Optional[Context]) -> Group:
        """
        Creates a group in a scope.

        :param scope: The scope.
        :type scope: Scope

        :param name: The name of the group, unique among the scope's groups.
        :type name: str

        :param identifier: The identifier of the group, unique among the scope's groups. If not provided, the scope
            assigns one it has never assigned to a group before.
        :type identifier: str

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            the class's description). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: The group. Raises ValueError if the scope already has a group of the name or the identifier. Raises
            PermissionError if the context isn't allowed to make the change.
        """

    @abstractmethod
    def get_group(self, scope: Scope, name: str) -> Optional[Group]:
        """
        Finds a group of a scope by its name.

        :param scope: The scope.
        :type scope: Scope

        :param name: The name of the group.
        :type name: str

        :return: The group, or None if the scope has none of the name.
        """

    @abstractmethod
    def get_group_by_identifier(self, scope: Scope, identifier: str) -> Optional[Group]:
        """
        Finds a group of a scope by its identifier.

        :param scope: The scope.
        :type scope: Scope

        :param identifier: The identifier of the group.
        :type identifier: str

        :return: The group, or None if the scope has none of the identifier.
        """

    @abstractmethod
    def groups(self, scope: Scope) -> List[Group]:
        """
        Gets the groups of a scope. Deleted groups are not among them.

        :param scope: The scope.
        :type scope: Scope

        :return: The groups.
        """

    @abstractmethod
    def rename_group(self, group: Group, name: str, *, context: Optional[Context]) -> None:
        """
        Renames a group. It stays the same group, with the same identifier and members.

        :param group: The group.
        :type group: Group

        :param name: The new name, unique among the scope's groups.
        :type name: str

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            the class's description). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: None. Raises ValueError if the scope already has a group of the name, if the group is deleted, or if it
            is a well-known group. Raises PermissionError if the context isn't allowed to make the change.
        """

    @abstractmethod
    def delete_group(self, group: Group, *, context: Optional[Context]) -> None:
        """
        Deletes a group. What refers to it, e.g., an access list, keeps its identifier, which no longer has a name, and
        it has no members.

        :param group: The group.
        :type group: Group

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            the class's description). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: None. Raises ValueError for a well-known group. Raises PermissionError if the context isn't allowed to
            make the change.
        """

    @abstractmethod
    def add_member(self, group: Group, member: Union[Identity, Group], *, context: Optional[Context]) -> None:
        """
        Adds a member to a group: an identity or a group of the group's scope, or of a scope the group's scope trusts.

        :param group: The group.
        :type group: Group

        :param member: The identity or group to add.
        :type member: Union[Identity, Group]

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            the class's description). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: None. Raises ValueError if the member's scope isn't trusted by the group's, if the group or the member
            is deleted, or if the group is a well-known group, whose membership is computed. Raises PermissionError if
            the context isn't allowed to make the change.
        """

    @abstractmethod
    def remove_member(self, group: Group, member: Union[Identity, Group], *, context: Optional[Context]) -> None:
        """
        Removes a member from a group.

        :param group: The group.
        :type group: Group

        :param member: The identity or group to remove.
        :type member: Union[Identity, Group]

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            the class's description). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: None. Raises ValueError for a well-known group. Raises PermissionError if the context isn't allowed to
            make the change.
        """

    @abstractmethod
    def members(self, group: Group) -> List[Union[Identity, Group]]:
        """
        Gets the direct members of a group.

        :param group: The group.
        :type group: Group

        :return: The identities and groups that are its members; none for a well-known group, whose membership is
            computed.
        """

    @abstractmethod
    def is_member(self, member: Union[Identity, Group], group: Group) -> bool:
        """
        Checks whether an identity or a group is a member of a group, directly or through other groups.

        :param member: The identity or group.
        :type member: Union[Identity, Group]

        :param group: The group.
        :type group: Group

        :return: Whether it is a member.
        """

    # ------------------------------------------------------------------------------------------------------------------
    # Privileges
    @abstractmethod
    def set_privileges(self, holder: Union[Identity, Group], privileges: Privileges, *,
                       context: Optional[Context]) -> None:
        """
        Sets the privileges an identity or a group holds in its scope. An identity holds LIMITED unless set otherwise,
        a group NONE.

        :param holder: The identity or group.
        :type holder: Union[Identity, Group]

        :param privileges: The privileges.
        :type privileges: Privileges

        :param context: The context the change is made under, e.g., an actor's, which must be allowed to make it (see
            the class's description). None for the environment itself, e.g., setting up a scenario.
        :type context: Optional[Context]

        :return: None. Raises ValueError if the privileges grant names with another level than LIMITED, or exclude names
            with another level than ELEVATED. Raises PermissionError if the context isn't allowed to make the change.
        """

    @abstractmethod
    def held_privileges(self, holder: Union[Identity, Group]) -> Privileges:
        """
        Gets the privileges an identity or a group holds itself in its scope, without those of the groups it is in.

        :param holder: The identity or group.
        :type holder: Union[Identity, Group]

        :return: The privileges.
        """

    @abstractmethod
    def privileges(self, identity: Identity, scope: Scope) -> Privileges:
        """
        Gets the privileges an identity has in a scope: those of the groups of the scope it is a member of, and, in
        its own scope, those it holds itself. In a scope that trusts its scope, it has at most LIMITED of its own, as an
        ordinary user, unless groups give it more. In a scope where it can't be used, it has NONE.

        :param identity: The identity.
        :type identity: Identity

        :param scope: The scope.
        :type scope: Scope

        :return: The privileges, combined into one value.
        """

    @abstractmethod
    def has_privilege(self, identity: Identity, scope: Scope, privilege: Union[AccessLevel, str]) -> bool:
        """
        Checks whether an identity has a privilege in a scope: a level, or a finer privilege by its name. A check asks
        for the most specific privilege it cares about; ELEVATED is had only as the whole top.

        :param identity: The identity.
        :type identity: Identity

        :param scope: The scope.
        :type scope: Scope

        :param privilege: The privilege.
        :type privilege: Union[AccessLevel, str]

        :return: Whether the identity has the privilege.
        """

@versionadded(version="0.7.0")
class ContextConfiguration(ABC):
    """
    Context configuration enables behavioral models to work with contexts: to find the contexts something acts under,
    and to change contexts by a fixed set of operations, which have counterparts on real systems. Contexts are
    read-only otherwise (see :class:`cyst.api.logic.context.Context`).

    Every service has its own context, the identity it is owned by, with the owner's privileges in the node's scope,
    capped by the service's access level. A context can be bound at the end of a session: inherited from a service that
    was taken over, or established by a login whose access scheme issues channels. A login whose scheme issues tokens
    establishes a context referenced by a token instead, which requests carry. Closing a session ends the context bound
    at its end.
    """

    @abstractmethod
    def get_contexts(self, holder: Union[Request, Service, Session]) -> List[Context]:
        """
        Finds the contexts of a request, a service, or a session.

        - A service: its own context, the context it runs as.
        - A session: the context bound at its end, if any.
        - A request, as it arrived at its destination: first the context it is performed under, then the contexts of
          the tokens it carries that are valid where it arrived. A request that came through a session ending on the
          node is performed under the context bound at the session's end, if any. Otherwise, a request from a service
          on the same node is performed under that service's own context. Otherwise, nothing in its addressing
          carries an identity, and it is performed under an anonymous context (see
          :class:`cyst.api.logic.context.ContextKind`), which comes after the tokens' contexts. A behavioral model picks
          what its action concerns by the kind of the context, e.g., a file system the first context, a web
          application the context of its session cookie.

        Contexts that have ended are left out. Pending contexts are included, so that a model can advance them (see
        :func:`advance`); nothing can be acted under them, and the operations on behalf of actors, e.g.,
        :func:`DataConfiguration.check_access`, refuse them.

        :param holder: The request, the service, or the session.
        :type holder: Union[Request, Service, Session]

        :return: The contexts. For a request at its destination, there is always at least one.
        """

    @abstractmethod
    def inherit(self, session: Session, service: Service) -> Context:
        """
        Binds the own context of a service at the end of a session, e.g., when an exploit takes the service over and
        gives a shell. The service must be the one at the session's end.

        :param session: The session.
        :type session: Session

        :param service: The service taken over.
        :type service: Service

        :return: The bound context. Raises ValueError if the session doesn't end at the service, or if a context is
            already bound at its end.
        """

    @abstractmethod
    def establish(self, at: Union[Session, Service], identity: str,
                  proofs: List[Union[str, Sealed]]) -> Optional[Context]:
        """
        Authenticates against a service through those of its access schemes that issue the kind of context asked
        for, and establishes the context of the authenticated identity, with its privileges in the scope of the
        service's node. The proofs are given one for each factor of a scheme, in order, as in a login form with a
        password and a one-time code; each must equal the content of a credential of the identity registered with its
        factor. A disabled or deleted identity, or a disabled credential, can't authenticate.

        - At a session: through schemes issuing channels, at the service at the session's end, e.g., an SSH login.
          The context is bound at the session's end.
        - At a service: through schemes issuing tokens, e.g., a web login. The context is referenced by a new token
          (see :func:`get_token`), valid at every service whose scheme's last factor is the provider that verified it.

        With fewer proofs than a scheme has factors, the login is the start of an exchange: if the proofs pass the
        scheme's first factors, the context is PENDING, bound at the session's end or referenced by a token issued for
        the next step, and waits for the proofs of the next factor (see :func:`advance` and :func:`get_challenge`).

        :param at: The session, or the service.
        :type at: Union[Session, Service]

        :param identity: The name of the identity, as an actor gives it.
        :type identity: str

        :param proofs: The proofs, one for each factor of an access scheme of the service. A proof is a string, or a
            hash read from stored credentials, which only KNOWN_HASHED providers accept.
        :type proofs: List[Union[str, Sealed]]

        :return: The established context, ACTIVE, or PENDING if a scheme's first factors accept the proofs and more
            factors follow; None if no scheme accepts them. Raises ValueError if a context is already bound at the
            session's end.
        """

    @abstractmethod
    def advance(self, context: Context, proofs: List[Union[str, Sealed]]) -> Context:
        """
        Continues the establishment of a pending context with the proofs of its next factors, in order. The context
        becomes ACTIVE when the last factor of a scheme accepts its proof, stays PENDING if more factors follow, and
        ENDS on a wrong proof. A proof of a DELIVERED factor is the one-time proof generated for this context, which
        the authority delivered as data when the factor was challenged.

        :param context: The pending context.
        :type context: Context

        :param proofs: The proofs, one for each of the next factors, as for :func:`establish`.
        :type proofs: List[Union[str, Sealed]]

        :return: The context, in its new state. Raises ValueError if it isn't PENDING.
        """

    @abstractmethod
    def get_challenge(self, context: Context) -> Optional[AuthenticationTarget]:
        """
        Gets what a pending context waits for: the next factor, as an authentication target, to answer a login with
        (SERVICE|FAILURE|AUTHENTICATION_NEXT).

        :param context: The context.
        :type context: Context

        :return: The next factor, or None for a context that isn't pending.
        """

    @abstractmethod
    def get_token(self, context: Context) -> Optional[str]:
        """
        Gets the token referencing a context, to issue it in a response: of an active context, or of a pending one,
        which the next step of its login carries.

        :param context: The context.
        :type context: Context

        :return: The token's content, a string, or None for a context that isn't referenced by a token.
        """

    @abstractmethod
    def assume(self, context: Context, identity: str, proofs: List[Union[str, Sealed]]) -> Optional[Context]:
        """
        Assumes another identity of the context's scope at the end of its session, e.g., su or sudo in a shell. It is
        allowed by an identity grant of the scope whose subject is the context's identity or one of its groups, whose
        target is the identity assumed or any, and whose proof is given: of the identity assumed (TARGET, as su asks
        for), of the context's identity (SUBJECT, as sudo asks for), or none. A node's scope has a default grant, unless
        configured otherwise: anyone with the assumed identity's proof. The new context has the assumed identity's
        privileges in the scope, and replaces the context at the session's end; ending it returns to the one it
        replaced.

        :param context: The active context, bound at the end of a session.
        :type context: Context

        :param identity: The name of the identity to assume, in the context's scope.
        :type identity: str

        :param proofs: The proofs a grant requires: of the identity assumed, of the context's identity, or none. They
            are checked against the credentials' contents, so a hash isn't accepted.
        :type proofs: List[Union[str, Sealed]]

        :return: The new context, or None if assuming the identity isn't allowed. Raises ValueError for a context that
            isn't an active one bound at a session's end.
        """

    @abstractmethod
    def change_privileges(self, context: Context, privileges: Privileges) -> Context:
        """
        Changes the privileges of a context, e.g., elevating an administrator's restricted context, as UAC does, or
        dropping capabilities. They can't exceed what the context's identity has in its scope; restricting is always
        possible. When elevating is allowed, e.g., after consent, is up to the behavioral model.

        :param context: The active context.
        :type context: Context

        :param privileges: The new privileges.
        :type privileges: Privileges

        :return: The context, with the new privileges. Raises ValueError if they exceed the identity's, or for a context
            that isn't active.
        """

    @abstractmethod
    def derive(self, context: Context, session: Session) -> Context:
        """
        Binds a child of a context at the end of a session that ends where the context lives, e.g., a shell spawning
        another shell that the actor reaches through a new session, or a process passing its credentials on to one it
        starts. The child has the context's identity and privileges, and lives on its own: ending one doesn't end the
        other.

        :param context: The active context.
        :type context: Context

        :param session: The session, ending on the context's node.
        :type session: Session

        :return: The child. Raises ValueError if the session doesn't end on the context's node, if a context is
            already bound at its end, or for a context that isn't active or is anonymous.
        """

    @abstractmethod
    def end(self, context: Context) -> None:
        """
        Ends a context, e.g., a logout, a killed process, or a revoked token. A session's context ends with the session,
        too. Ending a context that assuming an identity put at a session's end returns to the context it replaced, as
        exiting su does. The own context of a service can't be ended this way.

        :param context: The context.
        :type context: Context

        :return: None. Raises ValueError for the own context of a service.
        """

# ----------------------------------------------------------------------------------------------------------------------
# Runtime configuration of the environment. Can be filled from different sources
@versionchanged(version="0.7.0", reason="max_action_count counts the actions of all actors together. Added "
                                        "max_real_time, max_action_count_per_actor, per_actor_limit_exceeded_ends_run, "
                                        "cleanup_timeout, and install_signal_handlers.")
@dataclass
class RuntimeConfiguration:
    """
    Runtime configuration represents parametrization of running core instances. This configuration can come from
    multiple sources, e.g., environment variables, files, or command line parameters.

    Execution limits end the run with the LIMIT_EXCEEDED state, and the name of the limit's field in the run's details.
    A limit of 0 means no limit. A limit for each actor (an active service that sends requests) either ends the run, or
    only stops the actor, see per_actor_limit_exceeded_ends_run.

    :param data_backend: Specification of the backend for the data store. CYST by default provides two data store
        backends - 'memory' and 'sqlite'.
    :type data_backend: str

    :param data_backend_params: Parametrization of the data backend. Once something else than parameter-less memory
        backend works, it will be documented here.
    :type data_backend_params: Dict[str, str]

    :param data_batch_storage: If set to true, data to be stored in the backend are first stored into the memory
        and only then transferred to the chosen backend.
    :type data_batch_storage: bool

    :param run_id: The current run id, regardless of it was autogenerated, or provided by a user.
    :type run_id: str

    :param run_id_log_suffix: If set to true, run_id will be a part of log file names.
    :type run_id_log_suffix: bool

    :param config_id: An identifier of a configuration for the current run, if the configuration is retrieved from a
        database.
    :type config_id: str

    :param config_filename: A path to a file where a configuration for the current run is present.
    :type config_filename: str

    :param max_running_time: An upper limit on the platform's time of a run, in seconds. The platform's time doesn't
        move past the limit: what is due at the limit is still processed, then the run ends.
    :type max_running_time: float

    :param max_real_time: An upper limit on the real time spent in run(), in seconds, pauses excluded. When it passes,
        the run ends; actions in flight are not refused, but the run doesn't wait for them.
    :type max_real_time: float

    :param max_action_count: An upper limit on the number of actions of all actors together. Only top-level actions
        are counted: a composite action counts once, the actions within it don't. Exactly this many actions take
        effect; the request that would exceed the limit is refused, and the run ends.
    :type max_action_count: int

    :param max_action_count_per_actor: An upper limit on the number of actions of each actor, counted as for
        max_action_count. Exactly this many actions of an actor take effect; its request that would exceed the limit
        is refused.
    :type max_action_count_per_actor: int

    :param per_actor_limit_exceeded_ends_run: What happens when an actor exceeds a limit for each actor. If true, the
        run ends. If false, only the actor stops: when it reaches the limit, it gets a signal with the state
        LIMIT_EXCEEDED and the name of the limit in effect_parameters["limit"], and each of its later requests fails
        with SYSTEM/FAILURE and ACTION_LIMIT_EXCEEDED. The run goes on.
    :type per_actor_limit_exceeded_ends_run: bool

    :param cleanup_timeout: How long, in seconds, a release of the run's external resources may wait for them (see
        EnvironmentControl.cleanup()). It must be finite and positive.
    :type cleanup_timeout: float

    :param install_signal_handlers: Whether the environment installs its own handlers of SIGINT and SIGTERM when it is
        created. A signal they catch ends the run as TERMINATED. By default, signals are left to the application.
    :type install_signal_handlers: bool

    :param other_params: A dictionary of parameters that are not directly consumed by the environment but are passed to
        the other components, agents, etc.
    :type other_params: Dict[str, str]
    """
    data_backend: str = "memory"
    data_backend_params: Dict[str, str] = field(default_factory=lambda: {})
    data_batch_storage: bool = False
    run_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    run_id_log_suffix: bool = False
    config_id: str = ""
    config_filename: str = ""
    max_running_time: float = 0.0
    max_real_time: float = 0.0
    max_action_count: int = 0
    max_action_count_per_actor: int = 0
    per_actor_limit_exceeded_ends_run: bool = False
    cleanup_timeout: float = 60.0
    install_signal_handlers: bool = False
    other_params: Dict[str, str] = field(default_factory=lambda: {})
