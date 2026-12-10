import jsonpickle
import logging.config

from copy import deepcopy
from dataclasses import dataclass, field, fields, is_dataclass
from pathlib import Path
from types import UnionType
from typing import Dict, List, Set, Tuple, Union, Any, Callable, Optional, Type, Iterable, get_args, get_origin, get_type_hints
from uuid import uuid4

import netaddr

import cyst.core.environment.log
from cyst.api.configuration.infrastructure.log import LogType
from cyst.api.configuration.infrastructure.physical import PhysicalLocationConfig, PhysicalConnectionConfig, \
    PhysicalAccessConfig
from cyst.api.environment.configuration import GeneralConfiguration, ObjectType, ConfigurationObjectType
from cyst.api.environment.environment import Environment
from cyst.api.configuration.configuration import ConfigItem, ConfigParametrization, ConfigParameterSingle, \
    ConfigParameterGroup, ConfigParameterGroupType, ConfigParameter, ConfigParameterValueType
from cyst.api.configuration.host.deployment import DeploymentHookConfiguration, DeploymentHookRunConfig
from cyst.api.configuration.host.service import ActiveServiceConfig, PassiveServiceConfig
from cyst.api.configuration.infrastructure.infrastructure import InfrastructureConfig
from cyst.api.configuration.infrastructure.log import LogConfig, LogSource, log_defaults
from cyst.api.configuration.logic.access import AuthorizationConfig, AuthenticationProviderConfig, AccessSchemeConfig, \
    AuthorizationDomainConfig, FederatedAuthorizationConfig, AuthenticationTokenConfig
from cyst.api.configuration.logic.data import DataConfig, VolumeConfig, MountConfig
from cyst.api.configuration.logic.metadata import MetadataConfig
from cyst.api.configuration.logic.exploit import VulnerableServiceConfig, ExploitParameterConfig, ExploitConfig
from cyst.api.configuration.network.elements import PortConfig, InterfaceConfig, ConnectionConfig, RouteConfig, SessionConfig
from cyst.api.configuration.network.firewall import FirewallChainConfig, FirewallConfig, FirewallPolicy, FirewallChainType
from cyst.api.configuration.network.network import NetworkConfig
from cyst.api.configuration.network.router import RouterConfig
from cyst.api.configuration.network.switch import SwitchConfig
from cyst.api.configuration.network.node import NodeConfig
from cyst.api.utils.counter import Counter


_reference_fields_cache: Dict[type, Dict[str, bool]] = {}


def _refers_to_config_item(hint: Any) -> bool:
    if isinstance(hint, type):
        return issubclass(hint, ConfigItem)
    return get_origin(hint) in (Union, UnionType) and any(_refers_to_config_item(arg) for arg in get_args(hint))


def _reference_fields(cls: type) -> Dict[str, bool]:
    """
    The fields of a configuration item that can hold references to other items: those typed as items, or as lists of
    them. Maps each to whether it is a list.
    """
    if cls not in _reference_fields_cache:
        result = {}
        for name, hint in get_type_hints(cls).items():
            if name in ("ref", "id", "name"):
                continue
            is_list = get_origin(hint) is list
            if is_list:
                hint = next(iter(get_args(hint)), Any)
            if _refers_to_config_item(hint):
                result[name] = is_list
        _reference_fields_cache[cls] = result
    return _reference_fields_cache[cls]


def _children(item: ConfigItem) -> Iterable[ConfigItem]:
    """The configuration items nested in an item."""
    for value in item.__dict__.values():
        if isinstance(value, ConfigItem):
            yield value
        elif isinstance(value, list):
            for x in value:
                if isinstance(x, ConfigItem):
                    yield x


class Configurator:
    def __init__(self, environment: Environment):
        self._env = environment
        self._refs: Dict[str, Any] = {}
        # Configuration items as they were before processing, to recognize their copies (see _process_cfg_item)
        self._originals: Dict[str, Any] = {}
        self._connections: List[ConnectionConfig] = []
        self._sessions: List[SessionConfig] = []
        self._nodes: List[NodeConfig] = []
        self._routers: List[RouterConfig] = []
        self._switches: List[SwitchConfig] = []
        self._active_services: List[ActiveServiceConfig] = []
        self._passive_services: List[PassiveServiceConfig] = []
        self._firewalls: List[FirewallConfig] = []
        self._interfaces: List[Union[InterfaceConfig, PortConfig]] = []
        self._authorizations: List[AuthorizationConfig] = []
        self._data: List[DataConfig] = []
        self._volumes: List[VolumeConfig] = []
        self._mounts: List[MountConfig] = []
        self._exploits: List[ExploitConfig] = []
        self._authentication_providers: List[AuthenticationProviderConfig] = []
        self._authentication_tokens: List[AuthenticationTokenConfig] = []
        self._access_schemes: List[AccessSchemeConfig] = []
        self._authorization_domains: List[AuthorizationDomainConfig] = []
        self._logs: List[LogConfig] = []
        self._physical_access_config: List[PhysicalAccessConfig] = []
        self._physical_location_config: List[PhysicalLocationConfig] = []
        self._physical_connection_config: List[PhysicalConnectionConfig] = []
        self._metadata: List[MetadataConfig] = []
        self._config_parametrization: ConfigParametrization | None = None
        self._deployment_run_config: Optional[DeploymentHookRunConfig] = None

    # ------------------------------------------------------------------------------------------------------------------
    # All these _process_XXX functions resolve nested members to their id. In the end of the preprocessing, there should
    # be only a flat configuration with ids and no nesting (see members above)
    # ------------------------------------------------------------------------------------------------------------------
    def _process_NetworkConfig(self, cfg: NetworkConfig) -> NetworkConfig:
        node_refs = []
        conn_refs = []

        for node in cfg.nodes:
            if isinstance(node, str):
                node_refs.append(node)
            else:
                node_refs.append(self._process_cfg_item(node))

        for conn in cfg.connections:
            if isinstance(conn, str):
                conn_refs.append(conn)
            else:
                conn_refs.append(self._process_cfg_item(conn))

        cfg.nodes = node_refs
        cfg.connections = conn_refs

        return cfg

    def _process_ConnectionConfig(self, cfg: ConnectionConfig) -> str:
        self._connections.append(cfg)
        self._refs[cfg.ref] = cfg
        return cfg.ref

    def _process_SessionConfig(self, cfg: SessionConfig) -> str:
        self._sessions.append(cfg)
        self._refs[cfg.ref] = cfg
        return cfg.ref

    def _process_RouterConfig(self, cfg: RouterConfig):
        interface_refs = []
        traffic_processor_refs = []

        for interface in cfg.interfaces:
            if isinstance(interface, str):
                interface_refs.append(interface)
            else:
                interface_refs.append(self._process_cfg_item(interface))

        for processor in cfg.traffic_processors:
            if isinstance(processor, str):
                traffic_processor_refs.append(processor)
            else:
                traffic_processor_refs.append(self._process_cfg_item(processor))

        for route in cfg.routing_table:
            self._process_RouteConfig(route)

        cfg.interfaces = interface_refs
        cfg.traffic_processors = traffic_processor_refs

        self._routers.append(cfg)
        self._refs[cfg.ref] = cfg
        return cfg.ref

    def _process_SwitchConfig(self, cfg: SwitchConfig) -> str:
        cfg.traffic_processors = [processor if isinstance(processor, str) else self._process_cfg_item(processor)
                                  for processor in cfg.traffic_processors]
        self._switches.append(cfg)
        self._refs[cfg.ref] = cfg
        return cfg.ref

    def _process_NodeConfig(self, cfg: NodeConfig) -> str:
        passive_service_refs = []
        active_service_refs = []
        traffic_processor_refs = []
        interface_refs = []

        for service in cfg.passive_services:
            if isinstance(service, str):
                passive_service_refs.append(service)
            else:
                passive_service_refs.append(self._process_cfg_item(service))

        for service in cfg.active_services:
            if isinstance(service, str):
                active_service_refs.append(service)
            else:
                active_service_refs.append(self._process_cfg_item(service))

        for processor in cfg.traffic_processors:
            if isinstance(processor, str):
                traffic_processor_refs.append(processor)
            else:
                traffic_processor_refs.append(self._process_cfg_item(processor))

        for interface in cfg.interfaces:
            if isinstance(interface, str):
                interface_refs.append(interface)
            else:
                interface_refs.append(self._process_cfg_item(interface))

        cfg.passive_services = passive_service_refs
        cfg.active_services = active_service_refs
        cfg.traffic_processors = traffic_processor_refs
        cfg.interfaces = interface_refs
        cfg.mounts = self._process_cfg_items(cfg.mounts)

        self._nodes.append(cfg)
        self._refs[cfg.ref] = cfg

        return cfg.ref

    def _process_PortConfig(self, cfg: PortConfig) -> str:
        self._refs[cfg.ref] = cfg
        self._interfaces.append(cfg)
        return cfg.ref

    def _process_InterfaceConfig(self, cfg: InterfaceConfig) -> str:
        self._refs[cfg.ref] = cfg
        self._interfaces.append(cfg)
        return cfg.ref

    def _process_ActiveServiceConfig(self, cfg: ActiveServiceConfig) -> str:
        self._refs[cfg.ref] = cfg
        self._active_services.append(cfg)
        if isinstance(cfg.deployment_hook, DeploymentHookConfiguration):
            cfg.deployment_hook = self._process_cfg_item(cfg.deployment_hook)
        if isinstance(cfg.wrapper, ActiveServiceConfig):
            cfg.wrapper = self._process_cfg_item(cfg.wrapper)
        return cfg.ref

    def _process_DeploymentHookConfiguration(self, cfg: DeploymentHookConfiguration) -> str:
        self._refs[cfg.ref] = cfg
        return cfg.ref

    def _process_DeploymentHookRunConfig(self, cfg: DeploymentHookRunConfig) -> str:
        self._refs[cfg.ref] = cfg
        self._deployment_run_config = cfg
        cfg.configurations = self._process_cfg_items(cfg.configurations)
        return cfg.ref

    def _process_FirewallConfig(self, cfg: FirewallConfig) -> str:
        self._refs[cfg.ref] = cfg
        for chain in cfg.chains:
            self._refs[chain.ref] = chain
        self._firewalls.append(cfg)
        return cfg.ref

    def _process_PassiveServiceConfig(self, cfg: PassiveServiceConfig) -> str:
        self._refs[cfg.ref] = cfg
        self._passive_services.append(cfg)

        public_data_refs = []
        private_data_refs = []
        public_auth_refs = []
        private_auth_refs = []

        for data in cfg.public_data:
            if isinstance(data, str):
                public_data_refs.append(data)
            else:
                public_data_refs.append(self._process_cfg_item(data))

        for data in cfg.private_data:
            if isinstance(data, str):
                private_data_refs.append(data)
            else:
                private_data_refs.append(self._process_cfg_item(data))

        for auth in cfg.public_authorizations:
            if isinstance(auth, str):
                public_auth_refs.append(auth)
            else:
                public_auth_refs.append(self._process_cfg_item(auth))

        for auth in cfg.private_authorizations:
            if isinstance(auth, str):
                private_auth_refs.append(auth)
            else:
                private_auth_refs.append(self._process_cfg_item(auth))

        cfg.public_data = public_data_refs
        cfg.private_data = private_data_refs
        cfg.public_authorizations = public_auth_refs
        cfg.private_authorizations = private_auth_refs

        auth_provider_refs = []
        for provider in cfg.authentication_providers:
            if isinstance(provider, str):
                auth_provider_refs.append(provider)
            else:
                auth_provider_refs.append(self._process_cfg_item(provider))
        cfg.authentication_providers = auth_provider_refs

        access_scheme_refs = []
        for scheme in cfg.access_schemes:
            if isinstance(scheme, str):
                access_scheme_refs.append(scheme)
            else:
                access_scheme_refs.append(self._process_cfg_item(scheme))
        cfg.access_schemes = access_scheme_refs

        cfg.mounts = self._process_cfg_items(cfg.mounts)

        return cfg.ref

    def _process_VolumeConfig(self, cfg: VolumeConfig) -> str:
        self._refs[cfg.ref] = cfg
        self._volumes.append(cfg)
        cfg.data = self._process_cfg_items(cfg.data)
        return cfg.ref

    def _process_MountConfig(self, cfg: MountConfig) -> str:
        self._refs[cfg.ref] = cfg
        self._mounts.append(cfg)
        if not isinstance(cfg.volume, str):
            cfg.volume = self._process_cfg_item(cfg.volume)
        return cfg.ref

    def _process_cfg_items(self, items: List[Any]) -> List[str]:
        return [item if isinstance(item, str) else self._process_cfg_item(item) for item in items]

    def _process_AuthorizationConfig(self, cfg: AuthorizationConfig) -> str:
        self._refs[cfg.ref] = cfg
        self._authorizations.append(cfg)
        return cfg.ref

    def _process_DataConfig(self, cfg: DataConfig) -> str:
        self._refs[cfg.ref] = cfg
        self._data.append(cfg)
        return cfg.ref

    def _process_ExploitConfig(self, cfg: ExploitConfig) -> str:
        self._refs[cfg.ref] = cfg
        self._exploits.append(cfg)
        return cfg.ref

    def _process_AuthenticationProviderConfig(self, cfg: AuthenticationProviderConfig) -> str:
        self._refs[cfg.ref] = cfg
        self._authentication_providers.append(cfg)
        return cfg.ref

    def _process_AuthenticationTokenConfig(self, cfg: AuthenticationTokenConfig) -> str:
        self._refs[cfg.ref] = cfg
        self._authentication_tokens.append(cfg)
        # The platform takes the providers as refs.
        cfg.providers = self._process_cfg_items(cfg.providers)
        return cfg.ref

    def _process_AccessSchemeConfig(self, cfg: AccessSchemeConfig) -> str:

        auth_provider_refs = []
        for provider in cfg.authentication_providers:
            if isinstance(provider, str):
                auth_provider_refs.append(provider)
            else:
                auth_provider_refs.append(self._process_cfg_item(provider))
        cfg.authentication_providers = auth_provider_refs

        if not isinstance(cfg.authorization_domain, str):
            cfg.authorization_domain = self._process_cfg_item(cfg.authorization_domain)

        self._refs[cfg.ref] = cfg
        self._access_schemes.append(cfg)
        return cfg.ref

    def _process_AuthorizationDomainConfig(self, cfg: AuthorizationDomainConfig) -> str:

        authorization_refs = []
        for auth in cfg.authorizations:
            if isinstance(auth, str):
                authorization_refs.append(auth)
            else:
                authorization_refs.append(self._process_cfg_item(auth))
        cfg.authorizations = authorization_refs

        self._refs[cfg.ref] = cfg
        self._authorization_domains.append(cfg)
        return cfg.ref

    def _process_FederatedAuthorizationConfig(self, cfg: FederatedAuthorizationConfig):

        # TODO : Ask how this is meant to be handled

        self._refs[cfg.ref] = cfg
        return cfg.ref

    def _process_RouteConfig(self, cfg: RouteConfig) -> str:

        self._refs[cfg.ref] = cfg
        return cfg.ref

    def _process_LogConfig(self, cfg: LogConfig) -> str:
        self._refs[cfg.ref] = cfg
        self._logs.append(cfg)
        return cfg.ref

    def _process_InfrastructureConfig(self, cfg: InfrastructureConfig) -> str:
        self._refs[cfg.ref] = cfg
        for log in cfg.log:
            self._process_LogConfig(log)
        return cfg.ref

    def _process_PhysicalAccessConfig(self, cfg: PhysicalAccessConfig) -> str:
        self._refs[cfg.ref] = cfg
        self._physical_access_config.append(cfg)
        return cfg.ref

    def _process_PhysicalLocationConfig(self, cfg: PhysicalLocationConfig) -> str:
        self._refs[cfg.ref] = cfg
        self._physical_location_config.append(cfg)
        for access in cfg.access:
            self._process_PhysicalAccessConfig(access)
        return cfg.ref

    def _process_PhysicalConnectionConfig(self, cfg: PhysicalConnectionConfig) -> str:
        self._refs[cfg.ref] = cfg
        self._physical_connection_config.append(cfg)
        return cfg.ref

    def _process_MetadataConfig(self, cfg: MetadataConfig) -> str:
        self._refs[cfg.ref] = cfg
        self._metadata.append(cfg)
        for extension in cfg.extensions:
            self._refs[extension.ref] = extension
        return cfg.ref

    def _process_ConfigParametrization(self, cfg: ConfigParametrization) -> str:
        self._refs[cfg.ref] = cfg
        self._config_parametrization = cfg
        return cfg.ref

    def _process_default(self, cfg):
        raise ValueError(f"Unknown config type provided: {type(cfg)}")

    def _process_cfg_item(self, cfg: Any) -> str:
        if hasattr(cfg, "ref") and cfg.ref in self._refs:
            # A configuration item referenced from several places may come as several equal copies, e.g., from a saved
            # configuration. Processing changes an item (nested items become references), so a copy is compared with
            # the item as it was before processing.
            if self._refs[cfg.ref] is not cfg and self._originals.get(cfg.ref, self._refs[cfg.ref]) != cfg:
                raise ValueError("Duplicate identifier for different configuration objects found: {}".format(cfg.ref))
            else:
                return cfg.ref
        else:
            if hasattr(cfg, "ref"):
                self._originals[cfg.ref] = deepcopy(cfg)
            fn: Callable[[ConfigItem], str] = getattr(self, "_process_" + type(cfg).__name__, self._process_default)
            return fn(cfg)

    # ------------------------------------------------------------------------------------------------------------------
    # Parametrization
    def parse_parameters(self, parametrization_config: ConfigParametrization, parameters: dict[str, Any]):
        """
        Parse parameters into the final form for easier parametrization and fill out the right type of value.
        """
        parsed_parameters = {}

        # Fill group parameters
        for parameter in parametrization_config.parameters:
            if isinstance(parameter, ConfigParameterGroup):
                for group_entry in parameter.options:
                    if group_entry.parameter_id in parameters[parameter.parameter_id]:
                        parsed_parameters[group_entry.parameter_id] = self.get_config_parameter_value(group_entry.value, parameter.value_type)
            elif isinstance(parameter, ConfigParameterSingle):
                parameter_value = parameters[parameter.parameter_id]
                parsed_parameters[parameter.parameter_id] = self.get_config_parameter_value(parameter_value,
                                                                                              parameter.value_type)

        return parsed_parameters


    def check_and_default_parameters(self, parametrization_config: ConfigParametrization, input_parameters: dict[str, Any] | None):
        """
        Check the correctness of group parameters and fill in the defaults if the parameters are missing.
        """
        # Initialize parameters as an empty dictionary if it is None
        if input_parameters is None:
            input_parameters = {}

        def validate_group_entries(group_param, frontend_value):
            if group_param.group_type == ConfigParameterGroupType.ONE:
                if len(frontend_value) != 1:
                    raise ValueError(f"Group '{group_param.parameter_id}' must have exactly one value")
            elif group_param.group_type == ConfigParameterGroupType.ANY:
                if len(frontend_value) < 1:
                    raise ValueError(f"Group '{group_param.parameter_id}' must have at least one value")


        for parameter in parametrization_config.parameters:
            if isinstance(parameter, ConfigParameterSingle):
                if parameter.parameter_id not in input_parameters:
                    input_parameters[parameter.parameter_id] = parameter.default
            elif isinstance(parameter, ConfigParameterGroup):
                if parameter.parameter_id not in input_parameters:
                    input_parameters[parameter.parameter_id] = parameter.default
                validate_group_entries(parameter, input_parameters[parameter.parameter_id])
        return input_parameters

    def get_config_parameter_value(self, value: str, value_type: ConfigParameterValueType) -> str | None:
        """
        Get the value of a configuration parameter based on its type.
        """
        match value_type:
            case ConfigParameterValueType.VALUE:
                return value
            case ConfigParameterValueType.REF:
                if value not in self._refs:
                    raise ValueError(f"Reference: '{value}' not found in configuration items")
                return value
            case ConfigParameterValueType.REF_COPY:
                try:
                    config_item_copy = self._refs[value]()
                    self._process_cfg_item(config_item_copy)
                    return config_item_copy.ref
                except KeyError:
                    raise ValueError(f"Reference: '{value}' not found in configuration items")

    def combine_config_items_with_parameters(self, parameters: dict[str, Any] | None, config_items: Iterable[ConfigItem]):
        """
        Fill in the correct parameter values in place of ConfigParameter instances in the configuration items.
        """
        # check the correctness of group parameters and fill in the defaults if the parameters are missing
        parameters = self.check_and_default_parameters(self._config_parametrization, parameters)

        # parse parameters into the final form for easier parametrization and fill out the right type of value.
        parsed_parameters = self.parse_parameters(self._config_parametrization, parameters)

        def set_config_parameters(obj):

            if isinstance(obj, ConfigParameter):
                # If it's a ConfigParameter, replace it with the value from parameters if available
                if (parameter_value := parsed_parameters.get(obj.id)) is not None:
                    return parameter_value
                else:
                    return obj
            elif isinstance(obj, dict):
                # Recursively handle dictionary items
                modified_dict = {key: set_config_parameters(value) for key, value in obj.items()}
                # Remove ConfigParameter instances from the dictionary
                return {k: v for k, v in modified_dict.items() if not isinstance(v, ConfigParameter)}
            elif isinstance(obj, list):
                # Recursively handle list elements
                modified_list = [set_config_parameters(item) for item in obj]
                # Remove ConfigParameter instances from the list
                return [item for item in modified_list if not isinstance(item, ConfigParameter)]
            elif is_dataclass(obj):
                # Handle dataclass objects by iterating through their fields
                for field in fields(obj):
                    new_value = set_config_parameters(getattr(obj, field.name))
                    if isinstance(new_value, ConfigParameter):
                        raise ValueError(f"Parameter id of '{new_value.id}' is missing in parametrization configuration")
                    setattr(obj, field.name, set_config_parameters(getattr(obj, field.name)))
            return obj

        # Apply the set_config_parameters function to each item in the configuration
        for item in config_items:
            set_config_parameters(item)
    # --------------------------------------------------------------------------------------------------------------

    def _index_interfaces(self, cfg: Union[NodeConfig, RouterConfig]) -> None:
        """Gives the interfaces of a node or a router that have no index the lowest free one, in their order."""
        interfaces = [self._refs[ref] for ref in cfg.interfaces]
        taken = {interface.index for interface in interfaces if interface.index != -1}
        free = 0
        for interface in interfaces:
            if interface.index == -1:
                while free in taken:
                    free += 1
                interface.index = free
                taken.add(free)

    def preprocess(self,
                   parameters: dict[str, Any],
                  *configs: Union[NetworkConfig, ConnectionConfig, RouterConfig, NodeConfig,
                                  InterfaceConfig, ActiveServiceConfig, PassiveServiceConfig,
                                  AuthorizationConfig, DataConfig, PhysicalAccessConfig, PhysicalLocationConfig,
                                  PhysicalConnectionConfig]) -> 'Configurator':

        # --------------------------------------------------------------------------------------------------------------
        # Process all provided items and do a complete id->cfg mapping
        if type(configs) == tuple and len(configs) == 1 and type(configs[0]) == list:
            configs = configs[0]
        # The configuration stays as it was given: processing (parameters, names, IDs, interfaces) works on a copy. One
        # copy of all the items, so that an item shared among others stays shared.
        configs = deepcopy(list(configs))
        if sum(1 for cfg in configs if isinstance(cfg, DeploymentHookRunConfig)) > 1:
            raise ValueError("A configuration can have at most one DeploymentHookRunConfig.")
        for cfg in configs:
            self._process_cfg_item(cfg)

        if self._config_parametrization:
            self.combine_config_items_with_parameters(parameters, self._refs.values())

        # Interfaces without an index get the next free one, so that ports are found by their index from now on
        for cfg in [*self._nodes, *self._routers]:
            self._index_interfaces(cfg)

        # Create interface configurations for connections with one -1 port id
        for connection_cfg in self._connections:
            # A switch's ports, and the interfaces of nodes linked to it, are the platform's
            if any(isinstance(self._refs[ref], SwitchConfig) for ref in (connection_cfg.src_ref, connection_cfg.dst_ref)):
                continue
            if connection_cfg.dst_port == -1 or connection_cfg.src_port == -1:
                if connection_cfg.dst_port == -1:
                    target_ref = connection_cfg.dst_ref
                    source_ref = connection_cfg.src_ref
                    source_port = connection_cfg.src_port
                else:
                    target_ref = connection_cfg.src_ref
                    source_ref = connection_cfg.dst_ref
                    source_port = connection_cfg.dst_port

                target_config = self._refs[target_ref]
                source_config = self._refs[source_ref]

                new_interface_index = max((self._refs[ref].index for ref in target_config.interfaces), default=-1) + 1
                new_interface_ref = str(uuid4())

                source_interface = next((self._refs[ref] for ref in source_config.interfaces
                                         if self._refs[ref].index == source_port), None)
                if not source_interface:
                    raise RuntimeError(f"Attempting to connect a nonexistent port {source_port} of {source_config.id}.")
                source_net = source_interface.net

                # The port is on the leaf, use the first free address from the router
                if isinstance(target_config, NodeConfig):
                    allocated_ips = []

                    # The following is not pretty and not optimal, however...
                    # Get all nodes connected to the same router we are trying to connect to now
                    connected_refs = []
                    for conn in self._connections:
                        if source_config.ref == conn.src_ref:
                            connected_refs.append(conn.dst_ref)
                        elif source_config.ref == conn.dst_ref:
                            connected_refs.append(conn.src_ref)

                    for node_cfg in self._nodes:
                        if node_cfg.ref in connected_refs:
                            for iface_ref in node_cfg.interfaces:
                                iface_cfg = self._refs[iface_ref]
                                allocated_ips.append(iface_cfg.ip)

                    # Add router addresses
                    for iface in source_config.interfaces:
                        allocated_ips.append(self._refs[iface].ip)

                    new_ip = None
                    for ip in source_net.iter_hosts():
                        if ip not in allocated_ips:
                            new_ip = ip
                            break

                    if not new_ip:
                        raise RuntimeError(f"Cannot find a free IP for target in a connection {connection_cfg}.")

                    iface = InterfaceConfig(
                        ip=new_ip,
                        net=source_net,
                        index=new_interface_index,
                        ref=new_interface_ref
                    )

                # The port is on the router, just copy the configuration from the leaf node
                elif isinstance(target_config, RouterConfig):
                    # Set the IP to the first address in the net
                    iface = InterfaceConfig(
                        ip=netaddr.IPAddress(source_net.first + 1),
                        net=source_net,
                        index=new_interface_index,
                        ref=new_interface_ref
                    )

                else:
                    raise RuntimeError(f"Attempting to connect something else than a node or router: {target_config}.")

                self._interfaces.append(iface)
                self._refs[new_interface_ref] = iface
                target_config.interfaces.append(new_interface_ref)

                if connection_cfg.dst_port == -1:
                    connection_cfg.dst_port = new_interface_index
                else:
                    connection_cfg.src_port = new_interface_index

        # Construct names and IDs. All objects of a run share one set of IDs: an ID given explicitly must be unique, and
        # a derived one is made unique by the counter. Derived IDs avoid the explicit ones, wherever they are.
        processed_ref_set = set()
        ids: Dict[str, str] = {}
        taken: Set[str] = set()
        # The configuration of a service can be placed on several nodes, and each placement is a service of its own.
        # Without an explicit ID, which can't be shared, such a configuration has no ID: each service derives its own
        # from its node when it is created. The same goes for volumes, created for each node (unless shared), and for
        # data, created for each service and volume: their IDs are always derived when they are created.
        placements: Dict[str, Set[str]] = {}

        def per_instance(item: ConfigItem) -> bool:
            return isinstance(item, (DataConfig, VolumeConfig)) or len(placements.get(item.ref, ())) > 1

        # A wrapper is placed on the nodes of the services it wraps
        wrapped: List[Tuple[str, str]] = []

        def collect_ids(item: ConfigItem, seen: Set[str]):
            if item.ref in seen:
                return
            seen.add(item.ref)
            if item.id:
                taken.add(item.id)
            for child in _children(item):
                if isinstance(item, ActiveServiceConfig) and child is item.wrapper:
                    wrapped.append((item.ref, child.ref))
                elif isinstance(child, (ActiveServiceConfig, PassiveServiceConfig)):
                    placements.setdefault(child.ref, set()).add(item.ref)
                collect_ids(child, seen)

        def use_id(item: ConfigItem):
            if ids.setdefault(item.id, item.ref) != item.ref:
                raise ValueError(f"The ID '{item.id}' is used by two configuration items: '{ids[item.id]}' and "
                                 f"'{item.ref}'. IDs must be unique in a run.")
            taken.add(item.id)

        # TODO: I am ignoring the whole network configuration, because nobody is using it. Should it be removed?
        def name_config_item(parent_id: str, item: ConfigItem):
            # Some configuration items are shared in multiple places, but for each ref there should be only one object
            # with distinct id. So if we hit an already used ref, we assign it an existing id.
            if item.ref in processed_ref_set:
                other = self._refs[item.ref]
                item.name = other.name
                item.id = other.id
                own_id = item.id
            else:
                use_counter = False
                if not item.name:
                    # This is for the case when someone directly sets a name to empty string
                    if item.id:
                        item.name = item.id
                    else:
                        item.name = str(uuid4())
                elif item.name.startswith("__"):
                    item.name = item.name.removeprefix("__")
                    use_counter = True

                own_id = item.id
                if not item.id:
                    partial_id = parent_id + "." + item.name if parent_id else item.name

                    if use_counter:
                        item_number = str(Counter().get_free(partial_id, taken.__contains__))
                        item.name = item.name + "_" + item_number
                        own_id = partial_id + "_" + item_number
                    else:
                        own_id = partial_id

                    if not per_instance(item):
                        item.id = own_id

                if item.id:
                    use_id(item)
                processed_ref_set.add(item.ref)

            # The items nested in a service placed on several nodes are named after its first placement. A wrapper is
            # on the node of its service, and it is named after the node.
            for child in _children(item):
                wrapper = isinstance(item, ActiveServiceConfig) and child is item.wrapper
                name_config_item(parent_id if wrapper else item.id or own_id, child)

        seen_refs: Set[str] = set()
        for item in self.get_configuration():
            collect_ids(item, seen_refs)
        for service_ref, wrapper_ref in wrapped:
            placements.setdefault(wrapper_ref, set()).update(placements.get(service_ref, ()))

        for item in self.get_configuration():
            name_config_item("", item)

        return self

    # ------------------------------------------------------------------------------------------------------------------
    # Configuration of global stuff that is not relegated to platforms
    def configure(self):

        # --------------------------------------------------------------------------------------------------------------
        # Metadata extensions:
        for cfg in self._metadata:
            self._env._metadata_extensions.configure(cfg.extensions)

        # --------------------------------------------------------------------------------------------------------------
        # Logs:
        # Get defaults
        log_configs = {}
        for log in log_defaults:
            log_configs[log.source] = log

        # Overwrite with user configuration
        for cfg in self._logs:
            log_configs[cfg.source] = cfg

        default_fields = {
            "virtual_time": self._env.resources.clock.current_time,
            "run_id": self._env.infrastructure.statistics.run_id
        }

        formatters = {
            '__text': {
                'format': "Real time: [%(asctime)s], Virtual time: [%(virtual_time).2f] :: %(name)s — %(levelname)s :: %(message)s",
                'class': 'cyst.core.environment.log.CYSTFormatter',
                'defaults': default_fields
            },
            '__json': {
                'format': '{"run_id": "%(run_id)s", "log_time": "%(asctime)s", "log_level": "%(levelname)s", '
                          '"virtual_time": "%(virtual_time).2f", "component": "%(name)s", "message": "%(message)s"}',
                'class': 'cyst.core.environment.log.CYSTFormatter',
                'defaults': default_fields
            },
        }

        handlers = {}
        loggers = {}

        log_source_map = {
            LogSource.SYSTEM: 'system',
            LogSource.MESSAGING: 'messaging',
            LogSource.MODEL: 'model',
            LogSource.SERVICE: 'service'
        }

        for cfg in log_configs.values():
            if not cfg.log_console and not cfg.log_file:
                continue

            handler_console = {}
            handler_file = {}

            if cfg.log_console:
                handler_console = {
                    'class': 'logging.StreamHandler',
                    'formatter': '__text' if cfg.log_type == LogType.TEXT else '__json',
                    'level': cfg.log_level,
                    'stream': 'ext://sys.stdout'
                }

            if cfg.log_file and cfg.file_path:
                if self._env.infrastructure.runtime_configuration.run_id_log_suffix:
                    p = Path(cfg.file_path)
                    path = p.parent / Path(f"{p.stem}-{self._env.infrastructure.runtime_configuration.run_id}{p.suffix}")
                else:
                    path = Path(cfg.file_path)

                path.parent.mkdir(parents=True, exist_ok=True)

                handler_file = {
                    'class': 'logging.FileHandler',
                    'formatter': '__text' if cfg.log_type == LogType.TEXT else '__json',
                    'level': cfg.log_level,
                    'filename': path
                }


            if handler_console or handler_file:
                handler_list = []
                if handler_console:
                    id = "__console__" + log_source_map[cfg.source]
                    handlers[id] = handler_console
                    handler_list.append(id)
                if handler_file:
                    id = "__file__" + log_source_map[cfg.source]
                    handlers[id] = handler_file
                    handler_list.append(id)

                loggers[log_source_map[cfg.source]] = {
                    'handlers': handler_list,
                    'level': cfg.log_level
                }

        log_config_dict = {
            'version': 1,
            'formatters': formatters,
            'handlers': handlers,
            'loggers': loggers
        }

        logging.config.dictConfig(log_config_dict)

        for location_cfg in self._physical_location_config:
            self._env.configuration.physical.create_physical_location(location_id=location_cfg.id)
            for physical_access_cfg in location_cfg.access:
                physical_access = self._env.configuration.physical.create_physical_access(
                    identity=physical_access_cfg.identity,
                    time_from=physical_access_cfg.time_from,
                    time_to=physical_access_cfg.time_to
                )
                self._env.configuration.physical.add_physical_access(location_cfg.id, physical_access)

            for asset in location_cfg.assets:
                self._env.configuration.physical.place_asset(location_cfg.id, asset)

        for physical_connection_cfg in self._physical_connection_config:
            self._env.configuration.physical.add_physical_connection(
                origin=physical_connection_cfg.origin,
                destination=physical_connection_cfg.destination,
                travel_time=physical_connection_cfg.travel_time
            )

    def get_configuration_by_id(self, id: str) -> Optional[Any]:
        if id not in self._refs:
            return None
        else:
            return self._refs[id]

    def _resolve_config_item(self, item: ConfigItem, resolving: Optional[set] = None) -> ConfigItem:
        """
        Replaces the references in an item, and in the items it refers to, by the items. References are only the
        fields typed as configuration items (or lists of them), and they refer by `ref`. Any other string, e.g., an
        `id` or a name, is not a reference, even if it equals some item's `ref`.
        """
        resolving = resolving if resolving is not None else set()
        if item.ref in resolving:
            return item
        resolving.add(item.ref)

        # The platform takes the providers of authentication tokens as refs. They are checked, not replaced.
        if isinstance(item, AuthenticationTokenConfig):
            for provider in item.providers:
                self._referenced(item, "providers", provider)
            return item

        for key, is_list in _reference_fields(type(item)).items():
            value = getattr(item, key, None)
            # Fields named as refs, e.g., the ends of a connection, stay refs for the platform. They are checked.
            if key.endswith("_ref"):
                self._referenced(item, key, value)
            elif is_list and isinstance(value, list):
                setattr(item, key, [self._resolve_config_item(self._referenced(item, key, element), resolving)
                                    if isinstance(element, str) else element for element in value])
            elif isinstance(value, str):
                setattr(item, key, self._resolve_config_item(self._referenced(item, key, value), resolving))
        return item

    def _referenced(self, item: ConfigItem, key: str, ref: Any) -> Any:
        """The item a reference refers to. A string that is no item's ref is an error."""
        if not isinstance(ref, str):
            return ref
        if ref in self._refs:
            return self._refs[ref]

        where = f"{type(item).__name__}{f' {item.id!r}' if item.id else ''}, field '{key}',"
        owner = next((c for c in self._refs.values() if getattr(c, "id", None) == ref), None)
        if owner is not None:
            raise ValueError(f"The configuration item {where} refers to {ref!r}, which is the id of a "
                             f"{type(owner).__name__}. Configuration items refer to each other by ref, not by id: "
                             f"use the item itself, or its ref.")
        raise ValueError(f"The configuration item {where} refers to {ref!r}, which is not the ref of any "
                         f"configuration item.")

    def get_configuration(self) -> List[ConfigItem]:
        # Tokens are passed on too, because they can be configured without being stored anywhere in the infrastructure.
        # So are volumes, which can exist without being mounted.
        top_level = [*self._nodes, *self._routers, *self._switches, *self._connections, *self._exploits, *self._sessions,
                     *self._authentication_tokens, *self._volumes]
        if self._deployment_run_config:
            top_level.append(self._deployment_run_config)
        result = []
        for item in top_level:
            result.append(self._resolve_config_item(item))
        return result

    def deployment_run_config(self) -> DeploymentHookRunConfig:
        """How hooks are selected for services created during the run; the defaults, if it isn't configured."""
        if not self._deployment_run_config:
            return DeploymentHookRunConfig()
        return self._resolve_config_item(self._deployment_run_config)

    def configured_services(self) -> List[Tuple[ActiveServiceConfig, str]]:
        """
        The configured active services, wrappers included, each with the ID of the service created from it. A
        configuration placed on several nodes is a service on each, with its ID derived from its node.

        :raises ValueError: If a wrapper is configured where it can't be: on a traffic processor, or on a wrapper.
        """
        result = []
        for item in self.get_configuration():
            if isinstance(item, (NodeConfig, RouterConfig, SwitchConfig)):
                for processor in item.traffic_processors:
                    if isinstance(processor, ActiveServiceConfig):
                        if processor.wrapper:
                            raise ValueError(f"The traffic processor '{processor.id or processor.name}' of "
                                             f"'{item.id}' has a wrapper. Only a service on a node can have one.")
                        result.append((processor, processor.id or f"{item.id}.{processor.name}"))
                for service in getattr(item, "active_services", []):
                    if isinstance(service, ActiveServiceConfig):
                        result.append((service, service.id or f"{item.id}.{service.name}"))
                        wrapper = service.wrapper
                        if wrapper:
                            if wrapper.wrapper:
                                raise ValueError(f"The wrapper '{wrapper.id or wrapper.name}' of the service "
                                                 f"'{service.id or service.name}' on '{item.id}' has a wrapper of its "
                                                 f"own. Wrapping is only one level deep.")
                            result.append((wrapper, wrapper.id or f"{item.id}.{wrapper.name}"))
        return result


# ----------------------------------------------------------------------------------------------------------------------
class GeneralConfigurationImpl(GeneralConfiguration):

    def __init__(self, env: Environment) -> None:
        self._configurator = Configurator(env)
        self._env = env

    def preprocess(self, parameters: dict[str, Any], *config) -> None:
        self._configurator.preprocess(parameters, *config)

    def configure(self) -> None:
        self._configurator.configure()

    def deployment_run_config(self) -> DeploymentHookRunConfig:
        return self._configurator.deployment_run_config()

    def configured_services(self) -> List[Tuple[ActiveServiceConfig, str]]:
        return self._configurator.configured_services()

    def get_configuration(self) -> List[ConfigItem]:
        return self._configurator.get_configuration()

    def save_configuration(self, indent: Optional[int]) -> str:
        return jsonpickle.encode(self._configurator.get_configuration(), make_refs=False, indent=indent)

    def load_configuration(self, config: str) -> List[ConfigItem]:
        return jsonpickle.decode(config)

    def get_configuration_by_id(self, id: str,
                                configuration_type: Type[ConfigurationObjectType]) -> ConfigurationObjectType:

        c = self._configurator.get_configuration_by_id(id)
        if not isinstance(c, configuration_type):
            raise AttributeError(
                "Attempting to cast configuration object with id: {} to an incompatible type: {}".format(id,
                                                                                                         str(configuration_type)))
        return c

    def get_object_by_id(self, id: str, object_type: Type[ObjectType]) -> ObjectType:
        if self._env.platform:
            return self._env.platform.configuration.general.get_object_by_id(id, object_type)

    def get_object_id(self, obj: Any) -> str:
        if not self._env.platform:
            raise RuntimeError("Objects have IDs only after the platform is created.")
        return self._env.platform.configuration.general.get_object_id(obj)

    @staticmethod
    def cast_from(o: GeneralConfiguration) -> 'GeneralConfigurationImpl':
        if isinstance(o, GeneralConfigurationImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the GeneralConfiguration interface")
