"""
The configurator processes the configuration items for the environment: it flattens them into references, fills in the
parameters, interfaces and IDs, and gives the processed items to the platform.
"""
from copy import deepcopy
from typing import Dict, List, Tuple, Union, Any, Callable, Optional

from cyst.api.configuration.configuration import ConfigItem, ConfigParametrization
from cyst.api.configuration.host.deployment import DeploymentHookConfiguration, DeploymentHookRunConfig
from cyst.api.configuration.host.service import ActiveServiceConfig, PassiveServiceConfig
from cyst.api.configuration.infrastructure.infrastructure import InfrastructureConfig
from cyst.api.configuration.infrastructure.log import LogConfig
from cyst.api.configuration.infrastructure.physical import PhysicalLocationConfig, PhysicalConnectionConfig, \
    PhysicalAccessConfig
from cyst.api.configuration.logic.access import AuthorizationConfig, AuthenticationProviderConfig, AccessSchemeConfig, \
    AuthorizationDomainConfig, FederatedAuthorizationConfig, AuthenticationTokenConfig
from cyst.api.configuration.logic.data import AccessConfig, DataConfig, VolumeConfig, MountConfig
from cyst.api.configuration.logic.identity import GroupConfig, IdentityConfig, ScopeConfig
from cyst.api.configuration.logic.exploit import ExploitConfig
from cyst.api.configuration.logic.metadata import MetadataConfig
from cyst.api.configuration.network.elements import PortConfig, InterfaceConfig, ConnectionConfig, RouteConfig, \
    SessionConfig
from cyst.api.configuration.network.firewall import FirewallConfig
from cyst.api.configuration.network.network import NetworkConfig
from cyst.api.configuration.network.node import NodeConfig
from cyst.api.configuration.network.router import RouterConfig
from cyst.api.configuration.network.switch import SwitchConfig
from cyst.api.environment.environment import Environment
from cyst.api.environment.errors import ConfigurationError

from cyst.core.environment.configuration.connections import index_interfaces, complete_connections
from cyst.core.environment.configuration.logs import configure_logs
from cyst.core.environment.configuration.naming import name_items
from cyst.core.environment.configuration.parametrization import apply_parameters
from cyst.core.environment.configuration.references import resolve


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
        self._scopes: List[ScopeConfig] = []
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
        cfg.identities = self._process_cfg_items(cfg.identities)
        cfg.groups = self._process_cfg_items(cfg.groups)
        cfg.trusts = self._process_cfg_items(cfg.trusts)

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
        self._process_foreign_owner(cfg)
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
        cfg.identities = self._process_cfg_items(cfg.identities)
        cfg.groups = self._process_cfg_items(cfg.groups)
        self._process_foreign_owner(cfg)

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
        self._process_foreign_owner(cfg)
        cfg.access = self._process_cfg_items(cfg.access)
        return cfg.ref

    def _process_foreign_owner(self, cfg: Union[ActiveServiceConfig, PassiveServiceConfig, DataConfig]) -> None:
        if isinstance(cfg.foreign_owner, IdentityConfig):
            cfg.foreign_owner = self._process_cfg_item(cfg.foreign_owner)

    def _process_GroupConfig(self, cfg: GroupConfig) -> str:
        self._refs[cfg.ref] = cfg
        cfg.members = self._process_cfg_items(cfg.members)
        return cfg.ref

    def _process_AccessConfig(self, cfg: AccessConfig) -> str:
        self._refs[cfg.ref] = cfg
        if not isinstance(cfg.subject, str):
            cfg.subject = self._process_cfg_item(cfg.subject)
        return cfg.ref

    def _process_IdentityConfig(self, cfg: IdentityConfig) -> str:
        self._refs[cfg.ref] = cfg
        return cfg.ref

    def _process_ScopeConfig(self, cfg: ScopeConfig) -> str:
        self._refs[cfg.ref] = cfg
        self._scopes.append(cfg)
        cfg.identities = self._process_cfg_items(cfg.identities)
        cfg.groups = self._process_cfg_items(cfg.groups)
        cfg.trusts = self._process_cfg_items(cfg.trusts)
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
        raise ConfigurationError(f"Unknown config type provided: {type(cfg)}")

    def _process_cfg_item(self, cfg: Any) -> str:
        if hasattr(cfg, "ref") and cfg.ref in self._refs:
            # A configuration item referenced from several places may come as several equal copies, e.g., from a saved
            # configuration. Processing changes an item (nested items become references), so a copy is compared with
            # the item as it was before processing.
            if self._refs[cfg.ref] is not cfg and self._originals.get(cfg.ref, self._refs[cfg.ref]) != cfg:
                raise ConfigurationError(f"The ref '{cfg.ref}' is used by two different configuration items.")
            else:
                return cfg.ref
        else:
            if hasattr(cfg, "ref"):
                self._originals[cfg.ref] = deepcopy(cfg)
            fn: Callable[[ConfigItem], str] = getattr(self, "_process_" + type(cfg).__name__, self._process_default)
            return fn(cfg)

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
            raise ConfigurationError("A configuration can have at most one DeploymentHookRunConfig.")
        for cfg in configs:
            self._process_cfg_item(cfg)

        if self._config_parametrization:
            apply_parameters(self._config_parametrization, parameters, self._refs.values(), self._refs,
                             self._process_cfg_item)

        # Interfaces without an index get the next free one, so that ports are found by their index from now on
        for cfg in [*self._nodes, *self._routers]:
            index_interfaces(cfg, self._refs)
        complete_connections(self._connections, self._nodes, self._interfaces, self._refs)

        name_items(self.get_configuration(), self._refs)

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
        configure_logs(self._env, self._logs)

        # --------------------------------------------------------------------------------------------------------------
        # Physical locations and connections:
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

    def get_configuration_by_ref(self, ref: str) -> Any:
        """A processed configuration item by its ref; a KeyError if there is none."""
        if ref not in self._refs:
            raise KeyError(f"No configuration item has the ref '{ref}'.")
        return resolve(self._refs, self._refs[ref])

    def get_configuration(self) -> List[ConfigItem]:
        # Tokens are passed on too, because they can be configured without being stored anywhere in the infrastructure.
        # So are volumes, which can exist without being mounted.
        # Shared scopes go first, so that they are named on their own, not after a node that trusts them.
        top_level = [*self._scopes, *self._nodes, *self._routers, *self._switches, *self._connections, *self._exploits,
                     *self._sessions, *self._authentication_tokens, *self._volumes]
        if self._deployment_run_config:
            top_level.append(self._deployment_run_config)
        result = []
        for item in top_level:
            result.append(resolve(self._refs, item))
        return result

    def deployment_run_config(self) -> DeploymentHookRunConfig:
        """How hooks are selected for services created during the run; the defaults, if it isn't configured."""
        if not self._deployment_run_config:
            return DeploymentHookRunConfig()
        return resolve(self._refs, self._deployment_run_config)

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
                            raise ConfigurationError(f"The traffic processor '{processor.id or processor.name}' of "
                                                     f"'{item.id}' has a wrapper. Only a service on a node can have "
                                                     f"one.")
                        result.append((processor, processor.id or f"{item.id}.{processor.name}"))
                for service in getattr(item, "active_services", []):
                    if isinstance(service, ActiveServiceConfig):
                        result.append((service, service.id or f"{item.id}.{service.name}"))
                        wrapper = service.wrapper
                        if wrapper:
                            if wrapper.wrapper:
                                raise ConfigurationError(f"The wrapper '{wrapper.id or wrapper.name}' of the "
                                                         f"service '{service.id or service.name}' on '{item.id}' has "
                                                         f"a wrapper of its own. Wrapping is only one level deep.")
                            result.append((wrapper, wrapper.id or f"{item.id}.{wrapper.name}"))
        return result
