from copy import deepcopy
from typing import List, Union, Optional, Dict, Any, Type

from cyst.api.configuration import AuthenticationTokenConfig
from cyst.api.environment.configuration import ObjectType
from cyst.api.environment.platform import Platform
from cyst.api.host.service import ActiveService, PassiveService, Service
from cyst.api.configuration.configuration import ConfigItem
from cyst.api.configuration.host.service import ActiveServiceConfig, PassiveServiceConfig
from cyst.api.configuration.logic.access import AuthorizationConfig, AuthenticationProviderConfig, AccessSchemeConfig, \
    AuthorizationDomainConfig, FederatedAuthorizationConfig
from cyst.api.configuration.logic.data import DataConfig, VolumeConfig, MountConfig
from cyst.api.configuration.logic.exploit import ExploitConfig
from cyst.api.configuration.network.elements import PortConfig, InterfaceConfig, ConnectionConfig, SessionConfig
from cyst.api.configuration.network.firewall import FirewallConfig
from cyst.api.configuration.network.network import NetworkConfig
from cyst.api.configuration.network.router import RouterConfig
from cyst.api.configuration.network.switch import SwitchConfig
from cyst.api.configuration.network.node import NodeConfig
from cyst.api.host.service import AccessLevel
from cyst.api.logic.access import AuthenticationTokenSecurity, AuthenticationProviderType
from cyst.api.logic.data import Data, Volume
from cyst.api.network.node import Node

from cyst.platform.network.elements import ConnectionImpl
from cyst.platform.network.node import NodeImpl
from cyst.platform.host.service import ServiceImpl, PassiveServiceImpl, ServiceState
from cyst.platform.environment.configuration_data import create_data_from_config
from cyst.platform.logic.data import DataImpl, VolumeImpl


# ----------------------------------------------------------------------------------------------------------------------
# Converting configuration description to actual objects
# ----------------------------------------------------------------------------------------------------------------------
# Objects whose IDs are unique in a run. (Access control objects aren't yet: they are still created once per use.)
_UNIQUE_ID_TYPES = (NodeImpl, ServiceImpl, PassiveServiceImpl, VolumeImpl, DataImpl)


class Configurator:
    def __init__(self, platform: Platform):
        self._platform = platform
        self._refs: Dict[str, Any] = {}
        self._obj_refs: Dict[str, Any] = {}
        # The IDs of nodes (routers and switches included) and of services
        self._unique_ids: Dict[str, Any] = {}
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
        # The volumes created so far: a shared one by its ref, the others by the node's ID and the ref
        self._volume_instances: Dict[Any, Volume] = {}
        self._exploits: List[ExploitConfig] = []
        self._authentication_providers: List[AuthenticationProviderConfig] = []
        self._authentication_tokens: List[AuthenticationTokenConfig] = []
        self._access_schemes: List[AccessSchemeConfig] = []
        self._authorization_domains: List[AuthorizationDomainConfig] = []

    def get_object_by_id(self, id: str, object_type: Type[ObjectType]) -> ObjectType:

        o = self._obj_refs[id]
        error = False

        # We have to do a bit of a black magic to overcome Service type shadowing
        if isinstance(o, ServiceImpl):
            if object_type is ActiveService and o.active_service:
                return o.active_service
            elif object_type is PassiveService and o.passive_service:
                return o.passive_service
            elif object_type is Service:
                return o
            else:
                error = True
        elif not isinstance(o, object_type):
            error = True

        if error:
            raise AttributeError(
                "Attempting to cast object with id: {} to an incompatible type: {}. Type is {}".format(id,
                                                                                                       str(object_type),
                                                                                                       type(o)))

        return o

    def add_object(self, id: str, obj: Any) -> None:
        # Nodes and services share one set of IDs in a run; the same object may be added again
        if isinstance(obj, _UNIQUE_ID_TYPES):
            if self._unique_ids.get(id, obj) is not obj:
                raise ValueError(f"The ID '{id}' is already used in the run. IDs must be unique in a run.")
            self._unique_ids[id] = obj
        self._obj_refs[id] = obj

    def has_object(self, id: str) -> bool:
        return id in self._unique_ids

    def _volume_of(self, volume_cfg: VolumeConfig, node_id: str) -> Volume:
        """The volume of a node: its own, created when first mounted there, or the shared one."""
        key = volume_cfg.ref if volume_cfg.shared else (node_id, volume_cfg.ref)
        if key not in self._volume_instances:
            id = volume_cfg.id or (volume_cfg.name if volume_cfg.shared else f"{node_id}.{volume_cfg.name}")
            volume = self._platform.configuration.data.create_volume(id, volume_cfg.persistent)
            for data in volume_cfg.data:
                VolumeImpl.cast_from(volume).add(self._create_data(data, id))
            self._volume_instances[key] = volume
        return self._volume_instances[key]

    def _create_data(self, data_cfg: DataConfig, owner_id: str) -> Data:
        """Data of a service or a volume, its own. Without an ID in the configuration, it is derived from the owner."""
        return create_data_from_config(self._platform, data_cfg, data_cfg.id or f"{owner_id}.{data_cfg.name}")

    def _create_active_service(self, service_cfg: ActiveServiceConfig, node: Node) -> Service:
        """Creates an active service of a node and adds it there."""
        s = self._platform.configuration.service.create_active_service(service_cfg.type, service_cfg.owner,
                                                                       service_cfg.name, node, service_cfg.access_level,
                                                                       service_cfg.configuration, service_cfg.id)
        self._platform.configuration.node.add_service(node, s)
        return s

    def _create_passive_service(self, service: PassiveServiceConfig, node_id: str) -> Service:
        """Creates a passive service of a node. Without an ID in the configuration, it is derived from the node."""
        service_id = service.id or f"{node_id}.{service.name}"
        s = self._platform.configuration.service.create_passive_service(service.name, service.owner, service.version,
                                                                        service.local, service.access_level, service_id)
        # This was pre-split managed in _run method of the environment, but as PassiveServiceImpl is now
        # platform-specific, there is no clear way to set it there.
        PassiveServiceImpl.cast_from(s.passive_service).set_state(ServiceState.RUNNING)

        # The service's own data
        for d in service.public_data:
            self._platform.configuration.service.public_data(s.passive_service).append(
                self._create_data(d, service_id))
        for d in service.private_data:
            self._platform.configuration.service.private_data(s.passive_service).append(
                self._create_data(d, service_id))
        for a in service.public_authorizations:
            self._platform.configuration.service.public_authorizations(s.passive_service).append(self._obj_refs[a.id])
        for a in service.private_authorizations:
            self._platform.configuration.service.private_authorizations(s.passive_service).append(self._obj_refs[a.id])

        for p in service.parameters:
            self._platform.configuration.service.set_service_parameter(s.passive_service, p[0], p[1])

        # A copy, so that services sharing an object in the configuration don't modify each other's properties.
        self._platform.configuration.service.properties(s.passive_service).update(deepcopy(service.properties))

        for mount in service.mounts:
            self._platform.configuration.data.mount(self._volume_of(mount.volume, node_id), mount.path, mount.read_only,
                                                    service=s)

        for prov in service.authentication_providers:
            self._platform.configuration.service.provides_auth(s, self._obj_refs[
                prov.id if isinstance(prov, AuthenticationProviderConfig) else prov])

        for scheme in service.access_schemes:
            self._platform.configuration.service.set_scheme(s.passive_service, self._obj_refs[
                scheme.id if isinstance(scheme, AccessSchemeConfig) else scheme])

        return s

    def _add_traffic_processors(self, node: Node, processors: List[Union[ActiveServiceConfig, FirewallConfig]],
                                firewall_id: str = "") -> None:
        """Creates the traffic processors of a node."""
        for processor_cfg in processors:
            if isinstance(processor_cfg, ActiveServiceConfig):
                s = self._platform.configuration.service.create_active_service(processor_cfg.type, processor_cfg.owner,
                                                                               processor_cfg.name, node,
                                                                               processor_cfg.access_level,
                                                                               processor_cfg.configuration,
                                                                               processor_cfg.id)
            else:
                # TODO: Owner/name/access_level not in the config. It should probably be there. Otherwise we have
                #       to hardcode.
                s = self._platform.configuration.service.create_active_service("firewall", "root", "firewall", node,
                                                                               AccessLevel.ELEVATED,
                                                                               {"default_policy": processor_cfg.default_policy,
                                                                                "chains": processor_cfg.chains},
                                                                               firewall_id)  # TODO: Default ID not known

            self._platform.configuration.node.add_traffic_processor(node, s.active_service)

    def process_cfg_item(self, item: ConfigItem):
        mapping = {
            ConnectionConfig: self._connections,
            SessionConfig: self._sessions,
            RouterConfig: self._routers,
            SwitchConfig: self._switches,
            NodeConfig: self._nodes,
            InterfaceConfig: self._interfaces,
            ActiveServiceConfig: self._active_services,
            PassiveServiceConfig: self._passive_services,
            AuthorizationConfig: self._authorizations,
            DataConfig: self._data,
            VolumeConfig: self._volumes,
            MountConfig: self._mounts,
            FirewallConfig: self._firewalls,
            ExploitConfig: self._exploits,
            AuthenticationProviderConfig: self._authentication_providers,
            AccessSchemeConfig: self._access_schemes,
            AuthorizationDomainConfig: self._authorization_domains,
            FederatedAuthorizationConfig: self._authorizations,
            AuthenticationTokenConfig: self._authentication_tokens
        }

        # An item can be referenced from several places, e.g., a token stored in two services and also configured at
        # the top level. It must be instantiated only once.
        if item.ref in self._refs:
            return

        for key, value in item.__dict__.items():
            if not isinstance(value, list):
                value = [value]
            for v in value:
                if type(v) in mapping:
                    self.process_cfg_item(v)

        if type(item) in mapping:
            mapping[type(item)].append(item)  # For once, the type inspection is helpless here

        self._refs[item.ref] = item

    # ------------------------------------------------------------------------------------------------------------------
    # Gather all configuration items
    def configure(self,
                  *configs: Union[NetworkConfig, ConnectionConfig, RouterConfig, NodeConfig,
                                  InterfaceConfig, ActiveServiceConfig, PassiveServiceConfig,
                                  AuthorizationConfig, DataConfig]) -> None:

        # --------------------------------------------------------------------------------------------------------------
        # Store all the configuration items
        # Each type to its own. I am basically exploding the configuration again. It would be better to go top-down,
        # considering it is already pre-configured, but this has to be done in another merge request.
        for config in configs:
            self.process_cfg_item(config)

        # --------------------------------------------------------------------------------------------------------------
        # Build order:
        # 1) Authorizations, Data and Exploits
        # 2) (Passive services are created with their nodes)
        # 3) Interfaces
        # 4) Nodes, routers and switches, with their services
        # 5) Connections, then what needs the whole topology (addresses behind switches)

        # 1) Authorizations, Data and Exploits
        # Building authentication and authorization infrastructure
        # Prepare authentication tokens based on the authorizations in access schemes
        for scheme in self._access_schemes:
            scheme_instance = self._platform.configuration.access.create_access_scheme(scheme.id)

            # Authorization domain is passed on as a full class from pre-configuration, not as an ID
            # authorization_domain = self._refs[scheme.authorization_domain]
            authorization_domain = scheme.authorization_domain

            # Go through all providers and if they do not exist instantiate them
            for provider_conf in scheme.authentication_providers:
                if isinstance(provider_conf, str):
                    provider_conf: AuthenticationProviderConfig = self._refs[provider_conf]

                if provider_conf.id not in self._obj_refs:
                    provider = self._platform.configuration.access.create_authentication_provider(
                        provider_conf.provider_type,
                        provider_conf.token_type,
                        provider_conf.token_security,
                        provider_conf.ip,
                        provider_conf.timeout,
                        provider_conf.id
                    )
                else:
                    provider = self._obj_refs[provider_conf.id]

                self._platform.configuration.access.add_provider_to_scheme(provider, scheme_instance)

            for auth in authorization_domain.authorizations:
                auth = self._refs[auth.ref]
                if isinstance(auth, AuthorizationConfig) or isinstance(auth, FederatedAuthorizationConfig):
                    identity = auth.identity

                    # One token per provider and identity, with a predictable ID, so that it can be obtained by
                    # get_object_by_id. If another scheme already created it, it is reused.
                    for provider_conf in scheme.authentication_providers:
                        if isinstance(provider_conf, str):
                            provider_conf = self._refs[provider_conf]
                        token_id = f"{provider_conf.id}.{identity}"
                        if token_id in self._obj_refs:
                            continue
                        token = self._platform.configuration.access.create_authentication_token(
                            type=provider_conf.token_type,
                            security=provider_conf.token_security,
                            identity=identity,
                            is_local=provider_conf.provider_type == AuthenticationProviderType.LOCAL,
                            id=token_id)
                        self._platform.configuration.access.register_authentication_token(
                            self._obj_refs[provider_conf.id], token)

                    # WARN: this creates authorizations with services = ["*"], nodes = ["*"] if not Federated is
                    # created, when the authorization process is
                    # done, these are only used as templates so should not be a problem
                    authorization = self._platform.configuration.access.create_authorization(auth.identity,
                                                                                        auth.access_level, auth.id)\
                        if not isinstance(auth, FederatedAuthorizationConfig) else \
                        self._platform.configuration.access.create_authorization(auth.identity, auth.access_level,
                                                                            auth.id, auth.nodes, auth.services)

                    self._platform.configuration.access.add_authorization_to_scheme(authorization, scheme_instance)
                else:
                    raise RuntimeError("Wrong object type provided instead of (Federated)AuthorizationConfig")

        # Also add separately defined authentication tokens
        # Currently, we only consider local tokens
        for token_cfg in self._authentication_tokens:
            token = None
            for provider_ref in token_cfg.providers:
                provider_conf: Optional[AuthenticationProviderConfig] = self._refs.get(provider_ref)
                # Providers are instantiated only as parts of access schemes.
                if not provider_conf or provider_conf.id not in self._obj_refs:
                    name = provider_conf.id if provider_conf else provider_ref
                    raise RuntimeError(f"Authentication token '{token_cfg.id}' refers to the authentication provider "
                                       f"'{name}', which is not a part of any access scheme.")

                if not token:
                    token = self._platform.configuration.access.create_authentication_token(type=provider_conf.token_type,
                                                                                            security=AuthenticationTokenSecurity.OPEN,
                                                                                            identity=token_cfg.identity,
                                                                                            is_local=True,
                                                                                            id=token_cfg.id)
                else:
                    if provider_conf.token_type != token.type:
                        raise RuntimeError(f"Attempting to bind a token of type {token.type} to a authentication provider of type {provider_conf.token_type}.")

                self._platform.configuration.access.register_authentication_token(self._obj_refs[provider_conf.id], token)

        # Data and volumes are created with the services and nodes that use them, except a shared volume: it exists even
        # if nothing mounts it yet
        for volume_cfg in self._volumes:
            if volume_cfg.shared:
                self._volume_of(volume_cfg, "")

        for exploit in self._exploits:
            params = []
            if exploit.parameters:
                for p in exploit.parameters:
                    param = self._platform.configuration.exploit.create_exploit_parameter(p.type, p.value, p.immutable)
                    params.append(param)

            services = []
            for s in exploit.services:
                service = self._platform.configuration.exploit.create_vulnerable_service(s.service, s.min_version,
                                                                                    s.max_version)
                services.append(service)

            e = self._platform.configuration.exploit.create_exploit(exploit.id, services, exploit.locality, exploit.category,
                                                               *params)

            self._platform.configuration.exploit.add_exploit(e)

        # 3) Interfaces
        for iface in self._interfaces:
            if isinstance(iface, PortConfig):
                self._platform.configuration.node.create_port(iface.ip, str(iface.net.netmask), iface.index, iface.id)
            else:
                self._platform.configuration.node.create_interface(iface.ip, str(iface.net.netmask), iface.index, iface.id)

        # 4) Nodes, routers and switches
        for node in self._nodes:
            n = self._platform.configuration.node.create_node(node.id)
            for i in node.interfaces:
                obj_i = self._obj_refs[i.id]
                self._platform.configuration.node.add_interface(n, obj_i, obj_i.index)

            for mount in node.mounts:
                self._platform.configuration.data.mount(self._volume_of(mount.volume, node.id), mount.path,
                                                        mount.read_only, node=n)

            # A passive service configured on several nodes is a service on each of them
            for service in node.passive_services:
                self._platform.configuration.node.add_service(n, self._create_passive_service(service, node.id))

            for service_cfg in node.active_services:
                s = self._create_active_service(service_cfg, n)
                # A wrapper is a service on the same node, joined to the service before either starts
                if service_cfg.wrapper:
                    w = self._create_active_service(service_cfg.wrapper, n)
                    self._platform.configuration.service.wrap_active_service(w, s)
            
            # TODO: The firewall's ID is definitely wrong in the new naming scheme
            self._add_traffic_processors(n, node.traffic_processors, node.id + ".firewall_0")

            self._platform.configuration.node.set_shell(n, n.services.get(node.shell, None))

            self._platform.configuration.network.add_node(n)

        for router in self._routers:
            r = self._platform.configuration.node.create_router(router.id)
            # TODO: This one complains that it is the List of Interface configs, while, after config processing it is
            #       a list of strings. This should probably be fixed to keep it type-happy.
            for iface_cfg in router.interfaces:
                iface = self._obj_refs[iface_cfg.id]
                self._platform.configuration.node.add_interface(r, iface, iface.index)

            for route in router.routing_table:
                route_obj = self._platform.configuration.node.create_route(route.network, route.port, route.metric,
                                                                           gateway=route.gateway)
                self._platform.configuration.node.add_route(r, route_obj)

            self._add_traffic_processors(r, router.traffic_processors)

            self._platform.configuration.network.add_node(r)

        for switch in self._switches:
            sw = self._platform.configuration.node.create_switch(switch.id)
            self._add_traffic_processors(sw, switch.traffic_processors)
            self._platform.configuration.network.add_node(sw)

        # 5) Connections
        connections = []
        for conn_config in self._connections:
            src: NodeImpl = self._obj_refs[self._refs[conn_config.src_ref].id]
            dst: NodeImpl = self._obj_refs[self._refs[conn_config.dst_ref].id]

            conn = self._platform.configuration.network.add_connection(src, dst, conn_config.src_port, conn_config.dst_port)
            connections.append((conn_config, src, dst, ConnectionImpl.cast_from(conn)))

        # The addresses behind switches are assigned once everything is linked
        self._platform._network.finalize()

        for conn_config, src, dst, conn in connections:
            # Propagate new interfaces back into the configuration; a switch's ports aren't configured
            src_config = self._refs[conn_config.src_ref]
            src_port_id = conn.hop.src.port
            src_iface = src.port(src_port_id)

            if conn_config.src_port == -1 and not isinstance(src_config, SwitchConfig):
                if isinstance(src_config, RouterConfig):
                    iface_cfg = PortConfig(ip=src_iface.ip, net=src_iface.net, index=src_port_id)
                else:
                    iface_cfg = InterfaceConfig(ip=src_iface.ip, net=src_iface.net, index=src_port_id)

                src_config.interfaces.append(iface_cfg)
                self._refs[iface_cfg.ref] = iface_cfg
            conn_config.src_port = src_port_id

            dst_port_id = conn.hop.dst.port
            dst_iface = dst.port(dst_port_id)
            dst_config = self._refs[conn_config.dst_ref]

            if conn_config.dst_port == -1 and not isinstance(dst_config, SwitchConfig):
                if isinstance(dst_config, RouterConfig):
                    iface_cfg = PortConfig(ip=dst_iface.ip, net=dst_iface.net, index=dst_port_id)
                else:
                    iface_cfg = InterfaceConfig(ip=dst_iface.ip, net=dst_iface.net, index=dst_port_id)

                dst_config.interfaces.append(iface_cfg.ref)
                self._refs[iface_cfg.ref] = iface_cfg
            conn_config.dst_port = dst_port_id

        # Sessions
        for session_cfg in self._sessions:
            # Check if the waypoints and services are given in terms of IDs or in terms of configuration refs. If the
            # latter, resolve it to IDs.
            waypoints = []
            for waypoint in session_cfg.waypoints:
                if isinstance(waypoint, str) and waypoint in self._refs:
                    waypoints.append(self._refs[waypoint].id)
                elif isinstance(waypoint, (NodeConfig, RouterConfig, SwitchConfig)):
                    waypoints.append(waypoint.id)
                else:
                    waypoints.append(waypoint)

            services = []
            for service in [session_cfg.src_service, session_cfg.dst_service]:
                # A service of a node is known by its name there
                if isinstance(service, str) and service in self._refs:
                    services.append(self._refs[service].name)
                elif isinstance(service, PassiveServiceConfig):
                    services.append(service.name)
                else:
                    services.append(service)

            self._platform.configuration.network.create_session(owner="__system",
                                                                waypoints=waypoints,
                                                                src_service=services[0],
                                                                dst_service=services[1],
                                                                parent=None,
                                                                defer=True,
                                                                reverse=session_cfg.reverse,
                                                                id=session_cfg.id,
                                                                kind=session_cfg.kind)
