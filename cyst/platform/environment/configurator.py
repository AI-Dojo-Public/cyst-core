from copy import deepcopy
from typing import List, Union, Optional, Dict, Any, Type

from cyst.api.configuration import AuthenticationTokenConfig
from cyst.api.environment.configuration import ObjectType
from cyst.api.environment.platform import Platform
from cyst.api.host.service import ActiveService, PassiveService, Service, ActiveServiceWrapper
from cyst.api.configuration.configuration import ConfigItem
from cyst.api.configuration.host.service import ActiveServiceConfig, PassiveServiceConfig
from cyst.api.configuration.logic.access import AuthorizationConfig, AuthenticationProviderConfig, AccessSchemeConfig, \
    AuthorizationDomainConfig, FederatedAuthorizationConfig
from cyst.api.configuration.logic.data import AccessConfig, DataConfig, VolumeConfig, MountConfig
from cyst.api.configuration.logic.exploit import ExploitConfig
from cyst.api.configuration.logic.identity import IdentityConfig, ScopeConfig, GroupConfig, EVERYONE
from cyst.api.configuration.network.elements import PortConfig, InterfaceConfig, ConnectionConfig, SessionConfig
from cyst.api.configuration.network.firewall import FirewallConfig
from cyst.api.configuration.network.network import NetworkConfig
from cyst.api.configuration.network.router import RouterConfig
from cyst.api.configuration.network.switch import SwitchConfig
from cyst.api.configuration.network.node import NodeConfig
from cyst.api.host.service import AccessLevel
from cyst.api.logic.access import AuthenticationTokenSecurity, AuthenticationProviderType, AuthenticationProvider, \
    Authorization, AccessScheme, AuthenticationToken
from cyst.api.logic.data import Data, Volume
from cyst.api.logic.identity import Group, Identity, IdentityState, Scope, ScopeType
from cyst.api.network.node import Node
from cyst.api.environment.errors import ConfigurationError

from cyst.platform.network.elements import ConnectionImpl
from cyst.platform.network.node import NodeImpl
from cyst.platform.host.service import ServiceImpl, PassiveServiceImpl, ServiceState
from cyst.platform.environment.configuration_data import create_data_from_config
from cyst.platform.logic.access import AccessSchemeImpl, AuthenticationProviderImpl, AuthorizationImpl, \
    AuthenticationTokenImpl
from cyst.platform.logic.data import DataImpl, VolumeImpl
from cyst.platform.logic.identity import ScopeImpl


# ----------------------------------------------------------------------------------------------------------------------
# Converting configuration description to actual objects
# ----------------------------------------------------------------------------------------------------------------------
# Objects whose IDs are unique in a run. (Access control objects aren't yet: they are still created once per use.)
_UNIQUE_ID_TYPES = (NodeImpl, ServiceImpl, PassiveServiceImpl, VolumeImpl, DataImpl, AccessSchemeImpl,
                    AuthenticationProviderImpl, AuthorizationImpl, AuthenticationTokenImpl, ScopeImpl)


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
        self._scopes: List[ScopeConfig] = []
        self._identities: List[IdentityConfig] = []
        self._groups: List[GroupConfig] = []
        self._access_entries: List[AccessConfig] = []
        self._scope_instances: Dict[str, Scope] = {}
        # The identities and groups created from each configuration, by its ref: one for each scope it is configured in
        self._principal_instances: Dict[str, List[Union[Identity, Group]]] = {}
        self._access_schemes: List[AccessSchemeConfig] = []
        self._authorization_domains: List[AuthorizationDomainConfig] = []
        # Access is created for each passive service: its schemes, their local providers and authorizations, by the
        # service's ID and the ref. Remote and proxy providers are shared, by the ref alone.
        self._access_instances: Dict[Any, Any] = {}
        # Every instance of a provider configuration, for the tokens configured on their own
        self._provider_instances: Dict[str, List[AuthenticationProvider]] = {}
        # The content of the tokens generated for an identity from a provider configuration, the same on every service
        self._token_contents: Dict[Any, Any] = {}

    def get_object_by_id(self, id: str, object_type: Type[ObjectType]) -> ObjectType:

        if id not in self._obj_refs:
            raise KeyError(f"No object has the ID '{id}'.")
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
            raise TypeError(f"The object with the ID '{id}' is a {type(o).__name__}, not a {object_type.__name__}.")

        return o

    def add_object(self, id: str, obj: Any) -> None:
        # Nodes and services share one set of IDs in a run; the same object may be added again
        if isinstance(obj, _UNIQUE_ID_TYPES):
            if self._unique_ids.get(id, obj) is not obj:
                raise ConfigurationError(f"The ID '{id}' is already used in the run. IDs must be unique in a run.")
            self._unique_ids[id] = obj
        self._obj_refs[id] = obj

    def has_object(self, id: str) -> bool:
        return id in self._unique_ids

    def _volume_of(self, volume_cfg: VolumeConfig, node: Optional[Node]) -> Volume:
        """The volume of a node: its own, created when first mounted there, or the shared one, which is on no node."""
        node_id = NodeImpl.cast_from(node).id if node else ""
        key = volume_cfg.ref if volume_cfg.shared else (node_id, volume_cfg.ref)
        if key not in self._volume_instances:
            id = volume_cfg.id or (volume_cfg.name if volume_cfg.shared else f"{node_id}.{volume_cfg.name}")
            volume = self._platform.configuration.data.create_volume(id, volume_cfg.persistent)
            for data in volume_cfg.data:
                VolumeImpl.cast_from(volume).add(self._create_data(data, id, None if volume_cfg.shared else node))
            self._volume_instances[key] = volume
        return self._volume_instances[key]

    def _config(self, item: Union[str, ConfigItem]) -> Any:
        """A configuration item given by itself or by its ref."""
        return self._refs[item] if isinstance(item, str) else item

    def _provider_of(self, provider_cfg: Union[str, AuthenticationProviderConfig],
                     service_id: str) -> AuthenticationProvider:
        """The authentication provider of a service: its own, or the shared one if it is a remote or proxy one."""
        provider_cfg = self._config(provider_cfg)
        shared = provider_cfg.provider_type in (AuthenticationProviderType.REMOTE, AuthenticationProviderType.PROXY)
        key = provider_cfg.ref if shared else (service_id, provider_cfg.ref)
        if key not in self._access_instances:
            id = provider_cfg.id or (provider_cfg.name if shared else f"{service_id}.{provider_cfg.name}")
            provider = self._platform.configuration.access.create_authentication_provider(
                provider_cfg.provider_type, provider_cfg.token_type, provider_cfg.token_security, provider_cfg.ip,
                provider_cfg.timeout, id)
            self._access_instances[key] = provider
            self._provider_instances.setdefault(provider_cfg.ref, []).append(provider)
        return self._access_instances[key]

    def _authorization_of(self, auth_cfg: Union[str, AuthorizationConfig, FederatedAuthorizationConfig],
                          service_id: str) -> Authorization:
        """The authorization of a service, its own."""
        auth_cfg = self._config(auth_cfg)
        if not isinstance(auth_cfg, (AuthorizationConfig, FederatedAuthorizationConfig)):
            raise ConfigurationError(f"Wrong object type provided instead of (Federated)AuthorizationConfig: "
                                     f"{type(auth_cfg).__name__}")
        key = (service_id, auth_cfg.ref)
        if key not in self._access_instances:
            id = auth_cfg.id or f"{service_id}.{auth_cfg.name}"
            access = self._platform.configuration.access
            if isinstance(auth_cfg, FederatedAuthorizationConfig):
                authorization = access.create_authorization(auth_cfg.identity, auth_cfg.access_level, id,
                                                            auth_cfg.nodes, auth_cfg.services)
            else:
                # Without nodes and services, it is a template of the authorizations created on authentication
                authorization = access.create_authorization(auth_cfg.identity, auth_cfg.access_level, id)
            self._access_instances[key] = authorization
        return self._access_instances[key]

    def _token_for(self, provider_cfg: AuthenticationProviderConfig, provider: AuthenticationProvider,
                   identity: str) -> None:
        """A token for an identity, registered with a provider. Its content is the same for all instances of the
        provider's configuration: a credential set up on every service that uses it."""
        token_id = f"{provider.id}.{identity}"
        if token_id in self._obj_refs:
            return
        key = (provider_cfg.ref, identity)
        token = self._platform.configuration.access.create_authentication_token(
            type=provider_cfg.token_type, security=provider_cfg.token_security, identity=identity,
            is_local=provider_cfg.provider_type == AuthenticationProviderType.LOCAL, id=token_id)
        if key in self._token_contents:
            token._set_content(self._token_contents[key])
        else:
            self._token_contents[key] = token._content_value
        self._platform.configuration.access.register_authentication_token(provider, token)

    def _scheme_of(self, scheme_cfg: Union[str, AccessSchemeConfig], service_id: str) -> AccessScheme:
        """The access scheme of a service, its own, with its local providers and authorizations."""
        scheme_cfg = self._config(scheme_cfg)
        key = (service_id, scheme_cfg.ref)
        if key not in self._access_instances:
            access = self._platform.configuration.access
            scheme = access.create_access_scheme(scheme_cfg.id or f"{service_id}.{scheme_cfg.name}")
            self._access_instances[key] = scheme

            providers = []
            for provider_cfg in scheme_cfg.authentication_providers:
                provider_cfg = self._config(provider_cfg)
                provider = self._provider_of(provider_cfg, service_id)
                access.add_provider_to_scheme(provider, scheme)
                providers.append((provider_cfg, provider))

            # One token per provider and identity, with a predictable ID, so that it can be obtained by
            # get_object_by_id
            for auth_cfg in self._config(scheme_cfg.authorization_domain).authorizations:
                authorization = self._authorization_of(auth_cfg, service_id)
                for provider_cfg, provider in providers:
                    self._token_for(provider_cfg, provider, authorization.identity)
                access.add_authorization_to_scheme(authorization, scheme)
        return self._access_instances[key]

    def _stored_credential(self, item: Union[str, AuthorizationConfig, FederatedAuthorizationConfig,
                                             AuthenticationTokenConfig], service_id: str) -> Any:
        """A credential stored in a service: an authorization, the service's own, or a token configured on its own,
        which is one token everywhere."""
        item = self._config(item)
        if isinstance(item, AuthenticationTokenConfig):
            return self._configured_token(item)
        return self._authorization_of(item, service_id)

    def _configured_token(self, token_cfg: AuthenticationTokenConfig) -> AuthenticationToken:
        """A token configured on its own, created once."""
        if token_cfg.ref not in self._access_instances:
            provider_types = {self._refs[ref].token_type for ref in token_cfg.providers if ref in self._refs}
            if len(provider_types) > 1:
                raise ConfigurationError(f"The authentication token '{token_cfg.id}' is bound to providers of "
                                         f"different token types: {', '.join(str(t) for t in provider_types)}.")
            if not provider_types:
                raise ConfigurationError(f"Authentication token '{token_cfg.id}' refers to the authentication "
                                         f"providers {token_cfg.providers}, which no service uses.")
            self._access_instances[token_cfg.ref] = self._platform.configuration.access.create_authentication_token(
                type=provider_types.pop(), security=AuthenticationTokenSecurity.OPEN, identity=token_cfg.identity,
                is_local=True, id=token_cfg.id)
        return self._access_instances[token_cfg.ref]

    def _register_configured_token(self, token_cfg: AuthenticationTokenConfig) -> None:
        """A token configured on its own: the agent's credential, one token registered with every instance of the
        providers it names."""
        for provider_ref in token_cfg.providers:
            provider_cfg: Optional[AuthenticationProviderConfig] = self._refs.get(provider_ref)
            # Providers are instantiated only for the services that use them
            if not provider_cfg or not self._provider_instances.get(provider_cfg.ref):
                name = (provider_cfg.id or provider_cfg.name) if provider_cfg else provider_ref
                raise ConfigurationError(f"Authentication token '{token_cfg.id}' refers to the authentication "
                                         f"provider '{name}', which no service uses.")

            token = self._configured_token(token_cfg)
            for provider in self._provider_instances[provider_cfg.ref]:
                self._platform.configuration.access.register_authentication_token(provider, token)

    def _create_data(self, data_cfg: DataConfig, owner_id: str, node: Optional[Node]) -> Data:
        """Data of a service or a volume, its own. Without an ID in the configuration, it is derived from the owner. The
        owner of data on no node, i.e., in a shared volume, must be foreign."""
        id = data_cfg.id or f"{owner_id}.{data_cfg.name}"
        if node is None and not data_cfg.foreign_owner:
            raise ConfigurationError(f"The data '{id}' is in a shared volume, which is on no node, so its owner must "
                                     f"be given by foreign_owner.")
        identities = self._platform._identity_configuration
        scope = identities.node_scope(node) if node else None
        owner = self._owner(data_cfg, id, node)
        if isinstance(owner, str):
            owner = identities.resolve(scope, owner)
        access = {}
        for entry in data_cfg.access:
            entry = self._config(entry)
            access[self._principal_of(entry.subject, scope, id)] = entry.rights
        return create_data_from_config(self._platform, data_cfg, id, owner, access)

    def _owner(self, cfg: Union[ActiveServiceConfig, PassiveServiceConfig, DataConfig], id: str,
               node: Optional[Node]) -> Union[Identity, str]:
        """The owner of a service or data: a foreign identity, or a name in the node's scope. Exactly one of them."""
        if cfg.owner and cfg.foreign_owner:
            raise ConfigurationError(f"'{id}' has both an owner and a foreign owner; they are mutually exclusive.")
        if cfg.foreign_owner:
            return self._principal_of(cfg.foreign_owner, None, id)
        if not cfg.owner:
            raise ConfigurationError(f"'{id}' has neither an owner nor a foreign owner.")
        return cfg.owner

    def _principal_of(self, cfg: Union[str, IdentityConfig, GroupConfig], scope: Optional[Scope],
                      user: str) -> Union[Identity, Group]:
        """The identity or group created from a configuration: Everyone, the one in the given scope, or the only one."""
        cfg = self._config(cfg)
        if cfg.ref == EVERYONE.ref:
            return self._platform.configuration.identity.everyone
        instances = self._principal_instances.get(cfg.ref, [])
        in_scope = [i for i in instances if scope is not None and i.scope is scope]
        if in_scope:
            return in_scope[0]
        if len(instances) != 1:
            where = "isn't in any scope" if not instances else f"is in {len(instances)} scopes"
            raise ConfigurationError(f"'{user}' refers to '{cfg.name}', which {where}, so it can't be referred to.")
        return instances[0]

    def _create_identities(self, scope: Scope, identities: List[Union[str, IdentityConfig]]) -> None:
        """Creates the configured identities of a scope."""
        configuration = self._platform.configuration.identity
        for identity_cfg in identities:
            identity_cfg = self._config(identity_cfg)
            try:
                identity = configuration.create_identity(scope, identity_cfg.name, identity_cfg.identifier,
                                                         identity_cfg.state == IdentityState.ENABLED)
                configuration.set_privileges(identity, identity_cfg.privileges)
                # A deleted one leaves only its identifier, for what refers to it by foreign_owner
                if identity_cfg.state == IdentityState.DELETED:
                    configuration.delete_identity(identity)
            except ValueError as e:
                raise ConfigurationError(f"Identity '{identity_cfg.name}': {e}")
            self._principal_instances.setdefault(identity_cfg.ref, []).append(identity)

    def _create_groups(self, scope: Scope, groups: List[Union[str, GroupConfig]]) -> None:
        """Creates the configured groups of a scope, then their members, which can be groups of the same scope."""
        configuration = self._platform.configuration.identity
        created = []
        for group_cfg in groups:
            group_cfg = self._config(group_cfg)
            if group_cfg.ref == EVERYONE.ref:
                raise ConfigurationError("Everyone is a well-known group, the same in every scope; it isn't configured "
                                         "in one.")
            try:
                group = configuration.create_group(scope, group_cfg.name, group_cfg.identifier)
                configuration.set_privileges(group, group_cfg.privileges)
            except ValueError as e:
                raise ConfigurationError(f"Group '{group_cfg.name}': {e}")
            self._principal_instances.setdefault(group_cfg.ref, []).append(group)
            created.append((group_cfg, group))
        for group_cfg, group in created:
            for member_cfg in group_cfg.members:
                try:
                    configuration.add_member(group, self._principal_of(member_cfg, scope, group_cfg.name))
                except ValueError as e:
                    raise ConfigurationError(f"Group '{group_cfg.name}': {e}")

    def _create_principals(self, scope: Scope, identities: List[Union[str, IdentityConfig]],
                           groups: List[Union[str, GroupConfig]], anonymous_access: bool) -> None:
        """The identities and groups of a scope, and its policy on anonymous access."""
        self._create_identities(scope, identities)
        self._create_groups(scope, groups)
        self._platform.configuration.identity.set_anonymous_access(scope, anonymous_access)

    def _scope_of(self, scope_cfg: Union[str, ScopeConfig]) -> Scope:
        """A shared scope, created from its configuration."""
        return self._scope_instances[self._config(scope_cfg).ref]

    def _create_scopes(self) -> None:
        """Creates the shared scopes with their identities, then the trust between them."""
        for scope_cfg in self._scopes:
            if scope_cfg.type not in (ScopeType.DOMAIN, ScopeType.SITE):
                raise ConfigurationError(f"The scope '{scope_cfg.id or scope_cfg.name}' is of the type "
                                         f"{scope_cfg.type.name}; only domains and sites are configured on their own.")
            scope = self._platform.configuration.identity.create_scope(scope_cfg.type, scope_cfg.name, scope_cfg.id)
            self._scope_instances[scope_cfg.ref] = scope
        # Groups can have members of the scopes they trust, so the trust comes before them
        for scope_cfg in self._scopes:
            for trusted in scope_cfg.trusts:
                self._platform.configuration.identity.add_trust(self._scope_of(scope_cfg), self._scope_of(trusted))
        for scope_cfg in self._scopes:
            self._create_identities(self._scope_of(scope_cfg), scope_cfg.identities)
        for scope_cfg in self._scopes:
            scope = self._scope_of(scope_cfg)
            self._create_groups(scope, scope_cfg.groups)
            self._platform.configuration.identity.set_anonymous_access(scope, scope_cfg.anonymous_access)

    def _create_node_identities(self, node_cfg: NodeConfig, node: Node) -> None:
        """The node's local accounts and the scopes it trusts, before anything on the node refers to them."""
        scope = self._platform.configuration.identity.scope_of(node)
        for trusted in node_cfg.trusts:
            self._platform.configuration.identity.add_trust(scope, self._scope_of(trusted))
        self._create_principals(scope, node_cfg.identities, node_cfg.groups, node_cfg.anonymous_access)

    def _create_active_service(self, service_cfg: ActiveServiceConfig, node: Node) -> Service:
        """Creates an active service of a node and adds it there."""
        owner = self._owner(service_cfg, service_cfg.id or service_cfg.name, node)
        try:
            s = self._platform.configuration.service.create_active_service(service_cfg.type, owner, service_cfg.name,
                                                                           node, service_cfg.access_level,
                                                                           service_cfg.configuration, service_cfg.id)
        except ValueError as e:
            raise ConfigurationError(str(e))
        self._platform.configuration.node.add_service(node, s)
        return s

    def _create_passive_service(self, service: PassiveServiceConfig, node: Node) -> Service:
        """Creates a passive service of a node. Without an ID in the configuration, it is derived from the node."""
        node_id = NodeImpl.cast_from(node).id
        service_id = service.id or f"{node_id}.{service.name}"
        s = self._platform.configuration.service.create_passive_service(service.name,
                                                                        self._owner(service, service_id, node),
                                                                        service.version, service.local,
                                                                        service.access_level, service_id)

        # The service's own users and groups, in its own scope
        if service.identities or service.groups:
            scope = self._platform._identity_configuration.service_scope(s)
            self._create_principals(scope, service.identities, service.groups, False)
        # This was pre-split managed in _run method of the environment, but as PassiveServiceImpl is now
        # platform-specific, there is no clear way to set it there.
        PassiveServiceImpl.cast_from(s.passive_service).set_state(ServiceState.RUNNING)

        # The service's own data
        for d in service.public_data:
            self._platform.configuration.service.public_data(s.passive_service).append(
                self._create_data(d, service_id, node))
        for d in service.private_data:
            self._platform.configuration.service.private_data(s.passive_service).append(
                self._create_data(d, service_id, node))
        for a in service.public_authorizations:
            self._platform.configuration.service.public_authorizations(s.passive_service).append(
                self._stored_credential(a, service_id))
        for a in service.private_authorizations:
            self._platform.configuration.service.private_authorizations(s.passive_service).append(
                self._stored_credential(a, service_id))

        for p in service.parameters:
            self._platform.configuration.service.set_service_parameter(s.passive_service, p[0], p[1])

        # A copy, so that services sharing an object in the configuration don't modify each other's properties.
        self._platform.configuration.service.properties(s.passive_service).update(deepcopy(service.properties))

        for mount in service.mounts:
            self._platform.configuration.data.mount(self._volume_of(mount.volume, node), mount.path, mount.read_only,
                                                    service=s)

        for scheme in service.access_schemes:
            self._platform.configuration.service.set_scheme(s.passive_service, self._scheme_of(scheme, service_id))

        for prov in service.authentication_providers:
            self._platform.configuration.service.provides_auth(s, self._provider_of(prov, service_id))

        return s

    def _add_traffic_processors(self, node: Node, processors: List[Union[ActiveServiceConfig, FirewallConfig]],
                                firewall_id: str = "") -> None:
        """Creates the traffic processors of a node."""
        for processor_cfg in processors:
            if isinstance(processor_cfg, ActiveServiceConfig):
                owner = self._owner(processor_cfg, processor_cfg.id or processor_cfg.name, node)
                s = self._platform.configuration.service.create_active_service(processor_cfg.type, owner,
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
            AuthenticationTokenConfig: self._authentication_tokens,
            ScopeConfig: self._scopes,
            IdentityConfig: self._identities,
            GroupConfig: self._groups,
            AccessConfig: self._access_entries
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
        # 0) Shared scopes, with their identities
        # 1) Shared volumes and exploits
        # 2) (Passive services are created with their nodes, each with its own access schemes, local providers,
        #    authorizations and data)
        # 3) Interfaces
        # 4) Nodes, routers and switches, with their identities and services, then the tokens configured on their own
        # 5) Connections, then what needs the whole topology (addresses behind switches)

        # 0) Shared scopes, before anything refers to their identities
        self._create_scopes()

        # 1) Shared volumes and exploits
        # Data and volumes are created with the services and nodes that use them, except a shared volume: it exists even
        # if nothing mounts it yet
        for volume_cfg in self._volumes:
            if volume_cfg.shared:
                self._volume_of(volume_cfg, None)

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
            self._create_node_identities(node, n)
            for i in node.interfaces:
                obj_i = self._obj_refs[i.id]
                self._platform.configuration.node.add_interface(n, obj_i, obj_i.index)

            for mount in node.mounts:
                self._platform.configuration.data.mount(self._volume_of(mount.volume, n), mount.path,
                                                        mount.read_only, node=n)

            # A passive service configured on several nodes is a service on each of them
            for service in node.passive_services:
                try:
                    self._platform.configuration.node.add_service(n, self._create_passive_service(service, n))
                except ValueError as e:
                    raise ConfigurationError(str(e))

            for service_cfg in node.active_services:
                s = self._create_active_service(service_cfg, n)
                # A wrapper is a service on the same node, joined to the service before either starts. Its type can be
                # checked only once it is created: it is the class the type's creation function gives.
                if service_cfg.wrapper:
                    w = self._create_active_service(service_cfg.wrapper, n)
                    if not isinstance(w.active_service, ActiveServiceWrapper):
                        raise ConfigurationError(f"The wrapper '{ServiceImpl.cast_from(w).id}' of the service "
                                                 f"'{ServiceImpl.cast_from(s).id}' is of the type "
                                                 f"'{service_cfg.wrapper.type}', which doesn't implement "
                                                 f"ActiveServiceWrapper.")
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

        # Tokens configured on their own are registered with every instance of their providers, so they exist only now
        for token_cfg in self._authentication_tokens:
            self._register_configured_token(token_cfg)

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
