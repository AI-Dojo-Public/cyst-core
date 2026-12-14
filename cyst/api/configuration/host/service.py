from dataclasses import dataclass, field
from deprecated.sphinx import versionchanged
from flags import Flags
from typing import Optional, Dict, Any, List, Union, Tuple
from uuid import uuid4


from cyst.api.configuration.configuration import ConfigItem
from cyst.api.configuration.host.deployment import DeploymentHookConfiguration
from cyst.api.configuration.logic.access import AuthorizationConfig, AccessSchemeConfig, AuthenticationProviderConfig, AuthenticationTokenConfig
from cyst.api.configuration.logic.data import DataConfig, MountConfig
from cyst.api.configuration.logic.identity import GroupConfig, IdentityConfig

from cyst.api.logic.access import AccessLevel


class ServiceParameter(Flags):
    """
    Service parameter represents a domain of parametrization for passive services.

    Values
        :ENABLE_SESSION: A service can be a destination of a session, e.g., SSH or VPN tunnel, or HTTP server.
            Possible values: True|False
        :SESSION_ACCESS_LEVEL: An access level of a session when it is established. This can be different from the
            service access level, e.g., SSH daemon has an elevated service access level, but its sessions are always
            limited. Possible values: the domain of cyst.api.logic.access.AccessLevel.
    """
    ENABLE_SESSION = ()
    SESSION_ACCESS_LEVEL = ()


@versionchanged(version="0.7.0", reason="Added the deployment hook, the wrapper, and foreign_owner.")
@dataclass
class ActiveServiceConfig(ConfigItem):
    """ A configuration for an Active service.

    :param type: The type of the service: the name its :class:`cyst.api.host.service.ActiveServiceDescription` is
        registered under. It selects the class that is instantiated; many services can have the same type.
    :type type: str

    :param name: The name of the service on its node, unique there. Messages are addressed to it, together with the
        node's IP address. It currently plays the role of a port; in future releases, a service will have a list of
        open ports.
    :type name: str

    :param owner: The owner of the service, i.e., the identity it runs as, by its name in the node's scope. If the node
        doesn't configure it, it is created there. Mutually exclusive with foreign_owner; empty if that is given.
    :type owner: str

    :param access_level: The access level of the service, i.e., the resources the service can access.
    :type access_level: AccessLevel

    :param configuration: A dictionary of any parameters configuring the behavior of the service.

        The configuration is strictly service-dependent and there is no common configuration. For possible values
        consult service documentation.
    :type configuration: Optional[Dict[str, Any]]

    :param deployment_hook: The deployment hook that prepares the service's infrastructure before its run() is
        called, inline or by its ref. It must cover the service's type and provide every capability the service
        requires. None if the service requires no capability; otherwise None is an error, and so is a hook for a
        service that requires none. Configuring it fails if the hook can't prepare the infrastructure.
    :type deployment_hook: Optional[Union[str, DeploymentHookConfiguration]]

    :param wrapper: The wrapper that receives the service's messages, inline or by its ref (see
        :class:`cyst.api.host.service.ActiveServiceWrapper`). Its type must implement the wrapper interface, and it is
        created on the same node as the service, with its own name and ID. A wrapper can't have a wrapper of its own,
        and only a service on a node can have one.
    :type wrapper: Optional[Union[str, ActiveServiceConfig]]

    :param id: The ID of the service, unique in the run, see :class:`cyst.api.configuration.configuration.ConfigItem`.
        If empty, it is derived as `<node ID>.<name>`.
    :type id: str

    :param foreign_owner: The owner of the service if it is an identity of another scope, which the node's scope
        trusts, e.g., a domain service account; inline or by its ref. Mutually exclusive with owner.
    :type foreign_owner: Optional[Union[IdentityConfig, str]]
    """
    type: str
    name: str
    owner: str
    access_level: AccessLevel
    configuration: Optional[Dict[str, Any]] = None
    deployment_hook: Optional[Union[str, DeploymentHookConfiguration]] = None
    wrapper: Optional[Union[str, 'ActiveServiceConfig']] = None
    foreign_owner: Optional[Union[IdentityConfig, str]] = None
    id: str = ""
    ref: str = field(default_factory=lambda: str(uuid4()))


@versionchanged(version="0.7.0", reason="Added identities, groups, and foreign_owner.")
@dataclass
class PassiveServiceConfig(ConfigItem):
    """ A configuration for a Passive service.

        Any configuration parameter in the form Union[...Config, str] means that the parameter can be specified either
        inline, or can be referenced by its ref. This enables a better structuring of a code.

    :param name: The name of the service on its node, unique there. Unlike an active service's, it has a second role:
        it is also the product the service is, e.g., "openssh", and exploits apply to services by their name and
        version. So two services susceptible to the same exploit should have the same name. Messages are addressed to
        it, together with the node's IP address; it currently plays the role of a port.
    :type name: str

    :param owner: The owner of the service, i.e., the identity it runs as, by its name in the node's scope. If the node
        doesn't configure it, it is created there. Mutually exclusive with foreign_owner; empty if that is given.
    :type owner: str

    :param version: A version of the service.

        The version specifier should follow semantic versioning scheme. Otherwise unintended consequences will occur.
        The version is also used to evaluate applicability of exploits.
    :type version: str

    :param local: Availability of the service across the network.

        If TRUE, the service does not have associated network port and can't be accessed remotely.
        If FALSe, the service does have a network port with its name associated and can be accessed, provided the
        routing enables it.
    :type local: bool

    :param access_level: The access level of the service.
        If the service is successfully compromised, then this will be the access level that the attacker will be able to
        use.
    :type access_level: AccessLevel

    :param authentication_providers: A set of authentication providers that the service uses.

        Example:

        .. code-block:: python

            local_password_auth = AuthenticationProviderConfig(
                provider_type=AuthenticationProviderType.LOCAL,
                token_type=AuthenticationTokenType.PASSWORD,
                token_security=AuthenticationTokenSecurity.SEALED,
                timeout=secs(30)
            )

            c = PassiveServiceConfig(
                ...
                authentication_providers=[local_password_auth("openssh_local_pwd_auth")],
                ...
            )

    :type authentication_providers: List[Optional[Union[AuthenticationProviderConfig, str]]]

    :param access_schemes: A set of schemes for accessing the service.

        An access scheme consists of authentication providers and authorization domains. For the complete logic behind
        authentication and authorization, see developer documentation.

        Example:

        .. code-block:: python

            access_schemes=[AccessSchemeConfig(
                authentication_providers=["openssh_local_pwd_auth"],
                authorization_domain=AuthorizationDomainConfig(
                    type=AuthorizationDomainType.LOCAL,
                    authorizations=[
                        AuthorizationConfig("user1", AccessLevel.LIMITED, id="ssh_auth_1"),
                        AuthorizationConfig("user2", AccessLevel.LIMITED, id="ssh_auth_2"),
                        AuthorizationConfig("root", AccessLevel.ELEVATED)
                    ]
                )
            )]

    :type access_schemes: List[AccessSchemeConfig]

    :param public_data: A set of data, that can be extracted from the service without authorization.
    :type public_data: List[Union[DataConfig, str]]

    :param private_data: A set of data, that can be extracted from the service with authorization.
    :type private_data: List[Union[DataConfig, str]]

    :param public_authorizations: A set of authentications/authorizations that can be extracted from the service without authorization.

        This function is DEPRECATED, because it does not conform to new authentication/authorization framework, but it
        is currently left here, because some tests still depend on it.
    :type public_authorizations: List[Union[AuthorizationConfig, str]]

    :param public_authorizations: A set of authentications/authorizations that can be extracted from the service with authorization.

        This function is DEPRECATED, because it does not conform to new authentication/authorization framework, but it
        is currently left here, because some tests still depend on it.
    :type public_authorizations: List[Union[AuthorizationConfig, str]]

    :param parameters: A set of parameters for the service.

        The parameters can be chosen from the specific domain of ServiceParameter.

        Example:

        .. code-block:: python

            parameters=[
                (ServiceParameter.ENABLE_SESSION, True),
                (ServiceParameter.SESSION_ACCESS_LEVEL, AccessLevel.LIMITED)
            ],

    :type parameters: List[Tuple[ServiceParameter, Any]]

    :param properties: Parameters of the service for processing by behavioral models. By convention, their names are
        prefixed by the namespace of the behavioral model. Each service gets its own copy, so services sharing an object
        in the configuration don't modify each other's properties.
    :type properties: Dict[str, Any]

    :param mounts: Volumes mounted for this service only, e.g., for a container. The service also sees the mounts of
        its node.
    :type mounts: List[Union[MountConfig, str]]

    :param identities: The service's own users, e.g., the users of a database. If it has any users or groups, the
        service has its own scope, which keeps them.
    :type identities: List[Union[IdentityConfig, str]]

    :param groups: The service's own groups, e.g., the roles of a database, kept in its own scope.
    :type groups: List[Union[GroupConfig, str]]

    :param foreign_owner: The owner of the service if it is an identity of another scope, which the node's scope
        trusts, e.g., a domain service account; inline or by its ref. Mutually exclusive with owner.
    :type foreign_owner: Optional[Union[IdentityConfig, str]]
    """
    name: str
    owner: str
    version: str
    local: bool
    access_level: AccessLevel
    authentication_providers: List[Optional[Union[AuthenticationProviderConfig, str]]] = field(default_factory=lambda: [])
    access_schemes: List[AccessSchemeConfig] = field(default_factory=lambda: [])
    public_data: List[Union[DataConfig, str]] = field(default_factory=lambda: [])
    private_data: List[Union[DataConfig, str]] = field(default_factory=lambda: [])
    public_authorizations: List[Union[AuthorizationConfig, AuthenticationTokenConfig, str]] = field(default_factory=lambda: [])
    private_authorizations: List[Union[AuthorizationConfig, AuthenticationTokenConfig, str]] = field(default_factory=lambda: [])
    parameters: List[Tuple[ServiceParameter, Any]] = field(default_factory=lambda: [])
    properties: Dict[str, Any] = field(default_factory=dict)
    mounts: List[Union[MountConfig, str]] = field(default_factory=list)
    identities: List[Union[IdentityConfig, str]] = field(default_factory=list)
    groups: List[Union[GroupConfig, str]] = field(default_factory=list)
    foreign_owner: Optional[Union[IdentityConfig, str]] = None
    id: str = ""
    ref: str = field(default_factory=lambda: str(uuid4()))
