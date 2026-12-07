from copy import copy
from dataclasses import dataclass, field
from enum import IntEnum
from typing import List, Optional, Union, Tuple
from uuid import uuid4

from netaddr import IPAddress
from serde import serialize, coerce
from serde.compat import typename

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.logic.access import AccessLevel, AuthenticationTokenSecurity, AuthenticationTokenType, \
                                  AuthenticationProviderType
from cyst.api.utils.duration import Duration, secs
from cyst.api.utils.serialization import duration_field


@serialize(type_check=coerce)
@dataclass
class AuthorizationConfig(ConfigItem):
    """ Configuration of a local authorization.

    This configuration is used as a template to produce authorization tokens after successful authentication.

    :param identity: An identity, who this authorization relates to.
    :type identity: str

    :param access_level: An access level of this particular authorization
    :type access_level: AccessLevel
    """
    identity: str
    access_level: AccessLevel
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__authorization"
    id: str = ""


@serialize(type_check=coerce)
@dataclass
class FederatedAuthorizationConfig(ConfigItem):
    """ Configuration of a federated authorization.

    Unlike local authorization a federated authorization can span multiple services and nodes.

    This configuration is used as a template to produce authorization tokens after successful authentication.

    :param identity: An identity, who this authorization relates to.
    :type identity: str

    :param access_level: An access level of this particular authorization
    :type access_level: AccessLevel

    :param nodes: A list of node IDs this authorization applies to, or ["*"] for all nodes.
    :type nodes: List[str]

    :param services: A list of service names this authorization applies to, on any of the nodes, or ["*"] for all
        services. Names, not IDs: the authorization applies to a listed service on every listed node that has it.
    :type services: List[str]
    """
    identity: str
    access_level: AccessLevel
    nodes: List[str]
    services: List[str]
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__authorization"
    id: str = ""


class AuthorizationDomainType(IntEnum):
    """ Specification of an authorization domain type.

    :LOCAL: Local domain (confined to one node and service)
    :FEDERATED: Federated domain (can span multiple nodes and services)
    """
    LOCAL = 0,
    FEDERATED = 1


@serialize(type_check=coerce)
@dataclass
class AuthorizationDomainConfig(ConfigItem):
    """ Configuration of an authorization domain.

    An authorization domain represents a collection of authorizations, which can then be associated with access scheme.

    :param type: A type of the domain.
    :type type: AuthorizationDomainType

    :param authorizations: A list of authorization configurations
    :type authorizations: List[Union[AuthorizationConfig, FederatedAuthorizationConfig]]
    """
    type: AuthorizationDomainType
    authorizations: List[Union[AuthorizationConfig, FederatedAuthorizationConfig]]
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__authorization_domain"
    id: str = ""


@serialize(type_check=coerce)
@dataclass
class AuthenticationProviderConfig(ConfigItem):
    """ Configuration of an authentication provider

    Authentication provider represents an authentication mechanism that can be employed in services via the access
    scheme mechanism.

    :param provider_type: The type of authentication provider.
    :type provider_type: AuthenticationProviderType

    :param token_type: The type of tokens that are employed by this authentication provider.
    :type token_type: AuthenticationTokenType

    :param token_security: Security mechanism applied to stored tokens.
    :type token_security: AuthenticationTokenSecurity

    :param ip: An optional IP address, which is intended for remote or federated providers. It represents an IP address
        where this provider can be accessed.
    :type ip: Optional[IPAddress]

    :param timeout: How long, in the platform's time, an authentication exchange can take from its initiation before
        the attempt is discarded as unsuccessful.
    :type timeout: Duration
    """
    provider_type: AuthenticationProviderType
    token_type: AuthenticationTokenType
    token_security: AuthenticationTokenSecurity
    ip: Optional[IPAddress] = field(default=None, metadata={
        'serde_serializer': lambda x: {"cls_type": typename(type(x)), "value": str(x)},
    })
    timeout: Duration = duration_field(default=secs(0))
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__authentication_provider"
    id: str = ""


@serialize(type_check=coerce)
@dataclass
class AuthenticationTokenConfig(ConfigItem):
    """ Configuration of an authentication token.

    The token represents a concrete piece of authentication. It can be tied to an identity (such as a combination of
    username and password), or it can be only the password, PIN, etc.

    One token can belong to multiple authentication providers, as is the case with password sharing.

    :param identity: The identity of a user this token is tied to.
    :type identity: str | None

    :param providers: A list of authentication providers this token works on, or their refs.
    :type providers: List[str | AuthenticationProviderConfig]
    """
    identity: str | None
    providers: List[str | AuthenticationProviderConfig]
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__authentication_token"
    id: str = ""


@serialize(type_check=coerce)
@dataclass
class AccessSchemeConfig(ConfigItem):
    """ Configuration of an access scheme.

    An access scheme is a combination of authentication providers, which use a supplied authorization domain. An access
    scheme provides means to describe multiple authentication scheme within one service or multi-factor authentication.

    Example:

    .. code-block:: python

        ssh_password = AuthenticationProviderConfig(
            provider_type=AuthenticationProviderType.LOCAL,
            token_type=AuthenticationTokenType.PASSWORD,
            token_security=AuthenticationTokenSecurity.SEALED,
            timeout=secs(30)
        )

        PassiveServiceConfig(
            ...
            authentication_providers=[ssh_password],
            access_schemes=[AccessSchemeConfig(
                authentication_providers=[ssh_password],    # or [ssh_password.ref]
                authorization_domain=AuthorizationDomainConfig(
                    type=AuthorizationDomainType.LOCAL,
                    authorizations=[
                        AuthorizationConfig("user1", AccessLevel.LIMITED, id="ssh_auth_1"),
                        AuthorizationConfig("user2", AccessLevel.LIMITED, id="ssh_auth_2"),
                        AuthorizationConfig("root", AccessLevel.ELEVATED)
                    ]
                )
            )],
            ...
        )

    :param authentication_providers: A list of authentication providers or their refs.
    :type authentication_providers: List[Union[AuthenticationProviderConfig, str]]

    :param authorization_domain: A domain from which authorization tokens are created after successful authentication.
    :type authorization_domain: Union[AuthorizationDomainConfig, str]
    """
    authentication_providers: List[Union[AuthenticationProviderConfig, str]]
    authorization_domain: Union[AuthorizationDomainConfig, str]
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__access_scheme"
    id: str = ""
