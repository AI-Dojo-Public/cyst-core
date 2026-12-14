from dataclasses import dataclass, field
from deprecated.sphinx import versionadded
from typing import List, Union
from uuid import uuid4

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.configuration.logic.access import AuthenticationProviderConfig, CredentialConfig
from cyst.api.logic.access import AccessLevel
from cyst.api.logic.identity import IdentityState, ScopeType
from cyst.api.logic.privilege import Privileges


@versionadded(version="0.7.0")
@dataclass
class IdentityConfig(ConfigItem):
    """ Configuration of an identity, i.e., an account in a scope.

    Identities are configured in their scopes: the local accounts of a node in :class:`NodeConfig`, the own users of a
    passive service in :class:`PassiveServiceConfig`, and the identities of a domain or a site in :class:`ScopeConfig`.

    An identity that isn't configured, but is named as an owner of a service or of data, is created in the node's scope.
    Simple scenarios therefore need no identity configuration. An owner of another scope, e.g., a domain account, is
    referred to by the foreign_owner field of the service or the data.

    :param name: The name of the identity within its scope, e.g., "root".
    :type name: str

    :param identifier: The identifier of the identity within its scope, e.g., "0" for root or a SID. If empty, the
        scope assigns one.
    :type identifier: str

    :param state: The state of the identity at the start. A disabled identity exists, but no one can act as it. A
        deleted identity no longer exists, but its identifier stays taken, and what refers to it by foreign_owner is
        orphaned from the start, e.g., data left behind by a former user. It has no name to be referred to by.
    :type state: IdentityState

    :param privileges: The privileges the identity holds in its scope, besides those of its groups.
    :type privileges: Privileges

    :param credentials: The credentials of the identity, registered with the providers that verify its scope.
    :type credentials: List[Union[CredentialConfig, str]]

    :param id: Not used: an identity has no ID of its own; it is its scope and its identifier.
    :type id: str
    """
    name: str
    identifier: str = ""
    state: IdentityState = IdentityState.ENABLED
    privileges: Privileges = field(default_factory=Privileges)
    credentials: List[Union[CredentialConfig, str]] = field(default_factory=list)
    ref: str = field(default_factory=lambda: str(uuid4()))
    id: str = ""


@versionadded(version="0.7.0")
@dataclass
class GroupConfig(ConfigItem):
    """ Configuration of a group in a scope.

    Groups are configured in their scopes, as identities are. A configuration used in several scopes, e.g., in several
    nodes, is a group in each of them.

    :param name: The name of the group within its scope, e.g., "wheel".
    :type name: str

    :param identifier: The identifier of the group within its scope, e.g., a GID or a SID. If empty, the scope assigns
        one.
    :type identifier: str

    :param members: The identities and groups that are its members, inline or by their refs. A member configured in
        several scopes is the one in the group's scope; otherwise it must be in exactly one scope, which the group's
        scope trusts.
    :type members: List[Union[IdentityConfig, GroupConfig, str]]

    :param privileges: The privileges the group gives its members in its scope.
    :type privileges: Privileges

    :param id: Not used: a group has no ID of its own; it is its scope and its identifier.
    :type id: str
    """
    name: str
    identifier: str = ""
    members: List[Union[IdentityConfig, 'GroupConfig', str]] = field(default_factory=list)
    privileges: Privileges = field(default_factory=lambda: Privileges(AccessLevel.NONE))
    ref: str = field(default_factory=lambda: str(uuid4()))
    id: str = ""


#: The well-known group Everyone, for access lists, e.g., ``AccessConfig(subject=EVERYONE, rights=[DataAccess.READ])``,
#: and as a member of groups. It is in no scope's configuration: it is the same in every scope, and its membership is
#: computed.
EVERYONE = GroupConfig("Everyone", ref="__everyone")


@versionadded(version="0.7.0")
@dataclass
class ScopeConfig(ConfigItem):
    """ Configuration of a shared scope: a domain or a site.

    The scopes of nodes and services are not configured on their own; every node has its own scope, and so has every
    passive service that configures identities.

    :param type: The kind of the scope, DOMAIN or SITE.
    :type type: ScopeType

    :param identities: The identities of the scope.
    :type identities: List[Union[IdentityConfig, str]]

    :param groups: The groups of the scope.
    :type groups: List[Union[GroupConfig, str]]

    :param anonymous_access: Whether anonymous callers count as members of Everyone in the scope.
    :type anonymous_access: bool

    :param authorities: The remote or proxy authentication providers that verify the scope's identities, e.g., a
        domain's controller.
    :type authorities: List[Union[AuthenticationProviderConfig, str]]

    :param trusts: The scopes whose identities this scope accepts. Trust is not transitive.
    :type trusts: List[Union[ScopeConfig, str]]

    :param name: The name of the scope, as it is visible, e.g., a domain's name.
    :type name: str
    """
    type: ScopeType
    identities: List[Union[IdentityConfig, str]] = field(default_factory=list)
    groups: List[Union[GroupConfig, str]] = field(default_factory=list)
    trusts: List[Union['ScopeConfig', str]] = field(default_factory=list)
    anonymous_access: bool = False
    authorities: List[Union[AuthenticationProviderConfig, str]] = field(default_factory=list)
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__scope"
    id: str = ""
