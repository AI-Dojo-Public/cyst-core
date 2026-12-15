from dataclasses import dataclass, field
from deprecated.sphinx import versionadded
from typing import List, Optional, Union
from uuid import uuid4

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.configuration.logic.access import AuthenticationProviderConfig, CredentialConfig
from cyst.api.logic.access import AccessLevel
from cyst.api.logic.identity import GrantProof, IdentityState, ScopeType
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


@versionadded(version="0.7.0")
@dataclass
class InboxConfig(ConfigItem):
    """ Configuration of an inbox of an identity: a place where data arrives for it, e.g., one-time proofs of its
    logins, delivered by the providers whose verification is DELIVERED. It is configured with the node that holds it,
    e.g., a phone or a mail server, and it is known by an opaque address, e.g., a phone number, an email address, or
    an app's installation. A credential selects the inbox its proofs go to by the address.

    A delivered proof is created as data under the path, owned by the identity whose login it is, and readable by every
    identity holding the inbox: a context of any of them on the node can read it, and so can privileged contexts there.

    An inbox is identified by its name within its node. Inboxes configured with the same name on the same node are one
    inbox, shared by the identities configuring it, e.g., a helpdesk mailbox; they must agree on the path. The name is
    generated, and so unique, unless given.

    :param identity: The identity holding the inbox, inline or by its ref. An identity configured in several scopes is
        the one in the node's scope; otherwise it must be in exactly one scope.
    :type identity: Union[IdentityConfig, str]

    :param address: The address the identity's inbox is known by.
    :type address: str

    :param path: The path of the inbox, as the node sees it, e.g., "/var/mail/alice". A volume must be mounted there.
    :type path: str

    :param name: The name of the inbox within its node; the same name is the same inbox.
    :type name: str
    """
    identity: Union[IdentityConfig, str]
    address: str
    path: str
    name: str = "__inbox"
    ref: str = field(default_factory=lambda: str(uuid4()))
    id: str = ""


@versionadded(version="0.7.0")
@dataclass
class IdentityGrantConfig(ConfigItem):
    """ Configuration of an identity grant of a scope: who may assume which identity, and with whose proof, e.g., a
    line of sudoers. Every assumption of an identity goes through a grant. A node's scope has a default grant, unless
    configured otherwise: anyone may assume any of its identities with that identity's proof, as su allows. It is
    configured with the scope: a node's in :class:`cyst.api.configuration.network.node.NodeConfig`, a shared one's in
    :class:`ScopeConfig`, which has no default.

    :param subject: Who may assume it: an identity or a group, inline or by its ref, e.g., :data:`EVERYONE`. One
        configured in several scopes is the one in this scope; otherwise it must be in exactly one scope.
    :type subject: Union[IdentityConfig, GroupConfig, str]

    :param target: Which identity: one of the scope, inline or by its ref, or None for any.
    :type target: Optional[Union[IdentityConfig, str]]

    :param proof: Whose proof it requires: TARGET, of the identity assumed, SUBJECT, of the identity assuming it, or
        NONE.
    :type proof: GrantProof
    """
    subject: Union[IdentityConfig, GroupConfig, str]
    target: Optional[Union[IdentityConfig, str]] = None
    proof: GrantProof = GrantProof.TARGET
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__grant"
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

    :param grants: The scope's identity grants, e.g., who may assume a domain's service accounts.
    :type grants: List[Union[IdentityGrantConfig, str]]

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
    grants: List[Union[IdentityGrantConfig, str]] = field(default_factory=list)
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__scope"
    id: str = ""
