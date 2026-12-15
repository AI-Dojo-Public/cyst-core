import dataclasses
from deprecated.sphinx import versionchanged
from dataclasses import dataclass, field
from typing import List, Union, Optional
from uuid import uuid4

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.configuration.host.service import ActiveServiceConfig, PassiveServiceConfig
from cyst.api.configuration.logic.data import MountConfig
from cyst.api.configuration.logic.identity import GroupConfig, IdentityConfig, IdentityGrantConfig, InboxConfig, \
    ScopeConfig
from cyst.api.configuration.network.elements import InterfaceConfig
from cyst.api.configuration.network.firewall import FirewallConfig


@versionchanged(version="0.7.0", reason="Added identities, groups, trusts, anonymous_access, inboxes, grants, and "
                                        "default_grants.")
@dataclass
class NodeConfig(ConfigItem):
    """ Configuration for a network node

    A network node is a main building block of simulation topology. It is modelled as a collection of services and a
    set of network interfaces.

    :param active_services: A list of active services running on the node.
    :type active_services: List[Union[ActiveServiceConfig, str]]

    :param passive_services: A list of passive services running on the node.
    :type passive_services: List[Union[PassiveServiceConfig, str]]

    :param traffic_processors: A list of either active services that are acting as traffic processors, or at most one
        firewall.
    :type traffic_processors: Optional[List[Union[FirewallConfig, ActiveServiceConfig, str]]]

    :param shell: A name of a passive service that is designated as a shell. Properties of the shell service determine
        the impact of some exploits, e.g., when related to access rights. Technically, any name could be selected as a
        shell, because the system currently does not check whether the service exists or not.
    :type shell: str

    :param interfaces: A list of interfaces on the node.
    :type interfaces: List[Union[InterfaceConfig, str]]

    :param mounts: Volumes mounted on the node, which all its services see.
    :type mounts: List[Union[MountConfig, str]]

    :param identities: The local accounts of the node, kept in its own scope. The owners of its services and data
        that aren't configured here are created there.
    :type identities: List[Union[IdentityConfig, str]]

    :param groups: The local groups of the node, kept in its own scope.
    :type groups: List[Union[GroupConfig, str]]

    :param trusts: The shared scopes whose identities the node accepts, e.g., the domain it is a member of.
    :type trusts: List[Union[ScopeConfig, str]]

    :param anonymous_access: Whether anonymous callers count as members of Everyone in the node's scope.
    :type anonymous_access: bool

    :param inboxes: The inboxes of identities the node holds, e.g., the mailboxes of a mail server, or the messages
        and the authenticator of a phone.
    :type inboxes: List[Union[InboxConfig, str]]

    :param grants: The identity grants of the node's scope, e.g., its sudoers, added to the default one.
    :type grants: List[Union[IdentityGrantConfig, str]]

    :param default_grants: Whether the node's scope has the default grant: anyone may assume any of its identities with
        that identity's proof, as su allows. Without it, only the configured grants apply, e.g., su restricted to a
        group, as pam_wheel does.
    :type default_grants: bool
    """
    active_services: List[Union[ActiveServiceConfig, str]]
    passive_services: List[Union[PassiveServiceConfig, str]]
    traffic_processors: List[Union[FirewallConfig, ActiveServiceConfig, str]]
    shell: str
    interfaces: List[Union[InterfaceConfig, str]]
    mounts: List[Union[MountConfig, str]] = field(default_factory=list)
    identities: List[Union[IdentityConfig, str]] = field(default_factory=list)
    groups: List[Union[GroupConfig, str]] = field(default_factory=list)
    trusts: List[Union[ScopeConfig, str]] = field(default_factory=list)
    anonymous_access: bool = False
    inboxes: List[Union[InboxConfig, str]] = field(default_factory=list)
    grants: List[Union[IdentityGrantConfig, str]] = field(default_factory=list)
    default_grants: bool = True
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__node"
    id: str = ""
