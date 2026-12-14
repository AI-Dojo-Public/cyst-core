from dataclasses import dataclass, field
from deprecated.sphinx import versionadded
from typing import List, Union
from uuid import uuid4

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.logic.identity import IdentityState, ScopeType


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

    :param id: Not used: an identity has no ID of its own; it is its scope and its identifier.
    :type id: str
    """
    name: str
    identifier: str = ""
    state: IdentityState = IdentityState.ENABLED
    ref: str = field(default_factory=lambda: str(uuid4()))
    id: str = ""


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

    :param trusts: The scopes whose identities this scope accepts. Trust is not transitive.
    :type trusts: List[Union[ScopeConfig, str]]

    :param name: The name of the scope, as it is visible, e.g., a domain's name.
    :type name: str
    """
    type: ScopeType
    identities: List[Union[IdentityConfig, str]] = field(default_factory=list)
    trusts: List[Union['ScopeConfig', str]] = field(default_factory=list)
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__scope"
    id: str = ""
