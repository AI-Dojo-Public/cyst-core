from dataclasses import dataclass, field
from typing import FrozenSet

from deprecated.sphinx import versionadded

from cyst.api.logic.access import AccessLevel


#: The privilege to read any data, regardless of its access list, e.g., of a backup operator.
DATA_READ_ANY = "data:read_any"

#: The privilege to create, change, or delete any data, regardless of its access list.
DATA_WRITE_ANY = "data:write_any"

#: The privilege to manage the identities of a scope: to create, change, and delete identities and groups, their
#: memberships, privileges, and credentials, e.g., of an account operator. See
#: :class:`cyst.api.environment.configuration.IdentityConfiguration`.
IDENTITY_MANAGE = "identity:manage"


@versionadded(version="0.7.0")
@dataclass(frozen=True)
class Privileges:
    """
    Privileges within a scope, held by an identity or a group: what they may do that isn't about any one object.

    Privileges are a hierarchy of names, where holding a name implies everything below it. Its fixed levels are those
    of :class:`cyst.api.logic.access.AccessLevel`:

    - NONE: no privileges, not even those of an ordinary account. What objects grant to anyone still applies.
    - LIMITED: the baseline of an ordinary account, what every user has by being one.
    - ELEVATED: the administrator of the scope, the top. It is the top, not the sum of the known names, so it implies
      even names that behavioral models add later.

    Finer privileges lie between LIMITED and ELEVATED, e.g., :data:`DATA_READ_ANY`. Their names are namespaced, as the
    IDs of actions are, e.g., "data:read_any", and a name implies the names that extend it by further segments, e.g.,
    "data:read_any" implies "data:read_any:logs". They are held from either end:

    - extending LIMITED: the level is LIMITED and the names are granted, e.g., a backup operator,
    - restricting ELEVATED: the level is ELEVATED and the names are excluded, e.g., root with capabilities dropped.

    Granted names go only with LIMITED, and excluded names only with ELEVATED.

    :param level: The level.
    :type level: AccessLevel

    :param granted: The finer privileges granted above LIMITED.
    :type granted: FrozenSet[str]

    :param excluded: The finer privileges excluded from ELEVATED.
    :type excluded: FrozenSet[str]
    """
    level: AccessLevel = AccessLevel.LIMITED
    granted: FrozenSet[str] = field(default_factory=frozenset)
    excluded: FrozenSet[str] = field(default_factory=frozenset)
