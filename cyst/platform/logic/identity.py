from typing import Dict, Generic, Iterable, List, Optional, Set, TypeVar, Union

from cyst.api.logic.access import AccessLevel
from cyst.api.logic.identity import Group, Identity, IdentityState, Scope, ScopeType
from cyst.api.logic.privilege import Privileges


Principal = TypeVar("Principal", 'IdentityImpl', 'GroupImpl')


class _Registry(Generic[Principal]):
    """The identities or the groups of a scope, by their names and by their identifiers. Deleted ones are not among
    them, but their identifiers stay issued, so that the scope never assigns one again by itself."""

    def __init__(self) -> None:
        self._by_name: Dict[str, Principal] = {}
        self._by_identifier: Dict[str, Principal] = {}
        self._issued: Set[str] = set()
        self._next = 0

    def by_name(self, name: str) -> Optional[Principal]:
        return self._by_name.get(name)

    def by_identifier(self, identifier: str) -> Optional[Principal]:
        return self._by_identifier.get(identifier)

    def all(self) -> List[Principal]:
        return list(self._by_identifier.values())

    def add(self, principal: Principal) -> None:
        self._by_name[principal.name] = principal
        self._by_identifier[principal.identifier] = principal
        self._issued.add(principal.identifier)

    def remove(self, principal: Principal) -> None:
        if self._by_identifier.get(principal.identifier) is principal:
            del self._by_identifier[principal.identifier]
            del self._by_name[principal.name]

    def rename(self, principal: Principal, name: str) -> None:
        del self._by_name[principal.name]
        self._by_name[name] = principal

    def free_identifier(self) -> str:
        while str(self._next) in self._issued:
            self._next += 1
        return str(self._next)


class ScopeImpl(Scope):
    def __init__(self, id: str, name: str, type: ScopeType):
        self._id = id
        self._name = name
        self._type = type
        self._identities: _Registry[IdentityImpl] = _Registry()
        self._groups: _Registry[GroupImpl] = _Registry()
        # The scopes whose identities this one accepts
        self._trusts: List['ScopeImpl'] = []
        # Whether anonymous callers count as members of Everyone
        self._anonymous_access = False
        # Who may assume which of the scope's identities, and with whose proof
        self._grants: List = []

    @property
    def id(self) -> str:
        return self._id

    @property
    def name(self) -> str:
        return self._name

    @property
    def type(self) -> ScopeType:
        return self._type

    @property
    def trusts(self) -> List['ScopeImpl']:
        return self._trusts

    @property
    def identities(self) -> '_Registry[IdentityImpl]':
        return self._identities

    @property
    def groups(self) -> '_Registry[GroupImpl]':
        return self._groups

    @property
    def grants(self) -> List:
        return self._grants

    @property
    def anonymous_access(self) -> bool:
        return self._anonymous_access

    def set_anonymous_access(self, allowed: bool) -> None:
        self._anonymous_access = allowed

    def accepts(self, scope: 'ScopeImpl') -> bool:
        """Whether identities and groups of a scope can be used in this one: its own, a trusted, or the world."""
        return scope is self or scope in self._trusts or scope.type == ScopeType.WORLD

    def __repr__(self) -> str:
        return f"Scope({self._type.name}, '{self._name}', id='{self._id}')"

    @staticmethod
    def cast_from(o: Scope) -> 'ScopeImpl':
        if isinstance(o, ScopeImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Scope interface")


class _Principal:
    """What identities and groups share: an identifier in a scope, a name that presents it, and privileges."""

    def __init__(self, identifier: str, name: str, scope: ScopeImpl, privileges: Privileges):
        self._identifier = identifier
        self._name = name
        self._scope = scope
        self._privileges = privileges
        self._deleted = False

    @property
    def identifier(self) -> str:
        return self._identifier

    @property
    def name(self) -> str:
        return "" if self._deleted else self._name

    @property
    def scope(self) -> ScopeImpl:
        return self._scope

    @property
    def well_known(self) -> bool:
        """Whether it is one of the well-known principals, the same in every scope: Everyone and Anonymous."""
        return self._scope.type == ScopeType.WORLD

    @property
    def deleted(self) -> bool:
        return self._deleted

    @property
    def privileges(self) -> Privileges:
        return self._privileges

    def set_privileges(self, privileges: Privileges) -> None:
        self._privileges = privileges

    def set_name(self, name: str) -> None:
        self._name = name

    def _registry(self) -> _Registry:
        raise NotImplementedError

    def current(self):
        """What referring to this one by its identifier refers to now: this one, or the one that reused its
        identifier."""
        return self._registry().by_identifier(self._identifier) or self

    def same(self, other: '_Principal') -> bool:
        """Whether the other is the same principal, by its scope and identifier."""
        return type(self) is type(other) and self._scope is other._scope and self._identifier == other._identifier


class IdentityImpl(_Principal, Identity):
    def __init__(self, identifier: str, name: str, scope: ScopeImpl, enabled: bool = True):
        super().__init__(identifier, name, scope, Privileges(AccessLevel.LIMITED))
        self._enabled = enabled

    @property
    def state(self) -> IdentityState:
        if self._deleted:
            return IdentityState.DELETED
        return IdentityState.ENABLED if self._enabled else IdentityState.DISABLED

    def set_enabled(self, enabled: bool) -> None:
        self._enabled = enabled

    def set_deleted(self) -> None:
        self._deleted = True

    def _registry(self) -> _Registry:
        return self._scope.identities

    def __repr__(self) -> str:
        return f"Identity('{self._identifier}', '{self.name}', scope={self._scope!r})"

    @staticmethod
    def cast_from(o: Identity) -> 'IdentityImpl':
        if isinstance(o, IdentityImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Identity interface")


class GroupImpl(_Principal, Group):
    def __init__(self, identifier: str, name: str, scope: ScopeImpl):
        super().__init__(identifier, name, scope, Privileges(AccessLevel.NONE))
        # The direct members, kept as they were added; they are compared by their identifiers
        self._members: List[Union[IdentityImpl, 'GroupImpl']] = []

    @property
    def members(self) -> List[Union[IdentityImpl, 'GroupImpl']]:
        return self._members

    def set_deleted(self) -> None:
        self._deleted = True
        self._members.clear()

    def _registry(self) -> _Registry:
        return self._scope.groups

    def __repr__(self) -> str:
        return f"Group('{self._identifier}', '{self.name}', scope={self._scope!r})"

    @staticmethod
    def cast_from(o: Group) -> 'GroupImpl':
        if isinstance(o, GroupImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Group interface")


# ----------------------------------------------------------------------------------------------------------------------
# Privileges
def validate(privileges: Privileges) -> None:
    """Granted names go only with LIMITED, excluded names only with ELEVATED."""
    if privileges.granted and privileges.level != AccessLevel.LIMITED:
        raise ValueError(f"Privileges can be granted only above LIMITED, not {privileges.level.name}.")
    if privileges.excluded and privileges.level != AccessLevel.ELEVATED:
        raise ValueError(f"Privileges can be excluded only from ELEVATED, not {privileges.level.name}.")


def implies(held: str, name: str) -> bool:
    """Whether holding a name implies another: it is the same name, or the other extends it by further segments."""
    return name == held or name.startswith(held + ":")


def combine(sources: Iterable[Privileges]) -> Privileges:
    """The privileges of several sources together: whatever any of them has."""
    sources = list(sources)
    level = max((p.level for p in sources), default=AccessLevel.NONE)
    granted = frozenset().union(*(p.granted for p in sources))
    if level == AccessLevel.ELEVATED:
        exclusions = [p.excluded for p in sources if p.level == AccessLevel.ELEVATED]
        excluded = frozenset.intersection(*exclusions)
        # A name excluded by one source but granted by another is had
        excluded = frozenset(x for x in excluded if not any(implies(g, x) for g in granted))
        return Privileges(level, excluded=excluded)
    if level == AccessLevel.LIMITED:
        return Privileges(level, granted=granted)
    return Privileges(AccessLevel.NONE)


def has(privileges: Privileges, privilege: Union[AccessLevel, str]) -> bool:
    """Whether privileges include a level or a finer privilege by its name. ELEVATED is had only as the whole top."""
    if isinstance(privilege, AccessLevel):
        if privilege == AccessLevel.ELEVATED:
            return privileges.level == AccessLevel.ELEVATED and not privileges.excluded
        return privileges.level >= privilege
    if privileges.level == AccessLevel.ELEVATED:
        return not any(implies(excluded, privilege) for excluded in privileges.excluded)
    if privileges.level == AccessLevel.LIMITED:
        return any(implies(granted, privilege) for granted in privileges.granted)
    return False


def cap(privileges: Privileges, level: AccessLevel) -> Privileges:
    """Privileges restricted to at most a level, as a context holds fewer than its identity, e.g., a service running as
    root with its capabilities dropped."""
    if privileges.level <= level:
        return privileges
    if level == AccessLevel.LIMITED:
        return Privileges(AccessLevel.LIMITED)
    return Privileges(AccessLevel.NONE)


def covers(held: Privileges, privileges: Privileges) -> bool:
    """Whether privileges are within those held: nothing that the held ones don't give."""
    if privileges.level == AccessLevel.NONE:
        return True
    if privileges.level == AccessLevel.LIMITED:
        return has(held, AccessLevel.LIMITED) and all(has(held, name) for name in privileges.granted)
    # ELEVATED, minus its exclusions: the held ones must be ELEVATED and exclude no more
    return held.level == AccessLevel.ELEVATED and \
        all(any(implies(excluded, held_excluded) for excluded in privileges.excluded)
            for held_excluded in held.excluded)
