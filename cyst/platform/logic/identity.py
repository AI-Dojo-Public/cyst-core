from typing import Dict, List, Optional, Set

from cyst.api.logic.identity import Identity, IdentityState, Scope, ScopeType


class ScopeImpl(Scope):
    def __init__(self, id: str, name: str, type: ScopeType):
        self._id = id
        self._name = name
        self._type = type
        # The identities the scope keeps, by their names and by their identifiers; deleted ones are not among them
        self._by_name: Dict[str, 'IdentityImpl'] = {}
        self._by_identifier: Dict[str, 'IdentityImpl'] = {}
        # The identifiers the scope has ever assigned or been given, so that it never assigns one again by itself
        self._issued: Set[str] = set()
        self._next = 0
        # The scopes whose identities this one accepts
        self._trusts: List['ScopeImpl'] = []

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

    def by_name(self, name: str) -> Optional['IdentityImpl']:
        return self._by_name.get(name)

    def by_identifier(self, identifier: str) -> Optional['IdentityImpl']:
        return self._by_identifier.get(identifier)

    def identities(self) -> List['IdentityImpl']:
        return list(self._by_identifier.values())

    def add(self, identity: 'IdentityImpl') -> None:
        self._by_name[identity.name] = identity
        self._by_identifier[identity.identifier] = identity
        self._issued.add(identity.identifier)

    def remove(self, identity: 'IdentityImpl') -> None:
        if self._by_identifier.get(identity.identifier) is identity:
            del self._by_identifier[identity.identifier]
            del self._by_name[identity.name]

    def rename(self, identity: 'IdentityImpl', name: str) -> None:
        del self._by_name[identity.name]
        self._by_name[name] = identity

    def free_identifier(self) -> str:
        """An identifier the scope has never assigned."""
        while str(self._next) in self._issued:
            self._next += 1
        return str(self._next)

    def __repr__(self) -> str:
        return f"Scope({self._type.name}, '{self._name}', id='{self._id}')"

    @staticmethod
    def cast_from(o: Scope) -> 'ScopeImpl':
        if isinstance(o, ScopeImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Scope interface")


class IdentityImpl(Identity):
    def __init__(self, identifier: str, name: str, scope: ScopeImpl, enabled: bool = True):
        self._identifier = identifier
        self._name = name
        self._scope = scope
        self._state = IdentityState.ENABLED if enabled else IdentityState.DISABLED

    @property
    def identifier(self) -> str:
        return self._identifier

    @property
    def name(self) -> str:
        return "" if self._state == IdentityState.DELETED else self._name

    @property
    def scope(self) -> ScopeImpl:
        return self._scope

    @property
    def state(self) -> IdentityState:
        return self._state

    def set_state(self, state: IdentityState) -> None:
        self._state = state

    def set_name(self, name: str) -> None:
        self._name = name

    def current(self) -> 'IdentityImpl':
        """The identity that what refers to this one refers to now: this one, or the one that reused its identifier."""
        return self._scope.by_identifier(self._identifier) or self

    def __repr__(self) -> str:
        return f"Identity('{self._identifier}', '{self.name}', scope={self._scope!r})"

    @staticmethod
    def cast_from(o: Identity) -> 'IdentityImpl':
        if isinstance(o, IdentityImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Identity interface")
