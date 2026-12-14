from typing import Optional

from cyst.api.host.service import Service
from cyst.api.logic.access import AuthenticationProvider
from cyst.api.logic.context import Context, ContextKind, ContextState
from cyst.api.logic.identity import Identity, Scope
from cyst.api.logic.privilege import Privileges
from cyst.api.network.node import Node
from cyst.api.network.session import Session

from cyst.platform.logic.identity import IdentityImpl, ScopeImpl


class ContextImpl(Context):
    def __init__(self, kind: ContextKind, identity: IdentityImpl, privileges: Privileges, scope: ScopeImpl, node: Node,
                 service: Service, session: Optional[Session] = None, token: Optional[str] = None,
                 issuer: Optional[AuthenticationProvider] = None):
        self._kind = kind
        # Kept as it was established: a context keeps its identity, as a process keeps its UID
        self._identity = identity
        self._privileges = privileges
        self._scope = scope
        self._node = node
        self._service = service
        self._session = session
        # The token referencing a token context, and the provider that verified it, the authority it is valid for
        self._token = token
        self._issuer = issuer
        self._ended = False

    @property
    def identity(self) -> Identity:
        return self._identity

    @property
    def privileges(self) -> Privileges:
        return self._privileges

    @property
    def scope(self) -> Scope:
        return self._scope

    @property
    def kind(self) -> ContextKind:
        return self._kind

    @property
    def node(self) -> Node:
        return self._node

    @property
    def service(self) -> Service:
        return self._service

    @property
    def session(self) -> Optional[Session]:
        return self._session

    @property
    def state(self) -> ContextState:
        # A channel context ends with its session
        if self._ended or (self._session is not None and self._session.closed):
            return ContextState.ENDED
        return ContextState.ACTIVE

    @property
    def token(self) -> Optional[str]:
        return self._token

    @property
    def issuer(self) -> Optional[AuthenticationProvider]:
        return self._issuer

    def set_ended(self) -> None:
        self._ended = True

    def __repr__(self) -> str:
        return f"Context({self._kind.name}, {self._identity!r}, {self._privileges.level.name})"

    @staticmethod
    def cast_from(o: Context) -> 'ContextImpl':
        if isinstance(o, ContextImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Context interface")
