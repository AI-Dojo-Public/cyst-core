from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from cyst.api.host.service import Service
from cyst.api.logic.access import AuthenticationProvider
from cyst.api.logic.context import Context, ContextKind, ContextState
from cyst.api.logic.identity import Identity, Scope
from cyst.api.logic.privilege import Privileges
from cyst.api.network.node import Node
from cyst.api.network.session import Session

from cyst.platform.logic.identity import IdentityImpl, ScopeImpl


@dataclass
class PendingLogin:
    """What a pending context waits for: the schemes its proofs so far passed, how many factors passed, until when the
    next factor waits (None for no limit), and the proofs delivered for its factors, by the providers."""
    schemes: List
    passed: int
    deadline: Optional[float] = None
    delivered: Dict[int, str] = field(default_factory=dict)


class ContextImpl(Context):
    def __init__(self, kind: ContextKind, identity: IdentityImpl, privileges: Privileges, scope: ScopeImpl, node: Node,
                 service: Service, session: Optional[Session] = None, token: Optional[str] = None,
                 issuer: Optional[AuthenticationProvider] = None, pending: Optional[PendingLogin] = None,
                 clock: Optional[Callable[[], float]] = None):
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
        # A login waiting for the proofs of its next factors, and the time, to expire it
        self._pending = pending
        self._clock = clock
        # The context an assumed identity replaced at the end of the same session, which ending this one returns to
        self._previous: Optional['ContextImpl'] = None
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
        # A channel context ends with its session; a pending one when its next factor's time is up
        if self._ended or (self._session is not None and self._session.closed):
            return ContextState.ENDED
        if self._pending is not None:
            deadline = self._pending.deadline
            if deadline is not None and self._clock is not None and self._clock() > deadline:
                return ContextState.ENDED
            return ContextState.PENDING
        return ContextState.ACTIVE

    @property
    def previous(self) -> Optional['ContextImpl']:
        return self._previous

    def set_previous(self, previous: 'ContextImpl') -> None:
        self._previous = previous

    def set_privileges(self, privileges: Privileges) -> None:
        self._privileges = privileges

    @property
    def pending(self) -> Optional[PendingLogin]:
        return self._pending

    def activate(self, privileges: Privileges, issuer: Optional[AuthenticationProvider]) -> None:
        """The login completed: the context gets its privileges, and a token one its issuer."""
        self._pending = None
        self._privileges = privileges
        if self._kind == ContextKind.TOKEN:
            self._issuer = issuer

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
