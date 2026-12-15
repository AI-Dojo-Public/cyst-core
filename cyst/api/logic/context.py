from abc import ABC, abstractmethod
from enum import Enum, auto
from typing import Optional

from deprecated.sphinx import versionadded

from cyst.api.host.service import Service
from cyst.api.logic.identity import Identity, Scope
from cyst.api.logic.privilege import Privileges
from cyst.api.network.node import Node
from cyst.api.network.session import Session


@versionadded(version="0.7.0")
class ContextKind(Enum):
    """
    Where a context lives, and so what an actor needs to act under it.

    Possible values:
        :OWN: The context a service runs as, its own: the identity it is owned by. A service acts under it without
            anything else, e.g., an agent's own requests.
        :CHANNEL: A context bound at the end of a session, e.g., a shell from an exploit, or an SSH login. Requests
            through the session are performed under it; the session is its only handle.
        :TOKEN: A context referenced by an authentication token its authority issued, e.g., a web session cookie or a
            Kerberos ticket. Requests carrying the token are performed under it at every service the authority
            authenticates for. Whoever holds the token can use it, including someone who stole it.
        :ANONYMOUS: What a request that carries no identity is performed under, e.g., a null session or an anonymous
            FTP login: the well-known identity Anonymous, with no privileges, in the scope of the node the request
            arrived at. It is a member of Everyone only where the scope allows anonymous access. It exists only for
            the request: nothing can be derived from it, and it can't create data or manage identities, not even its
            own.
    """
    OWN = auto()
    CHANNEL = auto()
    TOKEN = auto()
    ANONYMOUS = auto()


@versionadded(version="0.7.0")
class ContextState(Enum):
    """
    The state of a context.

    Possible values:
        :PENDING: The context is being established: a login passed some factors of a multi-factor scheme, and waits for
            the proofs of the next ones (see :func:`cyst.api.environment.configuration.ContextConfiguration.advance`).
            It can't be acted under. It ends if a wrong proof is given, or if the next factor's provider's timeout
            passes.
        :ACTIVE: The context can be acted under.
        :ENDED: The context ended, e.g., its session was closed, or it was logged out. It stays ended.
    """
    PENDING = auto()
    ACTIVE = auto()
    ENDED = auto()


@versionadded(version="0.7.0")
class Context(ABC):
    """
    A context is an instance of acting under an identity: which identity, with which privileges, and where. The
    environment creates contexts and changes them only through
    :class:`cyst.api.environment.configuration.ContextConfiguration`, by its fixed set of operations; for all other
    code, a context is read-only.

    The privileges are fixed when the context is established, as a process keeps its credentials: changes of the
    identity's privileges or groups don't affect a context that exists, and a context can hold fewer privileges than
    its identity has.

    Contexts are for behavioral models. Actors never hold them: they hold a session, whose end a context is bound at,
    a token, which references a context, or nothing, for the context of their own service.
    """

    @property
    @abstractmethod
    def identity(self) -> Identity:
        """
        The identity the context acts under.

        :return: The identity.
        """

    @property
    @abstractmethod
    def privileges(self) -> Privileges:
        """
        The privileges of the context, fixed when it was established, in the scope it was established in.

        :return: The privileges.
        """

    @property
    @abstractmethod
    def scope(self) -> Scope:
        """
        The scope the privileges are of: the scope of the node the context lives on.

        :return: The scope.
        """

    @property
    @abstractmethod
    def kind(self) -> ContextKind:
        """
        Where the context lives.

        :return: The kind.
        """

    @property
    @abstractmethod
    def node(self) -> Node:
        """
        The node the context lives on: of its service.

        :return: The node.
        """

    @property
    @abstractmethod
    def service(self) -> Service:
        """
        The service the context lives in: the service it is the own context of, the service at the end of its session,
        or the service it was established at, for a token.

        :return: The service.
        """

    @property
    @abstractmethod
    def session(self) -> Optional[Session]:
        """
        The session the context is bound at the end of.

        :return: The session for a CHANNEL context, None for an OWN one.
        """

    @property
    @abstractmethod
    def state(self) -> ContextState:
        """
        The state of the context.

        :return: The state.
        """
