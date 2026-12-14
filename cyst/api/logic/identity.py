from abc import ABC, abstractmethod
from enum import Enum, auto

from deprecated.sphinx import versionadded


@versionadded(version="0.7.0")
class ScopeType(Enum):
    """
    A kind of scope, i.e., of an authority that keeps identities.

    Possible values:
        :NODE: The local accounts of a node, e.g., /etc/passwd or the local SAM.
        :SERVICE: The own users of a service, e.g., the users of a database.
        :DOMAIN: A shared authority whose identities can be used on the nodes and services trusting it, e.g., a
            directory domain.
        :SITE: A physical site, whose identities are people with physical access to its locations.
    """
    NODE = auto()
    SERVICE = auto()
    DOMAIN = auto()
    SITE = auto()


@versionadded(version="0.7.0")
class IdentityState(Enum):
    """
    The state of an identity.

    Possible values:
        :ENABLED: The identity exists and can be used.
        :DISABLED: The identity exists, but no one can start acting as it.
        :DELETED: The identity no longer exists. What refers to it keeps its identifier, which no longer has a name.
    """
    ENABLED = auto()
    DISABLED = auto()
    DELETED = auto()


@versionadded(version="0.7.0")
class Scope(ABC):
    """
    A scope is an authority that keeps identities: a node, a service with its own users, a domain, or a site. An
    identity exists only within a scope. A scope can trust other scopes, i.e., accept their identities, which is
    managed through :class:`cyst.api.environment.configuration.IdentityConfiguration`.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """
        The name of the scope, as it is visible, e.g., a domain's name. The scope of a node has an empty name, as a node
        has no visible name; the scope of a service has the service's name.

        :return: The name.
        """

    @property
    @abstractmethod
    def type(self) -> ScopeType:
        """
        The kind of the scope.

        :return: The kind.
        """


@versionadded(version="0.7.0")
class Identity(ABC):
    """
    An identity, i.e., an account in a scope. It is its identifier within the scope, e.g., a UID or a SID, which is
    what objects referring to the identity keep. Its name is only what presents it, e.g., in a listing of files, and
    it can change. The same name in two scopes is two identities, and so is an identity created again with the name of
    a deleted one, as it gets another identifier.

    An identity is what rights are attached to and what actors act as. It is not its credentials, which only prove it.
    Its scope, identifier and name are what can be observed; its state, rights and credentials are not a part of this
    interface.
    """

    @property
    @abstractmethod
    def identifier(self) -> str:
        """
        The identifier of the identity, unique within its scope and unchanged for its whole life, e.g., "1000" or a
        SID.

        :return: The identifier.
        """

    @property
    @abstractmethod
    def name(self) -> str:
        """
        The name of the identity within its scope, e.g., "root". Empty for a deleted identity, as nothing presents it
        anymore.

        :return: The name.
        """

    @property
    @abstractmethod
    def scope(self) -> Scope:
        """
        The scope the identity exists in.

        :return: The scope.
        """
