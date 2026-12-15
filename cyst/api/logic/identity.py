from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum, auto
from typing import Optional, Union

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
        :WORLD: The authority of the well-known groups, which are the same in every scope and whose membership is
            computed, e.g., Everyone. Every scope accepts them.
    """
    NODE = auto()
    SERVICE = auto()
    DOMAIN = auto()
    SITE = auto()
    WORLD = auto()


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


@versionadded(version="0.7.0")
class Group(ABC):
    """
    A group of identities in a scope, e.g., a Unix group or a Windows group. Like an identity, it is its identifier
    within the scope, and its name only presents it. Nobody acts as a group; access lists and privileges can name it,
    and they then apply to its members.

    Its members are identities and groups of its scope or of the scopes its scope trusts, e.g., a domain's
    administrators in a node's local administrators. Membership is transitive. The members are not a part of this
    interface; they are managed through :class:`cyst.api.environment.configuration.IdentityConfiguration`.

    A well-known group, e.g., Everyone, is in the WORLD scope, the same in every scope. Its membership is computed,
    so it can't be changed, and the group can't be renamed or deleted.
    """

    @property
    @abstractmethod
    def identifier(self) -> str:
        """
        The identifier of the group, unique among the groups of its scope and unchanged for its whole life, e.g., a GID
        or a SID.

        :return: The identifier.
        """

    @property
    @abstractmethod
    def name(self) -> str:
        """
        The name of the group within its scope, e.g., "wheel". Empty for a deleted group.

        :return: The name.
        """

    @property
    @abstractmethod
    def scope(self) -> Scope:
        """
        The scope the group exists in.

        :return: The scope.
        """


@versionadded(version="0.7.0")
class GrantProof(Enum):
    """
    What an identity grant requires to assume its identity: whose proof, if any.

    Possible values:
        :TARGET: A proof of the identity assumed, e.g., su or runas asking for its password.
        :SUBJECT: A proof of the identity assuming it, e.g., sudo asking for the user's own password.
        :NONE: Nothing, e.g., NOPASSWD in sudoers.
    """
    TARGET = auto()
    SUBJECT = auto()
    NONE = auto()


@versionadded(version="0.7.0")
@dataclass(frozen=True)
class IdentityGrant:
    """
    A grant of a scope to assume an identity: who may assume which identity, and with whose proof, e.g., su for
    anyone with the target's password, a line of sudoers, or su restricted to a group, as pam_wheel does. Every
    assumption of an identity goes through a grant.

    :param subject: Who may assume it: an identity, or the members of a group, e.g., Everyone.
    :type subject: Union[Identity, Group]

    :param target: Which identity: one of the scope, or None for any.
    :type target: Optional[Identity]

    :param proof: What it requires.
    :type proof: GrantProof
    """
    subject: Union[Identity, Group]
    target: Optional[Identity] = None
    proof: GrantProof = GrantProof.TARGET
