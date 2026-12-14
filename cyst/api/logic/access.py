import uuid

from abc import ABC, abstractmethod
from deprecated.sphinx import versionadded, versionchanged
from enum import IntEnum
from typing import Optional, List, Tuple
from netaddr import IPAddress

from cyst.api.logic.identity import Identity
from cyst.api.utils.duration import Duration


class AccessLevel(IntEnum):
    """ Access level represents in a simplified manner privileges of user, services, etc.

    Possible values:
        :NONE: No privileges, not even those of an ordinary account. What objects grant to anyone still applies.
        :LIMITED: A user-level access, the baseline of an ordinary account.
        :ELEVATED: A root/superuser/administrator-level access.

    The levels are also the fixed levels of :class:`cyst.api.logic.privilege.Privileges`.
    """
    NONE = 0
    LIMITED = 1
    ELEVATED = 2


@versionchanged(version="0.7.0", reason="Renamed from AuthenticationTokenType.")
class CredentialType(IntEnum):
    """ A kind of credential, i.e., of a proof of an identity.

    Possible values:
        :NONE: A sentinel value indicating a misconfigured credential.
        :PASSWORD: Something known. It can be stored, shared, stolen, etc.
        :BIOMETRIC: Something the user is. It can't be appropriated unless the user is made to comply.
        :DEVICE: Something the user has, e.g., a hardware key. It can be stolen by a human actor, but can't be wholly
            manipulated by an agent.
    """
    NONE = 0,
    PASSWORD = 1,
    BIOMETRIC = 2,
    DEVICE = 3


@versionchanged(version="0.7.0", reason="Renamed from AuthenticationTokenSecurity.")
class CredentialSecurity(IntEnum):
    """ How an authority stores a credential.

    Possible values:
        :OPEN: As it is, e.g., a plaintext password.
        :SEALED: Hashed or encrypted, e.g., /etc/shadow. The stored content stands for a hash, which has to be cracked
            to the proof.
        :HIDDEN: Never exposed, e.g., inside a TPM.
    """
    OPEN = 0,
    SEALED = 1,
    HIDDEN = 2


class AuthenticationProviderType(IntEnum):
    """ A type of service providing an authentication.

    Possible values:
        :LOCAL: A service provides authentication for the node it resides on.
        :PROXY: A service provides authentication through another service residing on a remote node. E.g., openID.
        :REMOTE: A service provides authentication for another service on a remote node. E.g., sms or email codes.
    """
    LOCAL = 0,
    PROXY = 1,
    REMOTE = 2


@versionadded(version="0.7.0", reason="Replaces AuthenticationToken.")
class Credential(ABC):
    """
    A credential is what an authority keeps to verify a proof of an identity: a password, a key, a biometric template.
    It is bound to an identity and registered with the authentication providers that accept it. A proof is accepted if
    it equals the credential's content, a string standing for the actual bytes; equal strings mean equal content.

    Credentials are the authorities' records, for behavioral models. Actors don't hold them: they present proofs, which
    are strings, e.g., a password read from a file whose content equals the credential's. The content is therefore not
    a part of this interface; it is obtained through
    :class:`cyst.api.environment.configuration.AccessConfiguration`.
    """

    @property
    @abstractmethod
    def identity(self) -> Identity:
        """
        The identity the credential proves.

        :return: The identity.
        """

    @property
    @abstractmethod
    def type(self) -> CredentialType:
        """
        The kind of the credential.

        :return: The kind.
        """

    @property
    @abstractmethod
    def security(self) -> CredentialSecurity:
        """
        How the credential is stored.

        :return: The security.
        """


class AuthenticationTarget(ABC):
    """
    An authentication target represents one factor of an authentication scheme. It is a "pointer" to an existing
    service, with information about which credentials are accepted.
    """

    @property
    @abstractmethod
    def address(self) -> Optional[IPAddress]:
        """
        An IP address of the target. The address need not be present in case of local services.

        :rtype: Optional[IPAddress]
        """

    @property
    @abstractmethod
    def service(self) -> str:
        """
        A name of the service.

        :rtype: str
        """

    @versionchanged(version="0.7.0", reason="Renamed from tokens.")
    @property
    @abstractmethod
    def credential_types(self) -> List[CredentialType]:
        """
        The kinds of credentials the target accepts proofs of.

        :return: The kinds.
        """


class Authorization(ABC):
    """
    Authorization represents a set of permissions that are in effect for the given combination of identity, services
    and nodes. Aside from identity, authorization does not enable inspecting the services and nodes it is working on.
    This information must be inferred from other channels.
    """

    @versionchanged(version="0.7.0", reason="The identity is an Identity, not its name.")
    @property
    @abstractmethod
    def identity(self) -> Identity:
        """
        The identity the authorization is for.

        :return: The identity.
        """

    @property
    @abstractmethod
    def access_level(self) -> AccessLevel:
        """
        The access level this authorization enables.

        :rtype: AccessLevel
        """

    @versionchanged(version="0.7.0", reason="Returns a Duration, or None for an authorization that never expires.")
    @property
    @abstractmethod
    def expiration(self) -> Optional[Duration]:
        """
        How long this authorization will be effective from the time it was created, in the platform's time.

        :return: The duration of the authorization, or None if it never expires.
        """

    @property
    @abstractmethod
    def token(self) -> uuid.UUID:
        """
        A unique data token. This token can be used to compare and discern two or more authorizations.

        :rtype: uuid.UUID
        """


@versionchanged(version="0.7.0", reason="Removed token_is_registered; credentials are managed by AccessConfiguration.")
class AuthenticationProvider(ABC):
    """
    Authentication provider is a service that enables evaluation of authentication information. Depending on its type,
    it can authenticate only against itself (as a service), or can serve as an authenticator for other services.

    A provider verifies the identities of one scope: a local provider those of the service it is provided by, or of
    its node if the service keeps no users of its own; a remote or proxy provider those of the scope it is the
    authority of, e.g., a domain.
    """

    @property
    @abstractmethod
    def type(self) -> AuthenticationProviderType:
        """
        The type of the provider.

        :rtype: AuthenticationProviderType
        """

    @property
    @abstractmethod
    def target(self) -> AuthenticationTarget:
        """
        An authentication target of this provider, i.e., the description of this provider in the form usable within the
        authentication framework.

        :rtype: AuthenticationTarget
        """


@versionchanged(version="0.7.0", reason="Removed identities and authorizations: who can authenticate is given by the "
                                        "credentials registered with the factors.")
class AccessScheme(ABC):
    """
    The access scheme represents the highest level of the authentication framework. The scheme is a sequence of
    authentication factors (i.e., authentication providers). A scheme is linked to a service and describes the steps an
    outside actor must undertake to get access to its resources. An identity can authenticate through the scheme if it
    has a credential registered with each factor.
    """

    @property
    @abstractmethod
    def factors(self) -> List[Tuple[AuthenticationProvider, int]]:
        """
        Returns a list of authentication factors in form of authentication providers. For each factor it includes a
        time in simulated units that an actor has, before the authentication process is terminated.

        :rtype: List[Tuple[AuthenticationProvider, int]]:
        """
