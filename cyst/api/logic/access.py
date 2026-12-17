from abc import ABC, abstractmethod
from dataclasses import dataclass
from deprecated.sphinx import versionadded, versionchanged
from enum import IntEnum
from typing import Optional, List, Tuple, TYPE_CHECKING, Union
from netaddr import IPAddress

from cyst.api.logic.identity import Identity
from cyst.api.logic.sealing import Sealed

if TYPE_CHECKING:
    # The context module imports, through services, this one
    from cyst.api.logic.context import ContextKind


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


@versionchanged(version="0.7.0", reason="Renamed from AuthenticationTokenType. Added KEY.")
class CredentialType(IntEnum):
    """ A kind of credential, i.e., of a proof of an identity.

    Possible values:
        :NONE: A sentinel value indicating a misconfigured credential.
        :PASSWORD: Something known. It can be stored, shared, stolen, etc.
        :BIOMETRIC: Something the user is. It can't be appropriated unless the user is made to comply.
        :DEVICE: Something the user has, e.g., a hardware key. It can be stolen by a human actor, but can't be wholly
            manipulated by an agent.
        :KEY: A key that seals what is protected with it, e.g., a service's TLS key (see
            :class:`cyst.api.logic.sealing.Seal`). Like a password, it can be stored in a file, stolen and used.
    """
    NONE = 0,
    PASSWORD = 1,
    BIOMETRIC = 2,
    DEVICE = 3,
    KEY = 4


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


@versionadded(version="0.7.0")
class Verification(IntEnum):
    """ Where the proof a provider verifies comes from.

    Possible values:
        :KNOWN: The proof is the credential's content, which whoever knows it can give, e.g., a password, a key, or a
            TOTP seed.
        :DELIVERED: The proof is generated for each challenge, valid only for the login it is for, and delivered as
            data to the identity's inbox the credential's address selects (see
            :func:`cyst.api.environment.configuration.AccessConfiguration.create_inbox`), e.g., a code sent by SMS or
            email, or shown by an authenticator. Whoever can read the inbox can give it.
        :KNOWN_HASHED: As KNOWN, and the hash of the credential's content is a proof too, as read from stored
            credentials (see :class:`StoredCredential`), e.g., NTLM: pass-the-hash. Only the current hash is accepted;
            one read before the content changed isn't.
    """
    KNOWN = 0,
    DELIVERED = 1,
    KNOWN_HASHED = 2


@versionadded(version="0.7.0")
class Inbox(ABC):
    """
    An inbox: a place on a node where data arrives for the identities holding it, e.g., one-time proofs of their
    logins. It is identified by its name within its node; several identities can hold it, each knowing it by an address
    of their own. Inboxes are for behavioral models; actors read their contents as data.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """
        The name of the inbox within its node.

        :return: The name.
        """

    @property
    @abstractmethod
    def path(self) -> str:
        """
        The path the inbox's data arrives under, as its node sees it.

        :return: The path.
        """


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


@versionadded(version="0.7.0")
@dataclass(frozen=True)
class StoredCredential:
    """
    An entry of data that store credentials, e.g., a line of /etc/shadow, as reading the data gives it (see
    :func:`cyst.api.environment.configuration.DataConfiguration.read`). It follows the credential: a changed password
    changes the entry.

    :param identity: The name of the identity the credential proves.
    :type identity: str

    :param value: The content of an OPEN credential, or the hash of a SEALED one, which never opens.
    :type value: Union[str, Sealed]
    """
    identity: str
    value: Union[str, Sealed]


@versionchanged(version="0.7.0", reason="A frozen dataclass, a value: what a challenge gives is a snapshot.")
@dataclass(frozen=True)
class AuthenticationTarget:
    """
    An authentication target represents one factor of an authentication scheme. It is a "pointer" to an existing
    service, with information about which credentials are accepted. A value: e.g., the challenge of a pending login.

    :param address: An IP address of the target. The address need not be present in case of local services.
    :type address: Optional[IPAddress]

    :param service: A name of the service.
    :type service: Optional[str]

    :param credential_types: The kinds of credentials the target accepts proofs of. Renamed from tokens in 0.7.0.
    :type credential_types: List[CredentialType]

    :param verification: Where the proof comes from: known, or delivered for this login, e.g., a code just sent by
        email. Added in 0.7.0.
    :type verification: Verification
    """
    address: Optional[IPAddress]
    service: Optional[str]
    credential_types: List[CredentialType]
    verification: Verification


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
                                        "credentials registered with the factors. Added the kind of context it issues.")
class AccessScheme(ABC):
    """
    The access scheme represents the highest level of the authentication framework. The scheme is a sequence of
    authentication factors (i.e., authentication providers). A scheme is linked to a service and describes the steps an
    outside actor must undertake to get access to its resources. An identity can authenticate through the scheme if it
    has a credential registered with each factor.
    """

    @versionadded(version="0.7.0")
    @property
    @abstractmethod
    def issues(self) -> 'ContextKind':
        """
        The kind of context a login through the scheme establishes: CHANNEL, bound at the end of a session, e.g.,
        SSH, or TOKEN, referenced by an issued token, e.g., a web login or Kerberos.

        :return: The kind.
        """

    @property
    @abstractmethod
    def factors(self) -> List[Tuple[AuthenticationProvider, int]]:
        """
        Returns a list of authentication factors in form of authentication providers. For each factor it includes a
        time in simulated units that an actor has, before the authentication process is terminated.

        :rtype: List[Tuple[AuthenticationProvider, int]]:
        """
