from copy import copy
from dataclasses import dataclass, field
from deprecated.sphinx import versionadded, versionchanged
from enum import IntEnum
from typing import List, Optional, Union, Tuple
from uuid import uuid4

from netaddr import IPAddress

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.logic.access import AccessLevel, CredentialSecurity, CredentialType, AuthenticationProviderType, \
    Verification
from cyst.api.logic.context import ContextKind
from cyst.api.utils.duration import Duration, secs


@versionchanged(version="0.7.0", reason="The timeout is a Duration. Tokens became credentials. Added verification.")
@dataclass
class AuthenticationProviderConfig(ConfigItem):
    """ Configuration of an authentication provider

    Authentication provider represents an authentication mechanism that can be employed in services via the access
    scheme mechanism. It verifies the identities of one scope: a local provider those of the service it is provided
    by, or of its node if the service keeps no users of its own, and a remote or proxy provider those of the scope it
    is configured for as an authority (:class:`cyst.api.configuration.logic.identity.ScopeConfig`), e.g., a domain. A
    local provider configured for several services is a provider of each.

    :param provider_type: The type of authentication provider.
    :type provider_type: AuthenticationProviderType

    :param credential_type: The kind of credentials the provider accepts proofs of.
    :type credential_type: CredentialType

    :param credential_security: How the provider stores credentials.
    :type credential_security: CredentialSecurity

    :param ip: An optional IP address, which is intended for remote or federated providers. It represents an IP address
        where this provider can be accessed.
    :type ip: Optional[IPAddress]

    :param timeout: How long, in the platform's time, a pending login waits for the proof of this provider's factor
        after it is challenged, before the attempt is discarded as unsuccessful.
    :type timeout: Duration

    :param verification: Where the proof comes from: KNOWN, the credential's content, or DELIVERED, generated for each
        challenge and delivered to an inbox of the identity (see
        :class:`cyst.api.configuration.logic.identity.InboxConfig`).
    :type verification: Verification
    """
    provider_type: AuthenticationProviderType
    credential_type: CredentialType
    credential_security: CredentialSecurity
    ip: Optional[IPAddress] = None
    timeout: Duration = field(default_factory=lambda: secs(0))
    verification: Verification = Verification.KNOWN
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__authentication_provider"
    id: str = ""


@versionadded(version="0.7.0", reason="Replaces AuthenticationTokenConfig.")
@dataclass
class CredentialConfig(ConfigItem):
    """ Configuration of a credential of an identity, configured with the identity
    (:class:`cyst.api.configuration.logic.identity.IdentityConfig`).

    It is registered with every instance of the listed providers that verifies the identity's scope, e.g., with the
    SSH of every node where the identity is a local account, or with a domain's provider. Its kind and security are
    those of the providers, which must agree. An identity configured in several scopes has the credential in each, with
    the same content: a reused password.

    :param providers: The authentication providers that accept the credential, or their refs.
    :type providers: List[Union[AuthenticationProviderConfig, str]]

    :param content: The content, a string standing for the actual bytes, e.g., a password. A proof equal to it is
        accepted, e.g., the content of a configuration file that contains the password. Generated if empty.
    :type content: str

    :param address: For providers that deliver their proofs: the address of the identity's inbox they go to, e.g., a
        phone number or an email address. It is opaque; it only selects among the identity's inboxes.
    :type address: str

    :param crackable: Whether the hash of a SEALED credential yields its content to cracking (see
        :func:`cyst.api.environment.configuration.DataConfiguration.crack`), e.g., a weak password.

        .. warning::
            **Underdeveloped.** A placeholder for a model of the strength of credentials and of the cost of cracking
            them (the quality of passwords, hash algorithms, salting, the attacker's resources), which doesn't exist
            yet. It says yes or no, nothing else.
    :type crackable: bool
    """
    providers: List[Union[AuthenticationProviderConfig, str]]
    content: str = ""
    address: str = ""
    crackable: bool = False
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__credential"
    id: str = ""


@versionchanged(version="0.7.0", reason="Removed the authorization domain: who can authenticate is given by the "
                                        "credentials registered with the factors. Added the kind of context it issues.")
@dataclass
class AccessSchemeConfig(ConfigItem):
    """ Configuration of an access scheme.

    An access scheme is a sequence of authentication providers, its factors. An access scheme provides means to
    describe multiple authentication schemes within one service or multi-factor authentication. An identity can
    authenticate through it if it has a credential registered with each factor.

    Example:

    .. code-block:: python

        ssh_password = AuthenticationProviderConfig(
            provider_type=AuthenticationProviderType.LOCAL,
            credential_type=CredentialType.PASSWORD,
            credential_security=CredentialSecurity.SEALED,
            timeout=secs(30)
        )

        NodeConfig(
            ...
            identities=[
                IdentityConfig("user1", credentials=[CredentialConfig([ssh_password])]),
                IdentityConfig("root", privileges=Privileges(AccessLevel.ELEVATED),
                               credentials=[CredentialConfig([ssh_password], content="toor")]),
            ],
            passive_services=[PassiveServiceConfig(
                ...
                authentication_providers=[ssh_password],
                access_schemes=[AccessSchemeConfig(authentication_providers=[ssh_password])],    # or [ssh_password.ref]
            )],
            ...
        )

    :param authentication_providers: A list of authentication providers or their refs.
    :type authentication_providers: List[Union[AuthenticationProviderConfig, str]]

    :param issues: The kind of context a login through the scheme establishes: CHANNEL, bound at the end of a session,
        e.g., SSH, or TOKEN, referenced by an issued token, e.g., a web login or Kerberos.
    :type issues: ContextKind
    """
    authentication_providers: List[Union[AuthenticationProviderConfig, str]]
    issues: ContextKind = ContextKind.CHANNEL
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__access_scheme"
    id: str = ""
