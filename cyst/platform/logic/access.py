
from typing import Dict, List, Tuple, Optional
from netaddr import IPAddress

from cyst.api.logic.access import AccessLevel, AuthenticationProvider, AuthenticationTarget, \
    AuthenticationProviderType, AccessScheme, Credential, CredentialSecurity, CredentialType, Inbox, Verification
from cyst.api.logic.context import ContextKind
from cyst.api.logic.identity import Identity
from cyst.api.utils.duration import Duration
from cyst.api.environment.errors import ConfigurationError

from cyst.platform.logic.identity import IdentityImpl, ScopeImpl


class CredentialImpl(Credential):
    def __init__(self, identity: IdentityImpl, type: CredentialType, security: CredentialSecurity, content: str,
                 address: str = ""):
        self._identity = identity
        self._type = type
        self._security = security
        # Not exposed: the content is obtained through the access configuration
        self._content = content
        # The address of the identity's inbox the one-time proofs of delivering providers go to
        self._address = address

    @property
    def identity(self) -> IdentityImpl:
        # Kept by the identity's identifier, as everything referring to an identity is
        return self._identity.current()

    @property
    def type(self) -> CredentialType:
        return self._type

    @property
    def security(self) -> CredentialSecurity:
        return self._security

    @property
    def content(self) -> str:
        return self._content

    def set_content(self, content: str) -> None:
        self._content = content

    @property
    def address(self) -> str:
        return self._address

    def __repr__(self) -> str:
        return f"Credential({self._type.name}, {self.identity!r})"

    @staticmethod
    def cast_from(o: Credential) -> 'CredentialImpl':
        if isinstance(o, CredentialImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Credential interface")


class AuthenticationTargetImpl(AuthenticationTarget):
    def __init__(self, credential_types: List[CredentialType], service: Optional[str] = None,
                 ip: Optional[IPAddress] = None, verification: Verification = Verification.KNOWN):
        self._address = ip
        self._service = service
        self._credential_types = credential_types
        self._verification = verification

    @property
    def address(self) -> Optional[IPAddress]:
        return self._address

    @address.setter
    def address(self, ip: IPAddress):
        self._address = ip

    @property
    def service(self) -> str:
        return self._service

    @service.setter
    def service(self, serv: str):
        self._service = serv

    @property
    def credential_types(self) -> List[CredentialType]:
        return self._credential_types

    @property
    def verification(self) -> Verification:
        return self._verification


class AccessSchemeImpl(AccessScheme):
    def __init__(self, id: str, issues: ContextKind = ContextKind.CHANNEL):
        self._providers: List[Tuple[AuthenticationProvider, int]] = []
        self._id = id
        self._issues = issues

    @property
    def issues(self) -> ContextKind:
        return self._issues

    def add_provider(self, provider: AuthenticationProvider):
        self._providers.append((provider, len(self._providers)))

    @property
    def factors(self) -> List[Tuple[AuthenticationProvider, int]]:
        return self._providers

    @property
    def id(self) -> str:
        return self._id

    @staticmethod
    def cast_from(other: AccessScheme):
        if isinstance(other, AccessSchemeImpl):
            return other
        else:
            raise ValueError("Malformed underlying object passed with the AccessScheme interface")


class AuthenticationProviderImpl(AuthenticationProvider):

    def __init__(self, provider_type: AuthenticationProviderType, credential_type: CredentialType,
                 security: CredentialSecurity, ip: Optional[IPAddress], timeout: Duration, id: str,
                 scope: Optional[ScopeImpl] = None, verification: Verification = Verification.KNOWN):
        self._provider_type = provider_type
        self._verification = verification
        self._credential_type = credential_type
        self._security = security
        self._timeout = timeout
        # The scope a remote or proxy provider is the authority of; a local one verifies the scope of its service
        self._scope = scope
        # The registered credentials, each with the time of the platform until which it is refused
        self._credentials: Dict[int, Tuple[CredentialImpl, float]] = {}
        self._target = AuthenticationTargetImpl([credential_type], verification=verification)
        self._id = id

        if provider_type != AuthenticationProviderType.LOCAL:
            if ip is None:
                raise ConfigurationError("Non-local provider needs ip address")
            if scope is None:
                raise ConfigurationError(f"The {provider_type.name.lower()} authentication provider '{id}' needs the "
                                         f"scope it is the authority of.")
        self._set_address(ip)

    @property
    def type(self) -> AuthenticationProviderType:
        return self._provider_type

    @property
    def target(self) -> AuthenticationTarget:
        return self._target

    @property
    def credential_type(self) -> CredentialType:
        return self._credential_type

    @property
    def verification(self) -> Verification:
        return self._verification

    @property
    def timeout(self) -> Duration:
        return self._timeout

    @property
    def security(self) -> CredentialSecurity:
        return self._security

    @property
    def scope(self) -> Optional[ScopeImpl]:
        return self._scope

    @property
    def service_id(self) -> Optional[str]:
        return self._target.service

    @property
    def id(self) -> str:
        return self._id

    def register(self, credential: CredentialImpl) -> None:
        self._credentials.setdefault(id(credential), (credential, 0.0))

    def unregister(self, credential: CredentialImpl) -> None:
        self._credentials.pop(id(credential), None)

    def disable(self, credential: CredentialImpl, until: float) -> None:
        if id(credential) in self._credentials:
            self._credentials[id(credential)] = (credential, until)

    def enable(self, credential: CredentialImpl) -> None:
        self.disable(credential, 0.0)

    def accepts(self, identity: IdentityImpl, proof: str, now: float) -> bool:
        """Whether a known proof is accepted for an identity: it equals the content of a registered credential of the
        identity, which isn't disabled at the time. A delivering provider accepts only the proofs it delivered."""
        if self._verification != Verification.KNOWN:
            return False
        for credential, until in self._credentials.values():
            if credential.identity is identity and credential.content == proof and until <= now:
                return True
        return False

    def credential_of(self, identity: IdentityImpl, now: float) -> Optional[CredentialImpl]:
        """A registered credential of an identity, not disabled at the time, e.g., to deliver a proof for it."""
        for credential, until in self._credentials.values():
            if credential.identity is identity and until <= now:
                return credential
        return None

    def set_service(self, srv_id: str):
        if self._target.service is None:
            self._target.service = srv_id
        # Due to the way a configuration works from version 0.6.0, the same service can be set multiple times. So we
        # just ignore it.
        elif self._target.service == srv_id:
            pass
        else:
            # A provider is the authentication target of its service, e.g., for the next factor of an access scheme.
            raise ConfigurationError(f"Authentication provider '{self._id}' is already used by the service "
                                     f"'{self._target.service}' and can't be used by '{srv_id}' as well. Each service "
                                     f"needs its own provider. A credential can be registered with several of them.")

    def _set_address(self, ip: Optional[IPAddress]):
        if self._target.address is None:
            self._target.address = ip
        else:
            raise ConfigurationError(f"The authentication provider '{self._id}' already has an address.")

    @staticmethod
    def cast_from(other: AuthenticationProvider) -> 'AuthenticationProviderImpl':
        if isinstance(other, AuthenticationProviderImpl):
            return other
        else:
            raise ValueError("Malformed underlying object passed with the AuthenticationProvider interface")


class InboxImpl(Inbox):
    def __init__(self, name: str, node_id: str, path: str):
        self._name = name
        self._node_id = node_id
        self._path = path
        # The identities holding the inbox, each with the address it knows the inbox by
        self._holders: List[Tuple[IdentityImpl, str]] = []

    @property
    def name(self) -> str:
        return self._name

    @property
    def node_id(self) -> str:
        return self._node_id

    @property
    def path(self) -> str:
        return self._path

    @property
    def holders(self) -> List[Tuple[IdentityImpl, str]]:
        return self._holders

    def __repr__(self) -> str:
        return f"Inbox('{self._name}', node='{self._node_id}', path='{self._path}')"

    @staticmethod
    def cast_from(o: Inbox) -> 'InboxImpl':
        if isinstance(o, InboxImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Inbox interface")
