import uuid

from typing import Dict, List, Tuple, Optional
from netaddr import IPAddress

from cyst.api.logic.access import AccessLevel, Authorization, AuthenticationProvider, AuthenticationTarget, \
    AuthenticationProviderType, AccessScheme, Credential, CredentialSecurity, CredentialType
from cyst.api.logic.identity import Identity
from cyst.api.utils.duration import Duration
from cyst.api.environment.errors import ConfigurationError

from cyst.platform.logic.identity import IdentityImpl, ScopeImpl


class AuthorizationImpl(Authorization):
    def __init__(self, identity: Optional[Identity] = None, nodes: List[str] = None, services: List[str] = None,
                 access_level: AccessLevel = AccessLevel.NONE, id: Optional[str] = None, token: Optional[str] = None):
        if services is None or not services:
            services = ["*"]
        if nodes is None or not nodes:
            nodes = ["*"]
        self._id = id
        self._identity = identity
        self._nodes = nodes
        self._services = services
        self._access_level = access_level
        self._token = token
        self._expiration: Optional[Duration] = None  # TODO

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, AuthorizationImpl):
            return NotImplemented
        if not other:
            return False

        other = AuthorizationImpl.cast_from(other)
        return self.id == other.id or (
                self.identity == other.identity and
                self.nodes == other.nodes and
                self.services == other.services and
                self.access_level == other.access_level and
                self.token == other.token
        )

    @property
    def id(self) -> str:
        #MYPY: complains about optionality of the id, it is also noted, that it is suspicious in Authorization class
        return self._id

    @id.setter
    def id(self, value: str) -> None:
        self._id = value

    @property
    def identity(self) -> Identity:
        return self._identity

    @identity.setter
    def identity(self, value: Identity) -> None:
        self._identity = value

    @property
    def nodes(self) -> List[str]:
        return self._nodes

    @nodes.setter
    def nodes(self, value: List[str]) -> None:
        self._nodes = value

    @property
    def services(self) -> List[str]:
        return self._services

    @services.setter
    def services(self, value: List[str]) -> None:
        self._services = value

    @property
    def access_level(self) -> AccessLevel:
        return self._access_level

    @access_level.setter
    def access_level(self, value: AccessLevel) -> None:
        self._access_level = value

    @property
    def token(self) -> Optional[uuid.UUID]:
        return self._token #MYPY: Authorization has token as not null, however there are calls to this implementation, that do not set it and therefore it can be null. Is relaxing authorization by making token null the correct choice?
    #Also UUID and str is not unified


    @token.setter
    def token(self, value: uuid.UUID) -> None:
        self._token = value #MYPY: uid vs str

    def matching_id(self, other: Authorization):
        return self.id == AuthorizationImpl.cast_from(other).id

    def __str__(self) -> str:
        return "[Id: {}, Identity: {}, Nodes: {}, Services: {}, Access Level: {}, Token: {}]".format(self.id,
                                                                                                     self.identity,
                                                                                                     self.nodes,
                                                                                                     self.services,
                                                                                                     self.access_level.name,
                                                                                                     self.token)

    def __repr__(self) -> str:
        return self.__str__()

    @staticmethod
    def cast_from(o: Authorization) -> 'AuthorizationImpl':
        if isinstance(o, AuthorizationImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Authorization interface")

    @property
    def expiration(self) -> Optional[Duration]:
        return self._expiration



class CredentialImpl(Credential):
    def __init__(self, identity: IdentityImpl, type: CredentialType, security: CredentialSecurity, content: str):
        self._identity = identity
        self._type = type
        self._security = security
        # Not exposed: the content is obtained through the access configuration
        self._content = content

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
                 ip: Optional[IPAddress] = None):
        self._address = ip
        self._service = service
        self._credential_types = credential_types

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


class AccessSchemeImpl(AccessScheme):
    def __init__(self, id: str):
        self._providers: List[Tuple[AuthenticationProvider, int]] = []
        self._id = id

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
                 scope: Optional[ScopeImpl] = None):
        self._provider_type = provider_type
        self._credential_type = credential_type
        self._security = security
        self._timeout = timeout
        # The scope a remote or proxy provider is the authority of; a local one verifies the scope of its service
        self._scope = scope
        # The registered credentials, each with the time of the platform until which it is refused
        self._credentials: Dict[int, Tuple[CredentialImpl, float]] = {}
        self._target = AuthenticationTargetImpl([credential_type])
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
        """Whether a proof is accepted for an identity: it equals the content of a registered credential of the
        identity, which isn't disabled at the time."""
        for credential, until in self._credentials.values():
            if credential.identity is identity and credential.content == proof and until <= now:
                return True
        return False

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
