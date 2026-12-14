from __future__ import annotations

import uuid

from typing import TYPE_CHECKING, List, Optional

from netaddr import IPAddress

from cyst.api.environment.configuration import AccessConfiguration
from cyst.api.host.service import Service
from cyst.api.logic.access import Authorization, AccessScheme, AuthenticationProvider, AccessLevel, \
    AuthenticationProviderType, Credential, CredentialSecurity, CredentialType
from cyst.api.logic.identity import Identity, IdentityState, Scope
from cyst.api.network.node import Node
from cyst.api.utils.duration import Duration

from cyst.platform.host.service import PassiveServiceImpl, ServiceImpl
from cyst.platform.logic.access import AuthenticationProviderImpl, AccessSchemeImpl, AuthorizationImpl, CredentialImpl
from cyst.platform.logic.identity import IdentityImpl, ScopeImpl, has
from cyst.platform.network.node import NodeImpl

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform


class AccessConfigurationImpl(AccessConfiguration):
    def __init__(self, platform: CYSTPlatform):
        self._platform = platform
        self._credentials: List[CredentialImpl] = []

    # ------------------------------------------------------------------------------------------------------------------
    # Providers
    def create_authentication_provider(self, provider_type: AuthenticationProviderType,
                                       credential_type: CredentialType, security: CredentialSecurity,
                                       ip: Optional[IPAddress], timeout: Duration, scope: Optional[Scope] = None,
                                       id: str = "") -> AuthenticationProvider:
        if provider_type != AuthenticationProviderType.LOCAL and scope is None:
            raise ValueError(f"A {provider_type.name.lower()} authentication provider needs the scope it is the "
                             f"authority of.")
        id = id or str(uuid.uuid4())
        provider = AuthenticationProviderImpl(provider_type, credential_type, security, ip, timeout, id,
                                              ScopeImpl.cast_from(scope) if scope else None)
        self._platform._general_configuration.add_object(id, provider)
        return provider

    def provider_scope(self, provider: AuthenticationProvider) -> Optional[ScopeImpl]:
        """The scope a provider verifies: a remote or proxy provider's own, or the scope of the service a local one is
        provided by: the service's own, or its node's. None for a local provider not provided by a service on a node."""
        provider = AuthenticationProviderImpl.cast_from(provider)
        if provider.scope:
            return provider.scope
        if not provider.service_id:
            return None
        general = self._platform._general_configuration
        service = ServiceImpl.cast_from(general.get_object_by_id(provider.service_id, Service))
        identities = self._platform._identity_configuration
        own = identities.get_scope(None, service)
        if own:
            return ScopeImpl.cast_from(own)
        if not service.node_id:
            return None
        return identities.node_scope(general.get_object_by_id(service.node_id, Node))

    # ------------------------------------------------------------------------------------------------------------------
    # Credentials
    def create_credential(self, identity: Identity, type: CredentialType, security: CredentialSecurity,
                          content: str = "") -> Credential:
        credential = CredentialImpl(IdentityImpl.cast_from(identity), type, security, content or str(uuid.uuid4()))
        self._credentials.append(credential)
        return credential

    def register_credential(self, provider: AuthenticationProvider, credential: Credential) -> None:
        provider = AuthenticationProviderImpl.cast_from(provider)
        credential = CredentialImpl.cast_from(credential)
        if credential.type != provider.credential_type:
            raise ValueError(f"{credential!r} is of another kind than the provider '{provider.id}' accepts: "
                             f"{provider.credential_type.name}.")
        if self.provider_scope(provider) is not credential.identity.scope:
            raise ValueError(f"{credential!r} can't be registered with the provider '{provider.id}': its identity "
                             f"isn't of the scope the provider verifies.")
        provider.register(credential)

    def unregister_credential(self, provider: AuthenticationProvider, credential: Credential) -> None:
        AuthenticationProviderImpl.cast_from(provider).unregister(CredentialImpl.cast_from(credential))

    def credentials(self, identity: Identity) -> List[Credential]:
        identity = IdentityImpl.cast_from(identity)
        return [c for c in self._credentials if c.identity.same(identity)]

    def credential_content(self, credential: Credential) -> str:
        return CredentialImpl.cast_from(credential).content

    def set_credential_content(self, credential: Credential, content: str) -> None:
        CredentialImpl.cast_from(credential).set_content(content)

    def disable_credential(self, provider: AuthenticationProvider, credential: Credential, time: float) -> None:
        AuthenticationProviderImpl.cast_from(provider).disable(CredentialImpl.cast_from(credential), time)

    def enable_credential(self, provider: AuthenticationProvider, credential: Credential) -> None:
        AuthenticationProviderImpl.cast_from(provider).enable(CredentialImpl.cast_from(credential))

    # ------------------------------------------------------------------------------------------------------------------
    # Schemes and authentication
    def create_access_scheme(self, id: str = "") -> AccessScheme:
        id = id or str(uuid.uuid4())
        scheme = AccessSchemeImpl(id)
        self._platform._general_configuration.add_object(scheme.id, scheme)
        return scheme

    def add_provider_to_scheme(self, provider: AuthenticationProvider, scheme: AccessScheme) -> None:
        AccessSchemeImpl.cast_from(scheme).add_provider(provider)

    def authenticate(self, service: Service, node: Node, identity: str, proofs: List[str]) -> Optional[Authorization]:
        authenticated = self.authenticated(service, identity, proofs)
        return self._authorization(authenticated, service, node) if authenticated else None

    def authenticated(self, service: Service, identity: str, proofs: List[str]) -> Optional[IdentityImpl]:
        """The identity of the name that an access scheme of a service accepts the proofs for, or None."""
        if not isinstance(service, PassiveServiceImpl):
            return None
        schemes = [AccessSchemeImpl.cast_from(s) for s in service.access_schemes]
        applicable = [s for s in schemes if len(s.factors) == len(proofs)]
        if not applicable and any(len(s.factors) > len(proofs) for s in schemes):
            raise ValueError(f"The service {service.id} has no access scheme with {len(proofs)} factor(s), only ones "
                             f"with more, which need an authentication exchange that isn't modelled yet.")

        now = self._platform.clock.current_time()
        for scheme in applicable:
            authenticated = self._authenticated(scheme, identity, proofs, now)
            if authenticated:
                return authenticated
        return None

    def _authenticated(self, scheme: AccessSchemeImpl, name: str, proofs: List[str],
                       now: float) -> Optional[IdentityImpl]:
        """The identity of the name that each factor of a scheme accepts its proof for, the same in all of them."""
        authenticated = None
        for (provider, _), proof in zip(scheme.factors, proofs):
            scope = self.provider_scope(provider)
            identity = scope.identities.by_name(name) if scope else None
            if identity is None or identity.state != IdentityState.ENABLED:
                return None
            if authenticated is not None and identity is not authenticated:
                return None
            if not AuthenticationProviderImpl.cast_from(provider).accepts(identity, proof, now):
                return None
            authenticated = identity
        return authenticated

    def _authorization(self, identity: IdentityImpl, service: PassiveServiceImpl, node: Node) -> Authorization:
        """An authorization at a service, with the access level of the identity's privileges in the node's scope."""
        identities = self._platform._identity_configuration
        privileges = identities.privileges(identity, identities.node_scope(node))
        if has(privileges, AccessLevel.ELEVATED):
            level = AccessLevel.ELEVATED
        elif has(privileges, AccessLevel.LIMITED):
            level = AccessLevel.LIMITED
        else:
            level = AccessLevel.NONE
        authorization = AuthorizationImpl(identity=identity, nodes=[NodeImpl.cast_from(node).id],
                                          services=[service.name], access_level=level, id=str(uuid.uuid4()))
        service.add_active_authorization(authorization)
        return authorization

    def create_service_access(self, service: Service, identity: Identity,
                              contents: Optional[List[str]] = None) -> List[Credential]:
        schemes = service.passive_service.access_schemes if service.passive_service else []
        if not schemes:
            raise ValueError(f"The service {ServiceImpl.cast_from(service).id} has no access scheme.")
        factors = AccessSchemeImpl.cast_from(schemes[0]).factors
        contents = contents or [""] * len(factors)
        if len(contents) != len(factors):
            raise ValueError(f"There are {len(contents)} contents for {len(factors)} factor(s).")

        credentials = []
        for (provider, _), content in zip(factors, contents):
            provider = AuthenticationProviderImpl.cast_from(provider)
            credential = self.create_credential(identity, provider.credential_type, provider.security, content)
            self.register_credential(provider, credential)
            credentials.append(credential)
        return credentials

    def create_authorization(self, identity: Identity, access_level: AccessLevel, id: str,
                             nodes: Optional[List[str]] = None, services: Optional[List[str]] = None) -> Authorization:
        id = id or str(uuid.uuid4())
        authorization = AuthorizationImpl(identity=identity, access_level=access_level, id=id, nodes=nodes,
                                          services=services)
        self._platform._general_configuration.add_object(id, authorization)
        return authorization
