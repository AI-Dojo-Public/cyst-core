from __future__ import annotations

import uuid

from typing import TYPE_CHECKING, Dict, List, Optional, Tuple

from netaddr import IPAddress

from cyst.api.environment.configuration import AccessConfiguration
from cyst.api.host.service import Service
from cyst.api.logic.access import AccessScheme, AuthenticationProvider, AuthenticationProviderType, Credential, \
    CredentialSecurity, CredentialType, Inbox, Verification
from cyst.api.logic.data import DataAccess
from cyst.api.utils.counter import Counter
from cyst.api.logic.context import Context, ContextKind
from cyst.api.logic.identity import Identity, IdentityState, Scope
from cyst.api.network.node import Node
from cyst.api.utils.duration import Duration

from cyst.platform.host.service import PassiveServiceImpl, ServiceImpl
from cyst.platform.logic.access import AuthenticationProviderImpl, AccessSchemeImpl, CredentialImpl, InboxImpl
from cyst.platform.logic.data import normalize_path
from cyst.platform.network.node import NodeImpl
from cyst.platform.logic.identity import IdentityImpl, ScopeImpl

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform


class AccessConfigurationImpl(AccessConfiguration):
    def __init__(self, platform: CYSTPlatform):
        self._platform = platform
        self._credentials: List[CredentialImpl] = []
        # The inboxes, by their nodes' IDs and their names
        self._inboxes: Dict[Tuple[str, str], InboxImpl] = {}

    # ------------------------------------------------------------------------------------------------------------------
    # Providers
    def create_authentication_provider(self, provider_type: AuthenticationProviderType,
                                       credential_type: CredentialType, security: CredentialSecurity,
                                       ip: Optional[IPAddress], timeout: Duration, scope: Optional[Scope] = None,
                                       id: str = "", verification: Verification = Verification.KNOWN
                                       ) -> AuthenticationProvider:
        if provider_type != AuthenticationProviderType.LOCAL and scope is None:
            raise ValueError(f"A {provider_type.name.lower()} authentication provider needs the scope it is the "
                             f"authority of.")
        id = id or str(uuid.uuid4())
        provider = AuthenticationProviderImpl(provider_type, credential_type, security, ip, timeout, id,
                                              ScopeImpl.cast_from(scope) if scope else None, verification,
                                              self._platform._keys.hash_of)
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
                          content: str = "", address: str = "", crackable: bool = False, *,
                          context: Optional[Context]) -> Credential:
        self._authorize(context, identity, own=True)
        credential = CredentialImpl(IdentityImpl.cast_from(identity), type, security, content or str(uuid.uuid4()),
                                    address, crackable)
        self._credentials.append(credential)
        return credential

    def register_credential(self, provider: AuthenticationProvider, credential: Credential, *,
                            context: Optional[Context]) -> None:
        provider = AuthenticationProviderImpl.cast_from(provider)
        credential = CredentialImpl.cast_from(credential)
        self._authorize(context, credential.identity, own=True)
        if credential.type != provider.credential_type:
            raise ValueError(f"{credential!r} is of another kind than the provider '{provider.id}' accepts: "
                             f"{provider.credential_type.name}.")
        if self.provider_scope(provider) is not credential.identity.scope:
            raise ValueError(f"{credential!r} can't be registered with the provider '{provider.id}': its identity "
                             f"isn't of the scope the provider verifies.")
        provider.register(credential)

    def unregister_credential(self, provider: AuthenticationProvider, credential: Credential, *,
                              context: Optional[Context]) -> None:
        credential = CredentialImpl.cast_from(credential)
        self._authorize(context, credential.identity, own=True)
        AuthenticationProviderImpl.cast_from(provider).unregister(credential)

    def credentials(self, identity: Identity) -> List[Credential]:
        identity = IdentityImpl.cast_from(identity)
        return [c for c in self._credentials if c.identity.same(identity)]

    def credential_content(self, credential: Credential) -> str:
        return CredentialImpl.cast_from(credential).content

    def set_credential_content(self, credential: Credential, content: str, *, context: Optional[Context]) -> None:
        credential = CredentialImpl.cast_from(credential)
        self._authorize(context, credential.identity, own=True)
        credential.set_content(content)

    def disable_credential(self, provider: AuthenticationProvider, credential: Credential, time: float, *,
                           context: Optional[Context]) -> None:
        credential = CredentialImpl.cast_from(credential)
        self._authorize(context, credential.identity)
        AuthenticationProviderImpl.cast_from(provider).disable(credential, time)

    def enable_credential(self, provider: AuthenticationProvider, credential: Credential, *,
                          context: Optional[Context]) -> None:
        credential = CredentialImpl.cast_from(credential)
        self._authorize(context, credential.identity)
        AuthenticationProviderImpl.cast_from(provider).enable(credential)

    def _authorize(self, context: Optional[Context], identity: Identity, own: bool = False) -> None:
        """Raises PermissionError unless a context may manage an identity's credentials, with `own` also its own."""
        self._platform._identity_configuration.authorize_on(context, identity, own=own)

    # ------------------------------------------------------------------------------------------------------------------
    # Schemes and authentication
    def create_access_scheme(self, id: str = "", issues: ContextKind = ContextKind.CHANNEL) -> AccessScheme:
        if issues == ContextKind.OWN:
            raise ValueError("An access scheme issues channels or tokens; an own context comes with a service.")
        id = id or str(uuid.uuid4())
        scheme = AccessSchemeImpl(id, issues)
        self._platform._general_configuration.add_object(scheme.id, scheme)
        return scheme

    def add_provider_to_scheme(self, provider: AuthenticationProvider, scheme: AccessScheme) -> None:
        AccessSchemeImpl.cast_from(scheme).add_provider(provider)

    def attempt(self, service: Service, identity: str, proofs: List[str],
                issues: ContextKind) -> Optional[Tuple[IdentityImpl, List[AccessSchemeImpl], bool]]:
        """A login against the access schemes of a service issuing the kind of context: the identity of the name whose
        proofs a scheme's first factors accept, the schemes that accept them, and whether one of them is complete, i.e.,
        has no more factors. Fewer proofs than a scheme's factors are the start of an exchange."""
        if not isinstance(service, PassiveServiceImpl):
            return None
        schemes = [s for s in map(AccessSchemeImpl.cast_from, service.access_schemes)
                   if s.issues == issues and len(s.factors) >= len(proofs) and s.factors]
        now = self._platform.clock.current_time()
        passed = [(self._passes(s, identity, proofs, now), s) for s in schemes]
        passed = [(i, s) for i, s in passed if i is not None]
        complete = [(i, s) for i, s in passed if len(s.factors) == len(proofs)]
        if complete:
            return complete[0][0], [complete[0][1]], True
        if passed:
            identity = passed[0][0]
            return identity, [s for i, s in passed if i is identity], False
        return None

    def _passes(self, scheme: AccessSchemeImpl, name: str, proofs: List[str], now: float) -> Optional[IdentityImpl]:
        """The identity of the name that each of a scheme's first factors accepts its proof for, the same in all of
        them; with no proofs, the identity the first factor would verify."""
        authenticated = None
        for (provider, _), proof in zip(scheme.factors, proofs):
            identity = self.identity_at(provider, name)
            if identity is None or (authenticated is not None and identity is not authenticated):
                return None
            if not AuthenticationProviderImpl.cast_from(provider).accepts(identity, proof, now):
                return None
            authenticated = identity
        if not proofs:
            authenticated = self.identity_at(scheme.factors[0][0], name)
        return authenticated

    def identity_at(self, provider: AuthenticationProvider, name: str) -> Optional[IdentityImpl]:
        """The enabled identity of the name in the scope a provider verifies."""
        scope = self.provider_scope(provider)
        identity = scope.identities.by_name(name) if scope else None
        return identity if identity is not None and identity.state == IdentityState.ENABLED else None

    # ------------------------------------------------------------------------------------------------------------------
    # Inboxes and delivered proofs
    def create_inbox(self, identity: Identity, node: Node, address: str, path: str, name: str = "", *,
                     context: Optional[Context]) -> Inbox:
        self._authorize(context, identity, own=True)
        identity = IdentityImpl.cast_from(identity)
        node_id = NodeImpl.cast_from(node).id
        path = normalize_path(path)
        if not name:
            name = f"inbox_{Counter().get_free(node_id + '.inbox', lambda n: (node_id, n) in self._inboxes)}"
        inbox = self._inboxes.get((node_id, name))
        if inbox is None:
            if not any(path == m.path or path.startswith(m.path.rstrip("/") + "/")
                       for m in self._platform._data_configuration.mounts(node)):
                raise ValueError(f"The inbox '{name}' on the node {node_id} is at {path}, where no volume is mounted.")
            inbox = InboxImpl(name, node_id, path)
            self._inboxes[(node_id, name)] = inbox
        elif inbox.path != path:
            raise ValueError(f"The inbox '{name}' on the node {node_id} is at {inbox.path}, not at {path}.")
        if not any(holder.same(identity) for holder, _ in inbox.holders):
            inbox.holders.append((identity, address))
        return inbox

    def inboxes(self, identity: Identity) -> List[Tuple[str, Inbox]]:
        identity = IdentityImpl.cast_from(identity)
        return [(address, inbox) for inbox in self._inboxes.values()
                for holder, address in inbox.holders if holder.same(identity)]

    def deliver(self, identity: IdentityImpl, provider: AuthenticationProvider, service: Service) -> Optional[str]:
        """Generates a one-time proof of a delivering provider for an identity's login, and delivers it as data to the
        identity's inbox its credential's address selects, readable by the inbox's holders. None if the identity has no
        credential there, or no inbox of that address."""
        provider = AuthenticationProviderImpl.cast_from(provider)
        credential = provider.credential_of(identity, self._platform.clock.current_time())
        if credential is None:
            return None
        inbox = next((i for a, i in self.inboxes(identity) if a == credential.address), None)
        if inbox is None:
            return None
        inbox = InboxImpl.cast_from(inbox)
        proof = str(uuid.uuid4())[:8]
        node = self._platform._general_configuration.get_object_by_id(inbox.node_id, Node)
        self._platform._data_configuration.create(
            node, f"{inbox.path.rstrip('/')}/{uuid.uuid4()}", identity, proof, len(proof),
            description=f"A one-time proof for a login to {ServiceImpl.cast_from(service).name}",
            access={holder: [DataAccess.READ] for holder, _ in inbox.holders}, context=None)
        return proof

    def create_service_access(self, service: Service, identity: Identity, contents: Optional[List[str]] = None, *,
                              context: Optional[Context]) -> List[Credential]:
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
            credential = self.create_credential(identity, provider.credential_type, provider.security,
                                                content, context=context)
            self.register_credential(provider, credential, context=context)
            credentials.append(credential)
        return credentials
