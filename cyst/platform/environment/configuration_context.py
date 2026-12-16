from __future__ import annotations

import uuid

from typing import TYPE_CHECKING, Dict, List, Optional, Union

from cyst.api.environment.configuration import ContextConfiguration
from cyst.api.environment.message import Request
from cyst.api.host.service import Service
from cyst.api.logic.access import AccessLevel, AuthenticationTarget, Verification
from cyst.api.logic.context import Context, ContextKind, ContextState
from cyst.api.logic.identity import GrantProof, IdentityState
from cyst.api.logic.privilege import Privileges
from cyst.api.network.node import Node
from cyst.api.network.session import Session

from cyst.platform.environment.message import MessageImpl
from cyst.platform.host.service import ServiceImpl
from cyst.platform.logic.access import AccessSchemeImpl, AuthenticationProviderImpl
from cyst.platform.logic.context import ContextImpl, PendingLogin
from cyst.platform.logic.identity import IdentityImpl, cap, covers, validate
from cyst.platform.network.node import NodeImpl
from cyst.platform.network.session import SessionImpl

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform


class ContextConfigurationImpl(ContextConfiguration):

    def __init__(self, platform: CYSTPlatform):
        self._platform = platform
        # The own contexts of services, by their IDs, established when first needed
        self._own: Dict[str, ContextImpl] = {}
        # The contexts bound at the ends of sessions, by the sessions' IDs
        self._bound: Dict[str, ContextImpl] = {}
        # The token contexts, by their tokens: a token is valid where its issuer authenticates
        self._tokens: Dict[str, List[ContextImpl]] = {}

    # ------------------------------------------------------------------------------------------------------------------
    # Finding contexts
    def get_contexts(self, holder: Union[Request, Service, Session]) -> List[Context]:
        if isinstance(holder, Service):
            contexts = [self._own_context(ServiceImpl.cast_from(holder))]
        elif isinstance(holder, Session):
            contexts = [self._live(self._bound.get(SessionImpl.cast_from(holder).id))]
        elif isinstance(holder, (Request, MessageImpl)):
            # A model asks with its view of the request; the record is behind it
            request = MessageImpl.cast_from(self._platform._platform_interface.record_of(holder))
            performer = self._performer(request)
            contexts = [performer, *self._presented(request), None if performer else self._anonymous(request)]
        else:
            raise ValueError(f"Contexts are of a request, a service, or a session, not of {type(holder).__name__}.")
        return [c for c in contexts if c is not None]

    def _presented(self, request: MessageImpl) -> List[ContextImpl]:
        """The contexts of the tokens a request carries that are valid at its destination: issued by a provider that
        is the last factor of a scheme of the destination service issuing tokens."""
        transit = request.transit
        if transit is None or not request.presented_tokens:
            return []
        node = self._platform._general_configuration.get_object_by_id(transit.current.id, Node)
        service = node.services.get(request.dst_service)
        if service is None or not service.passive_service:
            return []
        authorities = [AccessSchemeImpl.cast_from(s).factors[-1][0] for s in service.passive_service.access_schemes
                       if s.factors and AccessSchemeImpl.cast_from(s).issues == ContextKind.TOKEN]
        # A pending token is valid only at the service its login started at
        return [c for token in request.presented_tokens for c in self._tokens.get(token, [])
                if (c.state == ContextState.ACTIVE and any(c.issuer is a for a in authorities)) or
                (c.state == ContextState.PENDING and c.service is service)]

    def _performer(self, request: MessageImpl) -> Optional[Context]:
        """The context a request is performed under, where it is: through a session ending here, the context at its
        end; from a service here, its own; otherwise anonymous."""
        transit = request.transit
        if transit is None:
            return None
        here = transit.current.id
        if request.session is not None and SessionImpl.cast_from(request.session).endpoint.id == here:
            return self._live(self._bound.get(SessionImpl.cast_from(request.session).id))
        requester = transit.requester
        if requester is not None and requester.node_id == here:
            # The requester names the sending service on its node
            node = self._platform._general_configuration.get_object_by_id(here, Node)
            sender = node.services.get(requester.service_name)
            return self._own_context(ServiceImpl.cast_from(sender)) if sender else None
        return None

    def _anonymous(self, request: MessageImpl) -> Optional[ContextImpl]:
        """The context a request that carries no identity is performed under where it is: Anonymous, with no
        privileges, in the node's scope. A new one for each request, as it exists only for the request."""
        transit = request.transit
        if transit is None:
            return None
        node = self._platform._general_configuration.get_object_by_id(transit.current.id, Node)
        identities = self._platform._identity_configuration
        return ContextImpl(ContextKind.ANONYMOUS, IdentityImpl.cast_from(identities.anonymous),
                           Privileges(AccessLevel.NONE), identities.node_scope(node), node,
                           node.services.get(request.dst_service))

    def _own_context(self, service: ServiceImpl) -> Optional[ContextImpl]:
        """A service's own context: its owner, with the owner's privileges in the node's scope, capped by the service's
        access level. Established when first needed, and fixed then."""
        if service.id not in self._own:
            if not service.node_id:
                return None
            node = self._platform._general_configuration.get_object_by_id(service.node_id, Node)
            identities = self._platform._identity_configuration
            scope = identities.node_scope(node)
            owner = IdentityImpl.cast_from(service.owner)
            privileges = cap(identities.privileges(owner, scope), service.service_access_level)
            self._own[service.id] = ContextImpl(ContextKind.OWN, owner, privileges, scope, node, service)
        return self._own[service.id]

    @staticmethod
    def _live(context: Optional[ContextImpl]) -> Optional[ContextImpl]:
        """The context, unless it ended: an active one, or a pending one, which a model may advance."""
        return context if context is not None and context.state != ContextState.ENDED else None

    # ------------------------------------------------------------------------------------------------------------------
    # Operations
    def inherit(self, session: Session, service: Service) -> Context:
        session = SessionImpl.cast_from(session)
        service = ServiceImpl.cast_from(service)
        if session.endpoint.id != service.node_id or session.end[1] != service.name:
            raise ValueError(f"The session {session.id} doesn't end at the service {service.id}.")
        self._check_unbound(session)
        own = self._own_context(service)
        context = ContextImpl(ContextKind.CHANNEL, IdentityImpl.cast_from(own.identity), own.privileges, own.scope,
                              own.node, service, session)
        self._bound[session.id] = context
        return context

    def establish(self, at: Union[Session, Service], identity: str, proofs: List[str]) -> Optional[Context]:
        general = self._platform._general_configuration
        access = self._platform._access_configuration

        if isinstance(at, Session):
            # A login over a channel, e.g., SSH: the context is bound at the session's end
            session = SessionImpl.cast_from(at)
            self._check_unbound(session)
            node = general.get_object_by_id(session.endpoint.id, Node)
            service = node.services.get(session.end[1])
            attempt = access.attempt(service, identity, proofs, ContextKind.CHANNEL) if service else None
            if attempt is None:
                return None
            context = self._login(ContextKind.CHANNEL, attempt, len(proofs), node, service, session=session)
            self._bound[session.id] = context
            return context

        # A login issuing a token, e.g., a web login: the context is referenced by the token, valid where the provider
        # that verified the last factor authenticates; a pending one only where the login started
        service = ServiceImpl.cast_from(at)
        node = general.get_object_by_id(service.node_id, Node)
        attempt = access.attempt(service, identity, proofs, ContextKind.TOKEN)
        if attempt is None:
            return None
        token = str(uuid.uuid4())
        context = self._login(ContextKind.TOKEN, attempt, len(proofs), node, service, token=token)
        self._tokens.setdefault(token, []).append(context)
        return context

    def _login(self, kind: ContextKind, attempt, passed: int, node: Node, service: Service,
               session: Optional[Session] = None, token: Optional[str] = None) -> ContextImpl:
        """A context of a login whose first factors passed: active if a scheme completed, pending otherwise, with its
        next factor challenged."""
        identity, schemes, complete = attempt
        identities = self._platform._identity_configuration
        scope = identities.node_scope(node)
        clock = self._platform.clock.current_time
        if complete:
            return ContextImpl(kind, identity, identities.privileges(identity, scope), scope, node, service, session,
                               token=token, issuer=schemes[0].factors[-1][0])
        context = ContextImpl(kind, identity, Privileges(AccessLevel.NONE), scope, node, service, session,
                              token=token, pending=PendingLogin(schemes, passed), clock=clock)
        self._challenge(context)
        return context

    def _challenge(self, context: ContextImpl) -> None:
        """Challenges the next factor of a pending login: its time starts, and a delivering provider delivers a proof
        to the identity's inbox."""
        pending = context.pending
        provider = AuthenticationProviderImpl.cast_from(pending.schemes[0].factors[pending.passed][0])
        timeout = provider.timeout.to_float()
        pending.deadline = self._platform.clock.current_time() + timeout if timeout > 0 else None
        for scheme in pending.schemes:
            next_provider = AuthenticationProviderImpl.cast_from(scheme.factors[pending.passed][0])
            if next_provider.verification == Verification.DELIVERED and id(next_provider) not in pending.delivered:
                proof = self._platform._access_configuration.deliver(IdentityImpl.cast_from(context.identity),
                                                                     next_provider, context.service)
                if proof is not None:
                    pending.delivered[id(next_provider)] = proof

    def advance(self, context: Context, proofs: List[str]) -> Context:
        context = ContextImpl.cast_from(context)
        if context.state != ContextState.PENDING:
            raise ValueError(f"The context {context!r} isn't pending.")
        access = self._platform._access_configuration
        identity = IdentityImpl.cast_from(context.identity)
        now = self._platform.clock.current_time()
        for proof in proofs:
            pending = context.pending
            schemes = [s for s in pending.schemes if self._accepts(s.factors[pending.passed][0], identity, proof,
                                                                    pending, now)]
            # All factors are of one identity, the one the login started with
            if not schemes or access.identity_at(schemes[0].factors[pending.passed][0], identity.name) is not identity:
                context.set_ended()
                return context
            pending.schemes = schemes
            pending.passed += 1
            complete = [s for s in schemes if len(s.factors) == pending.passed]
            if complete:
                identities = self._platform._identity_configuration
                context.activate(identities.privileges(identity, context.scope), complete[0].factors[-1][0])
                return context
            pending.schemes = [s for s in schemes if len(s.factors) > pending.passed]
            self._challenge(context)
        return context

    @staticmethod
    def _accepts(provider, identity: IdentityImpl, proof: str, pending: PendingLogin, now: float) -> bool:
        provider = AuthenticationProviderImpl.cast_from(provider)
        if provider.verification == Verification.DELIVERED:
            return pending.delivered.get(id(provider)) == proof
        return provider.accepts(identity, proof, now)

    def get_challenge(self, context: Context) -> Optional[AuthenticationTarget]:
        context = ContextImpl.cast_from(context)
        if context.state != ContextState.PENDING:
            return None
        pending = context.pending
        return AuthenticationProviderImpl.cast_from(pending.schemes[0].factors[pending.passed][0]).target

    def get_token(self, context: Context) -> Optional[str]:
        return ContextImpl.cast_from(context).token

    def assume(self, context: Context, identity: str, proofs: List[str]) -> Optional[Context]:
        context = self._current_at_session_end(context)
        identities = self._platform._identity_configuration
        access = self._platform._access_configuration
        scope = context.scope
        target = scope.identities.by_name(identity)
        if target is None or target.state != IdentityState.ENABLED:
            return None
        subject = IdentityImpl.cast_from(context.identity)

        def proves(whose: IdentityImpl) -> bool:
            return bool(proofs) and any(access.credential_content(c) == proofs[0] for c in access.credentials(whose))

        allowed = any(proof == GrantProof.NONE or
                      (proof == GrantProof.TARGET and proves(target)) or
                      (proof == GrantProof.SUBJECT and proves(subject))
                      for proof in identities.grants_assuming(subject, target, scope))
        if not allowed:
            return None
        assumed = ContextImpl(ContextKind.CHANNEL, target, identities.privileges(target, scope), scope, context.node,
                              context.service, context.session)
        assumed.set_previous(context)
        self._bound[SessionImpl.cast_from(context.session).id] = assumed
        return assumed

    def _current_at_session_end(self, context: Context) -> ContextImpl:
        context = ContextImpl.cast_from(context)
        if context.kind != ContextKind.CHANNEL or context.state != ContextState.ACTIVE or \
                self._bound.get(SessionImpl.cast_from(context.session).id) is not context:
            raise ValueError(f"{context!r} isn't the active context at the end of a session.")
        return context

    def change_privileges(self, context: Context, privileges: Privileges) -> Context:
        context = ContextImpl.cast_from(context)
        if context.state != ContextState.ACTIVE:
            raise ValueError(f"{context!r} isn't active.")
        validate(privileges)
        held = self._platform._identity_configuration.privileges(context.identity, context.scope)
        if not covers(held, privileges):
            raise ValueError(f"The privileges {privileges} exceed what {context.identity!r} has in its scope.")
        context.set_privileges(privileges)
        return context

    def derive(self, context: Context, session: Session) -> Context:
        context = ContextImpl.cast_from(context)
        session = SessionImpl.cast_from(session)
        if context.state != ContextState.ACTIVE:
            raise ValueError(f"{context!r} isn't active.")
        if context.kind == ContextKind.ANONYMOUS:
            raise ValueError("Nothing can be derived from an anonymous context.")
        if session.endpoint.id != NodeImpl.cast_from(context.node).id:
            raise ValueError(f"The session {session.id} doesn't end on the node of {context!r}.")
        self._check_unbound(session)
        service = context.node.services.get(session.end[1])
        child = ContextImpl(ContextKind.CHANNEL, IdentityImpl.cast_from(context.identity), context.privileges,
                            context.scope, context.node, service, session)
        self._bound[session.id] = child
        return child

    def end(self, context: Context) -> None:
        context = ContextImpl.cast_from(context)
        if context.kind == ContextKind.OWN:
            raise ValueError("The own context of a service ends only with the service.")
        context.set_ended()
        # Ending an assumed identity returns to the context it replaced, as exiting su does
        previous = context.previous
        if previous is not None and context.session is not None:
            session_id = SessionImpl.cast_from(context.session).id
            if self._bound.get(session_id) is context:
                self._bound[session_id] = previous

    def _check_unbound(self, session: SessionImpl) -> None:
        if self._live(self._bound.get(session.id)) is not None:
            raise ValueError(f"A context is already bound at the end of the session {session.id}.")
