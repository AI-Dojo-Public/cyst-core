from __future__ import annotations

import uuid

from typing import TYPE_CHECKING, Dict, List, Optional, Union

from cyst.api.environment.configuration import ContextConfiguration
from cyst.api.environment.message import Request
from cyst.api.host.service import Service
from cyst.api.logic.context import Context, ContextKind, ContextState
from cyst.api.network.node import Node
from cyst.api.network.session import Session

from cyst.platform.environment.message import MessageImpl
from cyst.platform.host.service import ServiceImpl
from cyst.platform.logic.access import AccessSchemeImpl
from cyst.platform.logic.context import ContextImpl
from cyst.platform.logic.identity import IdentityImpl, cap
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
            contexts = [self._active(self._bound.get(SessionImpl.cast_from(holder).id))]
        elif isinstance(holder, Request):
            request = MessageImpl.cast_from(holder)
            contexts = [self._performer(request), *self._presented(request)]
        else:
            raise ValueError(f"Contexts are of a request, a service, or a session, not of {type(holder).__name__}.")
        return [c for c in contexts if c is not None]

    def _presented(self, request: MessageImpl) -> List[ContextImpl]:
        """The contexts of the tokens a request carries that are valid at its destination: issued by a provider that
        is the last factor of a scheme of the destination service issuing tokens."""
        transit = request.transit
        if transit is None or not request.tokens:
            return []
        node = self._platform._general_configuration.get_object_by_id(transit.current.id, Node)
        service = node.services.get(request.dst_service)
        if service is None or not service.passive_service:
            return []
        authorities = [AccessSchemeImpl.cast_from(s).factors[-1][0] for s in service.passive_service.access_schemes
                       if s.factors and AccessSchemeImpl.cast_from(s).issues == ContextKind.TOKEN]
        return [c for token in request.tokens for c in self._tokens.get(token, [])
                if c.state == ContextState.ACTIVE and any(c.issuer is a for a in authorities)]

    def _performer(self, request: MessageImpl) -> Optional[Context]:
        """The context a request is performed under, where it is: through a session ending here, the context at its
        end; from a service here, its own; otherwise anonymous."""
        transit = request.transit
        if transit is None:
            return None
        here = transit.current.id
        if request.session is not None and SessionImpl.cast_from(request.session).endpoint.id == here:
            return self._active(self._bound.get(SessionImpl.cast_from(request.session).id))
        requester = transit.requester
        if requester is not None and requester.node_id == here:
            # The requester names the sending service on its node
            node = self._platform._general_configuration.get_object_by_id(here, Node)
            sender = node.services.get(requester.service_id)
            return self._own_context(ServiceImpl.cast_from(sender)) if sender else None
        return None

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
    def _active(context: Optional[ContextImpl]) -> Optional[ContextImpl]:
        return context if context is not None and context.state == ContextState.ACTIVE else None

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
        identities = self._platform._identity_configuration

        if isinstance(at, Session):
            # A login over a channel, e.g., SSH: the context is bound at the session's end
            session = SessionImpl.cast_from(at)
            self._check_unbound(session)
            node = general.get_object_by_id(session.endpoint.id, Node)
            service = node.services.get(session.end[1])
            authenticated = access.authenticated(service, identity, proofs, ContextKind.CHANNEL) if service else None
            if authenticated is None:
                return None
            scope = identities.node_scope(node)
            context = ContextImpl(ContextKind.CHANNEL, authenticated[0],
                                  identities.privileges(authenticated[0], scope), scope, node, service, session)
            self._bound[session.id] = context
            return context

        # A login issuing a token, e.g., a web login: the context is referenced by the token, valid where the provider
        # that verified the last factor authenticates
        service = ServiceImpl.cast_from(at)
        node = general.get_object_by_id(service.node_id, Node)
        authenticated = access.authenticated(service, identity, proofs, ContextKind.TOKEN)
        if authenticated is None:
            return None
        identity, scheme = authenticated
        scope = identities.node_scope(node)
        token = str(uuid.uuid4())
        context = ContextImpl(ContextKind.TOKEN, identity, identities.privileges(identity, scope), scope, node, service,
                              token=token, issuer=scheme.factors[-1][0])
        self._tokens.setdefault(token, []).append(context)
        return context

    def get_token(self, context: Context) -> Optional[str]:
        return ContextImpl.cast_from(context).token

    def end(self, context: Context) -> None:
        context = ContextImpl.cast_from(context)
        if context.kind == ContextKind.OWN:
            raise ValueError("The own context of a service ends only with the service.")
        context.set_ended()

    def _check_unbound(self, session: SessionImpl) -> None:
        if self._active(self._bound.get(session.id)) is not None:
            raise ValueError(f"A context is already bound at the end of the session {session.id}.")
