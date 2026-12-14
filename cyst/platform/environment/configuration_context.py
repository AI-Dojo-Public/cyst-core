from __future__ import annotations

from typing import TYPE_CHECKING, Dict, List, Optional, Union

from cyst.api.environment.configuration import ContextConfiguration
from cyst.api.environment.message import Request
from cyst.api.host.service import Service
from cyst.api.logic.context import Context, ContextKind, ContextState
from cyst.api.network.node import Node
from cyst.api.network.session import Session

from cyst.platform.environment.message import MessageImpl
from cyst.platform.host.service import ServiceImpl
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

    # ------------------------------------------------------------------------------------------------------------------
    # Finding contexts
    def get_context(self, holder: Union[Request, Service, Session]) -> Optional[Context]:
        if isinstance(holder, Service):
            return self._own_context(ServiceImpl.cast_from(holder))
        if isinstance(holder, Session):
            return self._active(self._bound.get(SessionImpl.cast_from(holder).id))
        if isinstance(holder, Request):
            return self._performer(MessageImpl.cast_from(holder))
        raise ValueError(f"A context is of a request, a service, or a session, not of {type(holder).__name__}.")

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

    def establish(self, session: Session, identity: str, proofs: List[str]) -> Optional[Context]:
        session = SessionImpl.cast_from(session)
        self._check_unbound(session)
        general = self._platform._general_configuration
        node = general.get_object_by_id(session.endpoint.id, Node)
        service = node.services.get(session.end[1])
        if service is None:
            return None

        authenticated = self._platform._access_configuration.authenticated(service, identity, proofs)
        if authenticated is None:
            return None
        identities = self._platform._identity_configuration
        scope = identities.node_scope(node)
        context = ContextImpl(ContextKind.CHANNEL, authenticated, identities.privileges(authenticated, scope), scope,
                              node, service, session)
        self._bound[session.id] = context
        return context

    def end(self, context: Context) -> None:
        context = ContextImpl.cast_from(context)
        if context.kind == ContextKind.OWN:
            raise ValueError("The own context of a service ends only with the service.")
        context.set_ended()

    def _check_unbound(self, session: SessionImpl) -> None:
        if self._active(self._bound.get(session.id)) is not None:
            raise ValueError(f"A context is already bound at the end of the session {session.id}.")
