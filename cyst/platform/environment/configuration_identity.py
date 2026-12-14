from __future__ import annotations

import uuid

from typing import TYPE_CHECKING, Dict, List, Optional, Union

from cyst.api.environment.configuration import IdentityConfiguration
from cyst.api.host.service import Service
from cyst.api.logic.identity import Identity, IdentityState, Scope, ScopeType
from cyst.api.network.node import Node

from cyst.platform.host.service import ServiceImpl
from cyst.platform.logic.identity import IdentityImpl, ScopeImpl
from cyst.platform.network.node import NodeImpl

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform


class IdentityConfigurationImpl(IdentityConfiguration):

    def __init__(self, platform: CYSTPlatform):
        self._platform = platform
        # The own scopes of nodes and passive services, by their IDs
        self._node_scopes: Dict[str, ScopeImpl] = {}
        self._service_scopes: Dict[str, ScopeImpl] = {}

    # ------------------------------------------------------------------------------------------------------------------
    # Scopes
    def create_scope(self, type: ScopeType, name: str, id: str = "") -> Scope:
        if type in (ScopeType.NODE, ScopeType.SERVICE):
            raise ValueError(f"A scope of the type {type.name} is created with its {type.name.lower()}.")
        return self._new_scope(id or name or str(uuid.uuid4()), name, type)

    def scope_of(self, node: Node, service: Optional[Service] = None) -> Optional[Scope]:
        if service is not None:
            return self._service_scopes.get(ServiceImpl.cast_from(service).id)
        return self.node_scope(node)

    def node_scope(self, node: Node) -> ScopeImpl:
        """The own scope of a node, created when it is first needed."""
        node_id = NodeImpl.cast_from(node).id
        if node_id not in self._node_scopes:
            self._node_scopes[node_id] = self._new_scope(f"{node_id}.scope", "", ScopeType.NODE)
        return self._node_scopes[node_id]

    def service_scope(self, service: Service) -> ScopeImpl:
        """The own scope of a passive service, created when it is first needed: for a service that keeps users."""
        service = ServiceImpl.cast_from(service)
        if service.id not in self._service_scopes:
            self._service_scopes[service.id] = self._new_scope(f"{service.id}.scope", service.name, ScopeType.SERVICE)
        return self._service_scopes[service.id]

    def add_trust(self, scope: Scope, trusted: Scope) -> None:
        scope = ScopeImpl.cast_from(scope)
        trusted = ScopeImpl.cast_from(trusted)
        if trusted is not scope and trusted not in scope.trusts:
            scope.trusts.append(trusted)

    def remove_trust(self, scope: Scope, trusted: Scope) -> None:
        scope = ScopeImpl.cast_from(scope)
        trusted = ScopeImpl.cast_from(trusted)
        if trusted in scope.trusts:
            scope.trusts.remove(trusted)

    def trusts(self, scope: Scope) -> List[Scope]:
        return list(ScopeImpl.cast_from(scope).trusts)

    # ------------------------------------------------------------------------------------------------------------------
    # Identities
    def create_identity(self, scope: Scope, name: str, identifier: str = "", enabled: bool = True) -> Identity:
        scope = ScopeImpl.cast_from(scope)
        if scope.by_name(name):
            raise ValueError(f"The scope {scope.id} already has an identity '{name}'.")
        if identifier and scope.by_identifier(identifier):
            raise ValueError(f"The scope {scope.id} already has an identity with the identifier '{identifier}'.")
        identity = IdentityImpl(identifier or scope.free_identifier(), name, scope, enabled)
        scope.add(identity)
        return identity

    def get_identity(self, scope: Scope, name: str) -> Optional[Identity]:
        return ScopeImpl.cast_from(scope).by_name(name)

    def get_identity_by_identifier(self, scope: Scope, identifier: str) -> Optional[Identity]:
        return ScopeImpl.cast_from(scope).by_identifier(identifier)

    def identities(self, scope: Scope) -> List[Identity]:
        return list(ScopeImpl.cast_from(scope).identities())

    def rename_identity(self, identity: Identity, name: str) -> None:
        identity = IdentityImpl.cast_from(identity)
        if identity.state == IdentityState.DELETED:
            raise ValueError(f"The identity {identity!r} is deleted.")
        if identity.scope.by_name(name):
            raise ValueError(f"The scope {identity.scope.id} already has an identity '{name}'.")
        identity.scope.rename(identity, name)
        identity.set_name(name)

    def delete_identity(self, identity: Identity) -> None:
        identity = IdentityImpl.cast_from(identity)
        identity.scope.remove(identity)
        identity.set_state(IdentityState.DELETED)

    def set_enabled(self, identity: Identity, enabled: bool) -> None:
        identity = IdentityImpl.cast_from(identity)
        if identity.state == IdentityState.DELETED:
            raise ValueError(f"The identity {identity!r} is deleted.")
        identity.set_state(IdentityState.ENABLED if enabled else IdentityState.DISABLED)

    def state(self, identity: Identity) -> IdentityState:
        return IdentityImpl.cast_from(identity).state

    def is_valid_in(self, identity: Identity, scope: Scope) -> bool:
        own = IdentityImpl.cast_from(identity).scope
        scope = ScopeImpl.cast_from(scope)
        return own is scope or own in scope.trusts

    # ------------------------------------------------------------------------------------------------------------------
    # Internal
    def resolve(self, scope: Scope, name: str) -> IdentityImpl:
        """An identity of a scope by its name, created if the scope doesn't have it: the owner given by a name."""
        identity = self.get_identity(scope, name)
        return IdentityImpl.cast_from(identity or self.create_identity(scope, name))

    def owner_on(self, node: Node, owner: Union[Identity, str]) -> IdentityImpl:
        """The owner of something on a node: an identity, which must be valid in the node's scope, or a name there."""
        scope = self.node_scope(node)
        if isinstance(owner, str):
            return self.resolve(scope, owner)
        if not self.is_valid_in(owner, scope):
            raise ValueError(f"The identity {owner!r} can't be used on the node {NodeImpl.cast_from(node).id}: its "
                             f"scope isn't trusted there.")
        return IdentityImpl.cast_from(owner)

    def _new_scope(self, id: str, name: str, type: ScopeType) -> ScopeImpl:
        self._platform._general_configuration.ensure_free(id)
        scope = ScopeImpl(id, name, type)
        self._platform._general_configuration.add_object(id, scope)
        return scope
