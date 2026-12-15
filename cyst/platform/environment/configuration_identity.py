from __future__ import annotations

import uuid

from typing import TYPE_CHECKING, Dict, Iterable, List, Optional, Set, Union

from cyst.api.environment.configuration import IdentityConfiguration
from cyst.api.host.service import Service
from cyst.api.logic.access import AccessLevel
from cyst.api.logic.context import Context, ContextKind, ContextState
from cyst.api.logic.identity import Group, GrantProof, Identity, IdentityGrant, IdentityState, Scope, ScopeType
from cyst.api.logic.privilege import IDENTITY_MANAGE, Privileges
from cyst.api.network.node import Node

from cyst.platform.host.service import ServiceImpl
from cyst.platform.logic.identity import GroupImpl, IdentityImpl, ScopeImpl, combine, covers, has, validate
from cyst.platform.network.node import NodeImpl

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform


class IdentityConfigurationImpl(IdentityConfiguration):

    def __init__(self, platform: CYSTPlatform):
        self._platform = platform
        # The own scopes of nodes and passive services, by their IDs
        self._node_scopes: Dict[str, ScopeImpl] = {}
        self._service_scopes: Dict[str, ScopeImpl] = {}
        # The authority of the well-known groups. It isn't among the run's objects: it is reached through them.
        self._world = ScopeImpl("", "World", ScopeType.WORLD)
        self._everyone = GroupImpl("0", "Everyone", self._world)
        self._world.groups.add(self._everyone)
        self._anonymous = IdentityImpl("0", "Anonymous", self._world)
        self._anonymous.set_privileges(Privileges(AccessLevel.NONE))
        self._world.identities.add(self._anonymous)
        # The identities created from a name, and the highest access level of the services naming them, if any
        self._shorthand: Dict[int, Optional[AccessLevel]] = {}

    # ------------------------------------------------------------------------------------------------------------------
    # Scopes
    def create_scope(self, type: ScopeType, name: str, id: str = "") -> Scope:
        if type in (ScopeType.NODE, ScopeType.SERVICE, ScopeType.WORLD):
            raise ValueError(f"A scope of the type {type.name} can't be created on its own.")
        return self._new_scope(id or name or str(uuid.uuid4()), name, type)

    def get_scope(self, node: Node, service: Optional[Service] = None) -> Optional[Scope]:
        if service is not None:
            return self._service_scopes.get(ServiceImpl.cast_from(service).id)
        return self.node_scope(node)

    def node_scope(self, node: Node) -> ScopeImpl:
        """The own scope of a node, created when it is first needed, with the default grant: anyone may assume any of
        its identities with that identity's proof, as su allows."""
        node_id = NodeImpl.cast_from(node).id
        if node_id not in self._node_scopes:
            scope = self._new_scope(f"{node_id}.scope", "", ScopeType.NODE)
            scope.grants.append(IdentityGrant(self._everyone, None, GrantProof.TARGET))
            self._node_scopes[node_id] = scope
        return self._node_scopes[node_id]

    def service_scope(self, service: Service) -> ScopeImpl:
        """The own scope of a passive service, created when it is first needed: for a service that keeps users or
        groups."""
        service = ServiceImpl.cast_from(service)
        if service.id not in self._service_scopes:
            self._service_scopes[service.id] = self._new_scope(f"{service.id}.scope", service.name, ScopeType.SERVICE)
        return self._service_scopes[service.id]

    def add_trust(self, scope: Scope, trusted: Scope, *, context: Optional[Context]) -> None:
        self.authorize(context, scope, AccessLevel.ELEVATED)
        scope = ScopeImpl.cast_from(scope)
        trusted = ScopeImpl.cast_from(trusted)
        if trusted is not scope and trusted not in scope.trusts:
            scope.trusts.append(trusted)

    def remove_trust(self, scope: Scope, trusted: Scope, *, context: Optional[Context]) -> None:
        self.authorize(context, scope, AccessLevel.ELEVATED)
        scope = ScopeImpl.cast_from(scope)
        trusted = ScopeImpl.cast_from(trusted)
        if trusted in scope.trusts:
            scope.trusts.remove(trusted)

    def trusts(self, scope: Scope) -> List[Scope]:
        return list(ScopeImpl.cast_from(scope).trusts)

    def set_anonymous_access(self, scope: Scope, allowed: bool, *, context: Optional[Context]) -> None:
        self.authorize(context, scope, AccessLevel.ELEVATED)
        ScopeImpl.cast_from(scope).set_anonymous_access(allowed)

    def anonymous_access(self, scope: Scope) -> bool:
        return ScopeImpl.cast_from(scope).anonymous_access

    # ------------------------------------------------------------------------------------------------------------------
    # Identities
    def create_identity(self, scope: Scope, name: str, identifier: str = "", enabled: bool = True, *,
                        context: Optional[Context]) -> Identity:
        # A new identity holds LIMITED
        self.authorize(context, scope, reach=[Privileges()])
        scope = ScopeImpl.cast_from(scope)
        if scope.type == ScopeType.WORLD:
            raise ValueError("The well-known identities can't be added to.")
        self._check_new(scope, name, identifier, scope.identities, "an identity")
        identity = IdentityImpl(identifier or scope.identities.free_identifier(), name, scope, enabled)
        scope.identities.add(identity)
        return identity

    def get_identity(self, scope: Scope, name: str) -> Optional[Identity]:
        return ScopeImpl.cast_from(scope).identities.by_name(name)

    def get_identity_by_identifier(self, scope: Scope, identifier: str) -> Optional[Identity]:
        return ScopeImpl.cast_from(scope).identities.by_identifier(identifier)

    def identities(self, scope: Scope) -> List[Identity]:
        return list(ScopeImpl.cast_from(scope).identities.all())

    def rename_identity(self, identity: Identity, name: str, *, context: Optional[Context]) -> None:
        self.authorize_on(context, identity)
        identity = IdentityImpl.cast_from(identity)
        self._rename(identity, name, identity.scope.identities, "an identity")

    def delete_identity(self, identity: Identity, *, context: Optional[Context]) -> None:
        self.authorize_on(context, identity)
        identity = IdentityImpl.cast_from(identity)
        identity.scope.identities.remove(identity)
        identity.set_deleted()

    def set_enabled(self, identity: Identity, enabled: bool, *, context: Optional[Context]) -> None:
        self.authorize_on(context, identity)
        identity = IdentityImpl.cast_from(identity)
        if identity.deleted:
            raise ValueError(f"The identity {identity!r} is deleted.")
        identity.set_enabled(enabled)

    def state(self, identity: Identity) -> IdentityState:
        return IdentityImpl.cast_from(identity).state

    def is_valid_in(self, identity: Identity, scope: Scope) -> bool:
        own = IdentityImpl.cast_from(identity).scope
        scope = ScopeImpl.cast_from(scope)
        return own is scope or own in scope.trusts

    def add_identity_grant(self, scope: Scope, grant: IdentityGrant, *, context: Optional[Context]) -> None:
        self.authorize(context, scope, AccessLevel.ELEVATED)
        scope = ScopeImpl.cast_from(scope)
        subject = _principal(grant.subject)
        if not scope.accepts(subject.scope):
            raise ValueError(f"The subject {subject!r} of a grant can't be used in the scope {scope.id}.")
        if grant.target is not None and IdentityImpl.cast_from(grant.target).scope is not scope:
            raise ValueError(f"The target {grant.target!r} of a grant isn't of the scope {scope.id}.")
        if grant not in scope.grants:
            scope.grants.append(grant)

    def remove_identity_grant(self, scope: Scope, grant: IdentityGrant, *, context: Optional[Context]) -> None:
        self.authorize(context, scope, AccessLevel.ELEVATED)
        scope = ScopeImpl.cast_from(scope)
        if grant in scope.grants:
            scope.grants.remove(grant)

    def identity_grants(self, scope: Scope) -> List[IdentityGrant]:
        return list(ScopeImpl.cast_from(scope).grants)

    def grants_assuming(self, identity: Identity, target: Identity, scope: Scope) -> List[GrantProof]:
        """The proofs under which an identity may assume another in a scope: of the grants whose subject is the
        identity or a group it is a member of, and whose target is the other or any."""
        identity = IdentityImpl.cast_from(identity)
        result = []
        for grant in ScopeImpl.cast_from(scope).grants:
            subject = _principal(grant.subject)
            if grant.target is not None and not IdentityImpl.cast_from(grant.target).same(target):
                continue
            if (isinstance(subject, IdentityImpl) and subject.same(identity)) or \
                    (isinstance(subject, GroupImpl) and self._is_member(identity, subject, set())):
                result.append(grant.proof)
        return result

    # ------------------------------------------------------------------------------------------------------------------
    # Groups
    @property
    def everyone(self) -> Group:
        return self._everyone

    @property
    def anonymous(self) -> Identity:
        return self._anonymous

    def create_group(self, scope: Scope, name: str, identifier: str = "", *, context: Optional[Context]) -> Group:
        self.authorize(context, scope)
        scope = ScopeImpl.cast_from(scope)
        if scope.type == ScopeType.WORLD:
            raise ValueError("The well-known groups can't be added to.")
        self._check_new(scope, name, identifier, scope.groups, "a group")
        group = GroupImpl(identifier or scope.groups.free_identifier(), name, scope)
        scope.groups.add(group)
        return group

    def get_group(self, scope: Scope, name: str) -> Optional[Group]:
        return ScopeImpl.cast_from(scope).groups.by_name(name)

    def get_group_by_identifier(self, scope: Scope, identifier: str) -> Optional[Group]:
        return ScopeImpl.cast_from(scope).groups.by_identifier(identifier)

    def groups(self, scope: Scope) -> List[Group]:
        return list(ScopeImpl.cast_from(scope).groups.all())

    def rename_group(self, group: Group, name: str, *, context: Optional[Context]) -> None:
        group = self._changeable(group)
        self.authorize_on(context, group)
        self._rename(group, name, group.scope.groups, "a group")

    def delete_group(self, group: Group, *, context: Optional[Context]) -> None:
        group = self._changeable(group)
        self.authorize_on(context, group)
        group.scope.groups.remove(group)
        group.set_deleted()

    def add_member(self, group: Group, member: Union[Identity, Group], *, context: Optional[Context]) -> None:
        group = self._changeable(group)
        self.authorize_on(context, group)
        member = _principal(member)
        if group.deleted or member.deleted:
            raise ValueError(f"Can't add {member!r} to {group!r}: one of them is deleted.")
        if not group.scope.accepts(member.scope):
            raise ValueError(f"Can't add {member!r} to {group!r}: the group's scope doesn't trust the member's.")
        if not any(member.same(m) for m in group.members):
            group.members.append(member)

    def remove_member(self, group: Group, member: Union[Identity, Group], *, context: Optional[Context]) -> None:
        group = self._changeable(group)
        self.authorize_on(context, group)
        member = _principal(member)
        group.members[:] = [m for m in group.members if not member.same(m)]

    def members(self, group: Group) -> List[Union[Identity, Group]]:
        # Members are kept by their identifiers: a member deleted and its identifier reused is the new one
        return [m.current() for m in GroupImpl.cast_from(group).members]

    def is_member(self, member: Union[Identity, Group], group: Group) -> bool:
        return self._is_member(_principal(member), GroupImpl.cast_from(group), set())

    # ------------------------------------------------------------------------------------------------------------------
    # Privileges
    def set_privileges(self, holder: Union[Identity, Group], privileges: Privileges, *,
                       context: Optional[Context]) -> None:
        holder = _principal(holder)
        if isinstance(holder, GroupImpl):
            self._changeable(holder)
        validate(privileges)
        self.authorize_on(context, holder, privileges)
        holder.set_privileges(privileges)

    def held_privileges(self, holder: Union[Identity, Group]) -> Privileges:
        return _principal(holder).privileges

    def privileges(self, identity: Identity, scope: Scope) -> Privileges:
        identity = IdentityImpl.cast_from(identity).current()
        scope = ScopeImpl.cast_from(scope)
        if identity.deleted or not self.is_valid_in(identity, scope):
            return Privileges(AccessLevel.NONE)

        own = identity.privileges
        if identity.scope is not scope:
            # In a scope that trusts its own, an identity is at most an ordinary user, unless groups give it more
            own = Privileges(min(own.level, AccessLevel.LIMITED))
        sources = [own]
        for group in scope.groups.all():
            if self._is_member(identity, group, set()):
                sources.append(group.privileges)
        return combine(sources)

    def has_privilege(self, identity: Identity, scope: Scope, privilege: Union[AccessLevel, str]) -> bool:
        return has(self.privileges(identity, scope), privilege)

    # ------------------------------------------------------------------------------------------------------------------
    # Authorization of changes
    def authorize(self, context: Optional[Context], scope: Scope, privilege: Union[AccessLevel, str] = IDENTITY_MANAGE,
                  reach: Iterable[Privileges] = (), own: Optional[Identity] = None) -> None:
        """Raises PermissionError unless a context may make a change in a scope: it holds the privilege there, and the
        privileges the change reaches, of what it changes or what it gives, are within its own. A change of its own
        identity's, if `own` is given, is always allowed. No context is the environment itself, which may do
        anything."""
        if context is None:
            return
        if context.state != ContextState.ACTIVE:
            raise PermissionError(f"The context of {context.identity!r} isn't active.")
        # Anonymous has nothing of its own to manage
        if own is not None and context.kind != ContextKind.ANONYMOUS and \
                IdentityImpl.cast_from(own).same(IdentityImpl.cast_from(context.identity)):
            return
        held = self.acting_privileges(context, scope)
        if not has(held, privilege) or not all(covers(held, p) for p in reach):
            raise PermissionError(f"{context.identity!r} isn't allowed to make the change in the scope "
                                  f"{ScopeImpl.cast_from(scope).id}.")

    def authorize_on(self, context: Optional[Context], principal: Union[Identity, Group],
                     *given: Privileges, own: bool = False) -> None:
        """Raises PermissionError unless a context may change an identity or a group, and give it privileges. With
        `own`, an identity may change itself. Raises ValueError for Anonymous, which can't be changed."""
        principal = _principal(principal)
        if isinstance(principal, IdentityImpl) and principal.well_known:
            raise ValueError(f"The well-known identity {principal.name} can't be changed.")
        if context is None:
            return
        held = principal.privileges if isinstance(principal, GroupImpl) else \
            self.privileges(principal, principal.scope)
        self.authorize(context, principal.scope, reach=[held, *given],
                       own=principal if own and isinstance(principal, IdentityImpl) else None)

    def acting_privileges(self, context: Context, scope: Scope) -> Privileges:
        """The privileges a context acts with in a scope: its own in its scope; in another one, those of its identity
        there, unless the context holds fewer than its identity, e.g., a restricted token."""
        if ScopeImpl.cast_from(scope) is ScopeImpl.cast_from(context.scope):
            return context.privileges
        if not covers(context.privileges, self.privileges(context.identity, context.scope)):
            return Privileges(AccessLevel.NONE)
        return self.privileges(context.identity, scope)

    # ------------------------------------------------------------------------------------------------------------------
    # Internal
    def resolve(self, scope: Scope, name: str) -> IdentityImpl:
        """An identity of a scope by its name, created if the scope doesn't have it: the owner given by a name."""
        identity = self.get_identity(scope, name)
        if identity is None:
            identity = self.create_identity(scope, name, context=None)
            # Created by the shorthand: services naming it give it their access level (see resolve_owner)
            self._shorthand[id(identity)] = None
        return IdentityImpl.cast_from(identity)

    def resolve_owner(self, node: Node, owner: Union[Identity, str],
                 level: Optional[AccessLevel] = None) -> IdentityImpl:
        """The owner of something on a node: an identity, which must be valid in the node's scope, or a name there.
        An owner created from a name holds the access level of the services naming it, the highest of them, so that
        its services' own contexts have the level they are configured with."""
        scope = self.node_scope(node)
        if isinstance(owner, str):
            identity = self.resolve(scope, owner)
            if level is not None and id(identity) in self._shorthand:
                held = self._shorthand[id(identity)]
                level = level if held is None else max(held, level)
                self._shorthand[id(identity)] = level
                identity.set_privileges(Privileges(level))
            return identity
        if not self.is_valid_in(owner, scope):
            raise ValueError(f"The identity {owner!r} can't be used on the node {NodeImpl.cast_from(node).id}: its "
                             f"scope isn't trusted there.")
        return IdentityImpl.cast_from(owner)

    def is_member_in(self, identity: Identity, group: Group, scope: Scope) -> bool:
        """Whether an identity is a member of a group, as evaluated in a scope: Anonymous is a member of Everyone only
        if the scope allows anonymous access."""
        group = GroupImpl.cast_from(group)
        if IdentityImpl.cast_from(identity) is self._anonymous:
            return group is self._everyone and ScopeImpl.cast_from(scope).anonymous_access
        return self.is_member(identity, group)

    def _is_member(self, member: Union[IdentityImpl, GroupImpl], group: GroupImpl, seen: Set[int]) -> bool:
        member = member.current()
        group = group.current()
        if group.deleted or member.deleted:
            return False
        if group is self._everyone:
            # Anonymous only where anonymous access is allowed, which needs a scope (see is_member_in)
            return isinstance(member, IdentityImpl) and member is not self._anonymous
        if id(group) in seen:
            return False
        seen.add(id(group))
        for m in group.members:
            m = m.current()
            if m.same(member):
                return True
            if isinstance(m, GroupImpl) and self._is_member(member, m, seen):
                return True
        return False

    def _changeable(self, group: Group) -> GroupImpl:
        group = GroupImpl.cast_from(group)
        if group.well_known:
            raise ValueError(f"The well-known group {group.name} can't be changed.")
        return group

    @staticmethod
    def _check_new(scope: ScopeImpl, name: str, identifier: str, registry, what: str) -> None:
        if registry.by_name(name):
            raise ValueError(f"The scope {scope.id} already has {what} '{name}'.")
        if identifier and registry.by_identifier(identifier):
            raise ValueError(f"The scope {scope.id} already has {what} with the identifier '{identifier}'.")

    @staticmethod
    def _rename(principal: Union[IdentityImpl, GroupImpl], name: str, registry, what: str) -> None:
        if principal.deleted:
            raise ValueError(f"{principal!r} is deleted.")
        if registry.by_name(name):
            raise ValueError(f"The scope {principal.scope.id} already has {what} '{name}'.")
        registry.rename(principal, name)
        principal.set_name(name)

    def _new_scope(self, id: str, name: str, type: ScopeType) -> ScopeImpl:
        self._platform._general_configuration.ensure_free(id)
        scope = ScopeImpl(id, name, type)
        self._platform._general_configuration.add_object(id, scope)
        return scope


def _principal(o: Union[Identity, Group]) -> Union[IdentityImpl, GroupImpl]:
    if isinstance(o, (IdentityImpl, GroupImpl)):
        return o
    raise ValueError("Malformed underlying object passed with the Identity or Group interface")
