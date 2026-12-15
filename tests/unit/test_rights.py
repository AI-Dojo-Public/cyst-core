"""
Rights: groups, privileges, and access lists.

- a group is kept in a scope, like an identity, by its identifier; its identifiers are separate from the identities';
  its members are identities and groups of its scope or of the scopes it trusts, and membership is transitive,
- Everyone is a well-known group in the WORLD scope, the same in every scope: any identity is its member; it can't be
  changed; anonymous callers are its members only where the scope allows anonymous access,
- privileges are a hierarchy: NONE, LIMITED, ELEVATED, and finer names between LIMITED and ELEVATED, held by
  extending LIMITED or by restricting ELEVATED; a name implies the names extending it; ELEVATED is had only as the
  whole top,
- an identity holds LIMITED by default, a group NONE; an identity has its own privileges in its own scope, at most
  LIMITED of them in a scope that trusts it, and what the groups of the scope give it,
- access to data: the owner, then the privileges data:read_any and data:write_any (implied by ELEVATED), then the
  access list, whose entries are identities and groups; the operations on data refuse what their context has no right
  to; data created under a context is owned by its identity, unless the context has data:write_any; an anonymous
  context creates nothing,
- Anonymous is a well-known identity, the same in every scope: it can't be changed, holds no privileges, and is a
  member of Everyone only where the scope allows anonymous access.
"""
import unittest

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, PassiveServiceConfig, InterfaceConfig, AccessLevel, DataConfig, \
    VolumeConfig, MountConfig, IdentityConfig, ScopeConfig, GroupConfig, AccessConfig, EVERYONE
from cyst.api.environment.environment import Environment
from cyst.api.environment.errors import ConfigurationError
from cyst.api.logic.data import DataAccess
from cyst.api.logic.identity import Group, Identity, Scope, ScopeType
from cyst.api.logic.privilege import Privileges, DATA_READ_ANY, DATA_WRITE_ANY
from cyst.api.network.node import Node
from cyst.api.logic.context import Context, ContextKind

from cyst.platform.logic.context import ContextImpl
from cyst.platform.logic.identity import IdentityImpl, ScopeImpl


def anonymous(env: Environment, node: Node) -> Context:
    """The context of a request that carries no identity, as it arrives at the node."""
    identity = env.configuration.identity
    return ContextImpl(ContextKind.ANONYMOUS, IdentityImpl.cast_from(identity.anonymous), Privileges(AccessLevel.NONE),
                       ScopeImpl.cast_from(identity.get_scope(node)), node, None)


def node(id: str, ip: str, identities=None, groups=None, trusts=None, mounts=None) -> NodeConfig:
    return NodeConfig(active_services=[], traffic_processors=[], shell="",
                      passive_services=[PassiveServiceConfig(name="ssh", owner="root", version="1.0.0", local=False,
                                                             access_level=AccessLevel.LIMITED)],
                      interfaces=[InterfaceConfig(IPAddress(ip), IPNetwork("10.0.0.0/24"))],
                      identities=identities or [], groups=groups or [], trusts=trusts or [], mounts=mounts or [],
                      id=id)


def create_configuration():
    """
    A domain with its admins and developers; a server joined to it, whose local administrators include the domain's
    admins, with a backup operator, a root restricted from writing any data, and a locked-down account; and a
    workstation that isn't joined.
    """
    alice = IdentityConfig("alice")
    bob = IdentityConfig("bob")
    domain_admins = GroupConfig("Domain Admins", members=[alice], privileges=Privileges(AccessLevel.ELEVATED))
    corp = ScopeConfig(type=ScopeType.DOMAIN, identities=[alice, bob,
                                                          # Holds the top in the domain, but not on the server
                                                          IdentityConfig("carl", privileges=Privileges(
                                                              AccessLevel.ELEVATED))],
                       groups=[domain_admins], name="CORP")

    backup = IdentityConfig("backup")
    devs = GroupConfig("devs", members=[bob])
    staff = GroupConfig("staff", members=[devs])
    files = VolumeConfig(data=[
        DataConfig(owner="root", description="plans", path="plans", access=[AccessConfig(staff, [DataAccess.READ])]),
        DataConfig(owner="root", description="motd", path="motd", access=[AccessConfig(EVERYONE, [DataAccess.READ])]),
        DataConfig(owner="root", description="secret", path="secret"),
    ])
    server = node("server", "10.0.0.2", trusts=[corp], mounts=[MountConfig(volume=files, path="/srv")],
                  identities=[IdentityConfig("root", identifier="0"), backup,
                              IdentityConfig("toor", privileges=Privileges(AccessLevel.ELEVATED,
                                                                           excluded=frozenset({DATA_WRITE_ANY}))),
                              IdentityConfig("nobody", privileges=Privileges(AccessLevel.NONE))],
                  groups=[GroupConfig("Administrators", members=[domain_admins],
                                      privileges=Privileges(AccessLevel.ELEVATED)),
                          GroupConfig("Backup Operators", members=[backup],
                                      privileges=Privileges(AccessLevel.LIMITED, granted=frozenset({DATA_READ_ANY}))),
                          devs, staff])
    workstation = node("workstation", "10.0.0.3")
    return [corp, server, workstation]


def configure(*configs) -> None:
    env = Environment.create()
    try:
        env.configure(*configs)
    finally:
        env.control.cleanup(force=True)


class RightsTestCase(unittest.TestCase):

    def setUp(self) -> None:
        self._env = Environment.create()
        self._env.configure(*create_configuration())
        self._env.control.init()
        self.identity = self._env.configuration.identity
        general = self._env.configuration.general
        self.server = general.get_object_by_id("server", Node)
        self.workstation = general.get_object_by_id("workstation", Node)
        self.corp = general.get_object_by_id("CORP", Scope)
        self.local = self.identity.get_scope(self.server)

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def domain(self, name: str) -> Identity:
        return self.identity.get_identity(self.corp, name)

    def account(self, name: str) -> Identity:
        return self.identity.get_identity(self.local, name)

    def group(self, name: str) -> Group:
        return self.identity.get_group(self.local, name)

    def has(self, identity: Identity, privilege, scope=None) -> bool:
        return self.identity.has_privilege(identity, scope or self.local, privilege)

    def process(self, identity):
        """The context of a process on the server running as the identity, with all its privileges."""
        service = self._env.configuration.service.create_passive_service(
            "process", owner=identity, version="1.0.0", service_access_level=AccessLevel.ELEVATED)
        self._env.configuration.node.add_service(self.server, service)
        [context] = self._env.configuration.context.get_contexts(service)
        self._env.configuration.node.remove_service(self.server, service)
        return context


# ----------------------------------------------------------------------------------------------------------------------
# Groups
# ----------------------------------------------------------------------------------------------------------------------
class GroupTest(RightsTestCase):

    def test_0000_configured_groups(self):
        self.assertEqual(sorted(g.name for g in self.identity.groups(self.local)),
                         ["Administrators", "Backup Operators", "devs", "staff"])
        self.assertIs(self.group("devs").scope, self.local)

    def test_0001_members(self):
        self.assertEqual(self.identity.members(self.group("Backup Operators")), [self.account("backup")])
        self.assertEqual(self.identity.members(self.group("Administrators")),
                         [self.identity.get_group(self.corp, "Domain Admins")])

    def test_0002_membership_is_transitive(self):
        self.assertTrue(self.identity.is_member(self.domain("alice"), self.group("Administrators")))
        self.assertTrue(self.identity.is_member(self.domain("bob"), self.group("staff")))
        self.assertFalse(self.identity.is_member(self.domain("bob"), self.group("Administrators")))

    def test_0003_identifiers_are_separate_from_identities(self):
        # As UIDs and GIDs: root is identity 0, and the first group is group 0.
        self.assertEqual(self.account("root").identifier, "0")
        self.assertIs(self.identity.get_group_by_identifier(self.local, "0"), self.group("Administrators"))
        with self.assertRaises(ValueError):
            self.identity.create_group(self.local, "wheel", identifier="0", context=None)

    def test_0004_rename_and_delete(self):
        devs = self.group("devs")

        self.identity.rename_group(devs, "engineers", context=None)
        self.assertIs(self.group("engineers"), devs)
        self.assertTrue(self.identity.is_member(self.domain("bob"), self.group("staff")))

        self.identity.delete_group(devs, context=None)
        self.assertIsNone(self.group("engineers"))
        self.assertEqual(devs.name, "")
        self.assertEqual(self.identity.members(devs), [])
        self.assertFalse(self.identity.is_member(self.domain("bob"), self.group("staff")))

    def test_0005_members_of_untrusted_scopes(self):
        workstation_group = self.identity.create_group(self.identity.get_scope(self.workstation), "users", context=None)

        with self.assertRaises(ValueError):
            self.identity.add_member(workstation_group, self.domain("bob"), context=None)

    def test_0006_remove_member(self):
        self.identity.remove_member(self.group("devs"), self.domain("bob"), context=None)

        self.assertFalse(self.identity.is_member(self.domain("bob"), self.group("devs")))


class EveryoneTest(RightsTestCase):

    def test_0000_well_known(self):
        everyone = self.identity.everyone

        self.assertEqual((everyone.name, everyone.scope.type), ("Everyone", ScopeType.WORLD))
        self.assertEqual(self.identity.members(everyone), [])

    def test_0001_any_identity_is_a_member(self):
        for identity in (self.account("nobody"), self.domain("bob"),
                         self.identity.create_identity(self.identity.get_scope(self.workstation), "guest",
                                                       context=None)):
            self.assertTrue(self.identity.is_member(identity, self.identity.everyone))

    def test_0002_can_be_a_member(self):
        users = self.identity.create_group(self.local, "users", context=None)

        self.identity.add_member(users, self.identity.everyone, context=None)

        self.assertTrue(self.identity.is_member(self.domain("bob"), users))

    def test_0003_can_not_be_changed(self):
        everyone = self.identity.everyone
        for change in (lambda: self.identity.rename_group(everyone, "All", context=None),
                       lambda: self.identity.delete_group(everyone, context=None),
                       lambda: self.identity.add_member(everyone, self.account("root"), context=None),
                       lambda: self.identity.remove_member(everyone, self.account("root"), context=None),
                       lambda: self.identity.set_privileges(everyone, Privileges(AccessLevel.LIMITED), context=None),
                       lambda: self.identity.create_group(everyone.scope, "Others", context=None)):
            with self.assertRaises(ValueError):
                change()


# ----------------------------------------------------------------------------------------------------------------------
# Privileges
# ----------------------------------------------------------------------------------------------------------------------
class PrivilegeTest(RightsTestCase):

    def test_0000_defaults(self):
        self.assertEqual(self.identity.held_privileges(self.account("root")), Privileges(AccessLevel.LIMITED))
        self.assertEqual(self.identity.held_privileges(self.group("devs")), Privileges(AccessLevel.NONE))

    def test_0001_ordinary_account(self):
        root = self.account("root")

        self.assertTrue(self.has(root, AccessLevel.LIMITED))
        self.assertFalse(self.has(root, AccessLevel.ELEVATED))
        self.assertFalse(self.has(root, DATA_READ_ANY))

    def test_0002_none(self):
        nobody = self.account("nobody")

        self.assertFalse(self.has(nobody, AccessLevel.LIMITED))
        self.assertTrue(self.has(nobody, AccessLevel.NONE))

    def test_0003_extending_limited(self):
        backup = self.account("backup")

        self.assertTrue(self.has(backup, DATA_READ_ANY))
        self.assertTrue(self.has(backup, DATA_READ_ANY + ":logs"))
        self.assertFalse(self.has(backup, DATA_WRITE_ANY))
        self.assertFalse(self.has(backup, AccessLevel.ELEVATED))

    def test_0004_restricting_elevated(self):
        toor = self.account("toor")

        self.assertTrue(self.has(toor, DATA_READ_ANY))
        self.assertTrue(self.has(toor, "some_model:anything"))
        self.assertFalse(self.has(toor, DATA_WRITE_ANY))
        self.assertFalse(self.has(toor, AccessLevel.ELEVATED))

    def test_0005_through_groups(self):
        alice = self.domain("alice")

        # Domain Admins in the domain, Administrators on the server
        self.assertTrue(self.has(alice, AccessLevel.ELEVATED, self.corp))
        self.assertTrue(self.has(alice, AccessLevel.ELEVATED))

    def test_0006_trusting_scope_caps_own_privileges(self):
        carl = self.domain("carl")

        self.assertTrue(self.has(carl, AccessLevel.ELEVATED, self.corp))
        self.assertFalse(self.has(carl, AccessLevel.ELEVATED))
        self.assertTrue(self.has(carl, AccessLevel.LIMITED))

    def test_0007_untrusting_scope_gives_nothing(self):
        self.assertFalse(self.has(self.domain("bob"), AccessLevel.LIMITED,
                                  self.identity.get_scope(self.workstation)))

    def test_0008_sources_combine(self):
        toor = self.account("toor")
        writers = self.identity.create_group(self.local, "writers", context=None)
        self.identity.set_privileges(writers, Privileges(AccessLevel.LIMITED, granted=frozenset({DATA_WRITE_ANY})),
                                     context=None)
        self.identity.add_member(writers, toor, context=None)

        self.assertTrue(self.has(toor, DATA_WRITE_ANY))
        self.assertTrue(self.has(toor, AccessLevel.ELEVATED))

    def test_0009_invalid_privileges(self):
        for privileges in (Privileges(AccessLevel.ELEVATED, granted=frozenset({DATA_READ_ANY})),
                           Privileges(AccessLevel.LIMITED, excluded=frozenset({DATA_READ_ANY})),
                           Privileges(AccessLevel.NONE, granted=frozenset({DATA_READ_ANY}))):
            with self.assertRaises(ValueError):
                self.identity.set_privileges(self.account("root"), privileges, context=None)

    def test_0010_deleted_identity_has_none(self):
        alice = self.domain("alice")
        self.identity.delete_identity(alice, context=None)

        self.assertFalse(self.has(alice, AccessLevel.LIMITED, self.corp))


# ----------------------------------------------------------------------------------------------------------------------
# Access to data
# ----------------------------------------------------------------------------------------------------------------------
class AccessTest(RightsTestCase):

    def check(self, path: str, identity, access: DataAccess, context=None) -> bool:
        data = self._env.configuration.data.resolve(self.server, "/srv/" + path)
        if context is None:
            context = self.process(identity) if identity is not None else anonymous(self._env, self.server)
        return self._env.configuration.data.check_access(data, access, context=context)

    def test_0000_owner(self):
        self.assertTrue(self.check("secret", self.account("root"), DataAccess.WRITE))

    def test_0001_group_entry_through_nested_groups(self):
        self.assertTrue(self.check("plans", self.domain("bob"), DataAccess.READ))
        self.assertFalse(self.check("plans", self.domain("bob"), DataAccess.WRITE))
        self.assertFalse(self.check("plans", self.account("nobody"), DataAccess.READ))

    def test_0002_everyone(self):
        self.assertTrue(self.check("motd", self.account("nobody"), DataAccess.READ))
        self.assertFalse(self.check("motd", self.account("nobody"), DataAccess.WRITE))

    def test_0003_privileges(self):
        self.assertTrue(self.check("secret", self.account("backup"), DataAccess.READ))
        self.assertFalse(self.check("secret", self.account("backup"), DataAccess.WRITE))
        self.assertTrue(self.check("secret", self.account("toor"), DataAccess.READ))
        self.assertFalse(self.check("secret", self.account("toor"), DataAccess.WRITE))
        self.assertTrue(self.check("secret", self.domain("alice"), DataAccess.WRITE))

    def test_0004_privileges_are_fixed_in_a_context(self):
        # A process keeps the privileges it started with; one started after the change doesn't have them.
        backup = self.account("backup")
        started = self.process(backup)

        self.identity.remove_member(self.group("Backup Operators"), backup, context=None)

        self.assertTrue(self.check("secret", None, DataAccess.READ, started))
        self.assertFalse(self.check("secret", backup, DataAccess.READ))

    def test_0005_anonymous(self):
        self.assertFalse(self.check("motd", None, DataAccess.READ))

        self.identity.set_anonymous_access(self.local, True, context=None)

        self.assertTrue(self.check("motd", None, DataAccess.READ))
        self.assertFalse(self.check("plans", None, DataAccess.READ))

    def test_0006_entries_follow_identifiers(self):
        self.identity.rename_group(self.group("staff"), "employees", context=None)

        self.assertTrue(self.check("plans", self.domain("bob"), DataAccess.READ))


# ----------------------------------------------------------------------------------------------------------------------
# Configuration errors
# ----------------------------------------------------------------------------------------------------------------------
class DataOperationTest(RightsTestCase):

    def setUp(self) -> None:
        super().setUp()
        self.data = self._env.configuration.data

    def test_0000_reading(self):
        bob = self.process(self.domain("bob"))

        self.data.read(self.server, "/srv/plans", context=bob)
        with self.assertRaises(PermissionError):
            self.data.read(self.server, "/srv/secret", context=bob)
        # The environment reads anything
        self.data.read(self.server, "/srv/secret", context=None)

    def test_0001_writing_and_deleting(self):
        bob = self.process(self.domain("bob"))
        plans = self.data.resolve(self.server, "/srv/plans")
        for operation in (lambda: self.data.write(self.server, "/srv/plans", "sha256:x", 1, context=bob),
                          lambda: self.data.set_times(plans, modified=0.0, context=bob),
                          lambda: self.data.delete(self.server, "/srv/plans", context=bob)):
            with self.assertRaises(PermissionError):
                operation()

        owner = self.process(self.account("root"))
        self.data.write(self.server, "/srv/plans", "sha256:x", 1, context=owner)
        self.data.set_times(plans, modified=0.0, context=owner)
        self.data.delete(self.server, "/srv/plans", context=owner)

    def test_0002_creating_as_oneself(self):
        bob = self.process(self.domain("bob"))

        self.assertEqual(self.data.create(self.server, "/srv/bob", self.domain("bob"), "sha256:b", 1,
                                          context=bob).owner.name, "bob")
        with self.assertRaises(PermissionError):
            self.data.create(self.server, "/srv/root", "root", "sha256:r", 1, context=bob)
        # An administrator of the server gives files to others
        self.data.create(self.server, "/srv/root", "root", "sha256:r", 1, context=self.process(self.domain("alice")))

    def test_0003_anonymous_creates_nothing(self):
        self.identity.set_anonymous_access(self.local, True, context=None)

        with self.assertRaises(PermissionError):
            self.data.create(self.server, "/srv/anonymous", self.identity.anonymous, "sha256:a", 1,
                             context=anonymous(self._env, self.server))


class AnonymousTest(RightsTestCase):

    def test_0000_is_well_known(self):
        anonymous_identity = self.identity.anonymous

        self.assertEqual(anonymous_identity.name, "Anonymous")
        for change in (lambda: self.identity.rename_identity(anonymous_identity, "Guest", context=None),
                       lambda: self.identity.set_privileges(anonymous_identity, Privileges(AccessLevel.ELEVATED),
                                                            context=None),
                       lambda: self.identity.create_identity(anonymous_identity.scope, "Nobody", context=None)):
            with self.assertRaises(ValueError):
                change()

    def test_0001_has_no_privileges(self):
        self.assertFalse(self.has(self.identity.anonymous, AccessLevel.LIMITED))

    def test_0002_is_a_member_of_everyone_only_where_allowed(self):
        self.assertFalse(self.identity.is_member(self.identity.anonymous, self.identity.everyone))

    def test_0003_manages_nothing(self):
        with self.assertRaises(PermissionError):
            self.identity.create_identity(self.local, "carol", context=anonymous(self._env, self.server))


class ConfigurationErrorTest(unittest.TestCase):

    def test_0000_everyone_is_not_configured_in_a_scope(self):
        with self.assertRaises(ConfigurationError):
            configure(node("server", "10.0.0.2", groups=[EVERYONE]))

    def test_0001_members_of_untrusted_scopes(self):
        bob = IdentityConfig("bob")
        corp = ScopeConfig(type=ScopeType.DOMAIN, identities=[bob], name="CORP")

        with self.assertRaises(ConfigurationError):
            configure(corp, node("server", "10.0.0.2", groups=[GroupConfig("devs", members=[bob])]))

    def test_0002_invalid_privileges(self):
        with self.assertRaises(ConfigurationError):
            configure(node("server", "10.0.0.2", identities=[IdentityConfig(
                "root", privileges=Privileges(AccessLevel.ELEVATED, granted=frozenset({DATA_READ_ANY})))]))

    def test_0003_subject_in_the_data_node_scope(self):
        # The configuration of an identity is a template, used on two nodes; the entry means the one on the data's node.
        operator = IdentityConfig("operator")
        files = VolumeConfig(data=[DataConfig(owner="root", description="log", path="log",
                                              access=[AccessConfig(operator, [DataAccess.READ])])])
        env = Environment.create()
        env.configure(node("a", "10.0.0.2", identities=[operator]),
                      node("b", "10.0.0.3", identities=[operator], mounts=[MountConfig(volume=files, path="/var")]))
        env.control.init()
        b = env.configuration.general.get_object_by_id("b", Node)

        log = env.configuration.data.resolve(b, "/var/log")
        self.assertEqual(list(log.access), [env.configuration.identity.get_identity(
            env.configuration.identity.get_scope(b), "operator")])
        env.control.cleanup(force=True)
        env.control.commit()


if __name__ == '__main__':
    unittest.main()
