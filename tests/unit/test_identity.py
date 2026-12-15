"""
Identities and scopes.

- an identity is its identifier within a scope, e.g., a UID or a SID; its name only presents it, and can change; the
  same name in two scopes is two identities,
- every node has its own scope, with an empty name; a passive service has its own scope, with its name, only if it
  keeps its own users; domains and sites are configured on their own,
- an owner given by a name is an identity in the node's scope, created there if the node doesn't configure it, so
  simple scenarios need no identity configuration,
- an owner of another scope is given by `foreign_owner`, mutually exclusive with `owner`; a service's foreign owner
  must be of a scope the node trusts; data in a shared volume is on no node, so its owner must be foreign,
- an identity can be used in its own scope and in the scopes that trust it; trust is one-way and not transitive,
- an identity is enabled, disabled or deleted; a deleted identity has no name, and can't be enabled again; one
  configured as deleted leaves only its identifier, so what refers to it is orphaned from the start,
- what refers to an identity keeps its identifier: a renamed identity is still the owner; an identity deleted and
  created again with the same name is another one, and what referred to the old one is orphaned; an identifier
  given again, as a reused UID, makes the new identity the owner of what referred to the old one,
- identities have no IDs; scopes have.
"""
import unittest

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, PassiveServiceConfig, ActiveServiceConfig, InterfaceConfig, \
    AccessLevel, DataConfig, VolumeConfig, MountConfig, IdentityConfig, ScopeConfig
from cyst.api.environment.environment import Environment
from cyst.api.environment.errors import ConfigurationError
from cyst.api.logic.identity import Identity, IdentityState, Scope, ScopeType
from cyst.api.network.node import Node


def node(id: str, ip: str, passive_services=None, active_services=None, identities=None, trusts=None,
         mounts=None) -> NodeConfig:
    return NodeConfig(active_services=active_services or [], passive_services=passive_services or [],
                      traffic_processors=[], shell="",
                      interfaces=[InterfaceConfig(IPAddress(ip), IPNetwork("10.0.0.0/24"))],
                      identities=identities or [], trusts=trusts or [], mounts=mounts or [], id=id)


def service(name: str, owner: str = "", foreign_owner=None, identities=None, data=None) -> PassiveServiceConfig:
    return PassiveServiceConfig(name=name, owner=owner, foreign_owner=foreign_owner, version="1.0.0", local=False,
                                access_level=AccessLevel.LIMITED, identities=identities or [],
                                private_data=data or [])


def create_configuration():
    """
    A small company: a domain with a user and a service account, a forest root domain the company domain trusts, a
    server joined to the company domain with a database keeping its own users, and a workstation that isn't joined.
    """
    svc_sql = IdentityConfig("svc_sql")
    # A former employee, whose files are still on the server
    bob = IdentityConfig("bob", identifier="1001", state=IdentityState.DELETED)
    alice = IdentityConfig("alice")
    forest = ScopeConfig(type=ScopeType.DOMAIN, identities=[IdentityConfig("enterprise_admin")], name="FOREST")
    corp = ScopeConfig(type=ScopeType.DOMAIN, identities=[svc_sql, alice], trusts=[forest], name="CORP")

    server = node("server", "10.0.0.2", identities=[IdentityConfig("root", identifier="0"),
                                                    IdentityConfig("backup", state=IdentityState.DISABLED), bob],
                  trusts=[corp],
                  passive_services=[
                      service("ssh", owner="root",
                              data=[DataConfig(owner="", foreign_owner=bob, description="notes",
                                               path="/home/bob/notes")]),
                      service("postgres", foreign_owner=svc_sql,
                              identities=[IdentityConfig("app"), IdentityConfig("root")],
                              data=[DataConfig(owner="", foreign_owner=alice, description="report",
                                               path="/srv/report")]),
                      # Not configured on the node: created there
                      service("nginx", owner="www-data"),
                      service("php", owner="www-data"),
                  ])
    workstation = node("workstation", "10.0.0.3", passive_services=[service("bash", owner="root")])
    return [corp, forest, server, workstation]


class IdentityTestCase(unittest.TestCase):

    def setUp(self) -> None:
        self._env = Environment.create()
        self._env.configure(*create_configuration())
        self._env.control.init()
        self.identity = self._env.configuration.identity
        general = self._env.configuration.general
        self.server = general.get_object_by_id("server", Node)
        self.workstation = general.get_object_by_id("workstation", Node)
        self.corp = general.get_object_by_id("CORP", Scope)
        self.forest = general.get_object_by_id("FOREST", Scope)

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def local(self, node: Node, name: str) -> Identity:
        return self.identity.get_identity(self.identity.get_scope(node), name)


def configure(*configs) -> Environment:
    env = Environment.create()
    try:
        env.configure(*configs)
    finally:
        env.control.cleanup(force=True)
    return env


# ----------------------------------------------------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------------------------------------------------
class ConfigurationTest(IdentityTestCase):

    def test_0000_node_scope(self):
        scope = self.identity.get_scope(self.server)

        self.assertEqual((scope.type, scope.name), (ScopeType.NODE, ""))
        self.assertEqual(sorted(i.name for i in self.identity.identities(scope)), ["backup", "root", "www-data"])

    def test_0001_shared_scopes(self):
        self.assertEqual((self.corp.type, self.corp.name), (ScopeType.DOMAIN, "CORP"))
        self.assertEqual(sorted(i.name for i in self.identity.identities(self.corp)), ["alice", "svc_sql"])
        self.assertEqual(self.identity.trusts(self.corp), [self.forest])

    def test_0002_service_scope_only_with_own_users(self):
        postgres = self.server.services["postgres"]
        scope = self.identity.get_scope(self.server, postgres)

        self.assertEqual((scope.type, scope.name), (ScopeType.SERVICE, "postgres"))
        self.assertEqual(sorted(i.name for i in self.identity.identities(scope)), ["app", "root"])
        self.assertIsNone(self.identity.get_scope(self.server, self.server.services["ssh"]))

    def test_0003_same_name_in_two_scopes_is_two_identities(self):
        node_root = self.local(self.server, "root")
        db_root = self.identity.get_identity(self.identity.get_scope(self.server, self.server.services["postgres"]),
                                             "root")
        workstation_root = self.local(self.workstation, "root")

        self.assertEqual(len({id(node_root), id(db_root), id(workstation_root)}), 3)
        self.assertIs(node_root.scope, self.identity.get_scope(self.server))

    def test_0004_owner_by_name(self):
        self.assertIs(self.server.services["ssh"].owner, self.local(self.server, "root"))
        self.assertIs(self.workstation.services["bash"].owner, self.local(self.workstation, "root"))

    def test_0005_unconfigured_owner_is_created_once(self):
        www = self.local(self.server, "www-data")

        self.assertIs(self.server.services["nginx"].owner, www)
        self.assertIs(self.server.services["php"].owner, www)

    def test_0006_foreign_owner(self):
        self.assertIs(self.server.services["postgres"].owner, self.identity.get_identity(self.corp, "svc_sql"))
        report = self.server.services["postgres"].passive_service
        data = self._env.configuration.service.private_data(report)[0]
        self.assertIs(data.owner, self.identity.get_identity(self.corp, "alice"))

    def test_0007_state(self):
        self.assertEqual(self.identity.state(self.local(self.server, "root")), IdentityState.ENABLED)
        self.assertEqual(self.identity.state(self.local(self.server, "backup")), IdentityState.DISABLED)

    def test_0008_scopes_have_ids_for_models_identities_dont(self):
        general = self._env.configuration.general

        self.assertIs(general.get_object_by_id("server.scope", Scope), self.identity.get_scope(self.server))
        self.assertIs(general.get_object_by_id("CORP", Scope), self.corp)
        with self.assertRaises(KeyError):
            general.get_object_by_id("server.scope.root", Identity)

    def test_0009_identifiers(self):
        scope = self.identity.get_scope(self.server)
        root = self.local(self.server, "root")

        self.assertEqual(root.identifier, "0")
        self.assertIs(self.identity.get_identity_by_identifier(scope, "0"), root)
        # Assigned ones are unique in the scope
        identifiers = [i.identifier for i in self.identity.identities(scope)]
        self.assertEqual(len(identifiers), len(set(identifiers)))

    def test_0010_configured_as_deleted(self):
        scope = self.identity.get_scope(self.server)
        notes = self._env.configuration.service.private_data(self.server.services["ssh"].passive_service)[0]

        self.assertEqual((notes.owner.identifier, notes.owner.name), ("1001", ""))
        self.assertEqual(self.identity.state(notes.owner), IdentityState.DELETED)
        self.assertIsNone(self.local(self.server, "bob"))
        self.assertNotIn("1001", [i.identifier for i in self.identity.identities(scope)])
        # Its identifier isn't assigned again
        self.assertNotEqual(self.identity.create_identity(scope, "carol", context=None).identifier, "1001")


class ConfigurationErrorTest(unittest.TestCase):

    def test_0000_owner_and_foreign_owner_are_exclusive(self):
        alice = IdentityConfig("alice")
        corp = ScopeConfig(type=ScopeType.DOMAIN, identities=[alice], name="CORP")

        with self.assertRaises(ConfigurationError):
            configure(corp, node("server", "10.0.0.2", trusts=[corp],
                                 passive_services=[service("ssh", owner="root", foreign_owner=alice)]))

    def test_0001_an_owner_is_required(self):
        with self.assertRaises(ConfigurationError):
            configure(node("server", "10.0.0.2", passive_services=[service("ssh")]))

    def test_0002_foreign_owner_of_a_service_must_be_trusted(self):
        alice = IdentityConfig("alice")
        corp = ScopeConfig(type=ScopeType.DOMAIN, identities=[alice], name="CORP")

        with self.assertRaises(ConfigurationError):
            configure(corp, node("server", "10.0.0.2", passive_services=[service("ssh", foreign_owner=alice)]))

    def test_0003_foreign_owner_of_an_active_service_must_be_trusted(self):
        alice = IdentityConfig("alice")
        corp = ScopeConfig(type=ScopeType.DOMAIN, identities=[alice], name="CORP")
        agent = ActiveServiceConfig(type="scripted_actor", name="agent", owner="", foreign_owner=alice,
                                    access_level=AccessLevel.LIMITED)

        with self.assertRaises(ConfigurationError):
            configure(corp, node("server", "10.0.0.2", active_services=[agent]))

    def test_0004_data_in_a_shared_volume_needs_a_foreign_owner(self):
        share = VolumeConfig(data=[DataConfig(owner="alice", description="report", path="report")], shared=True)

        with self.assertRaises(ConfigurationError):
            configure(share, node("server", "10.0.0.2", mounts=[MountConfig(volume=share, path="/share")]))

    def test_0005_foreign_owner_must_be_in_one_scope(self):
        # The configuration of an identity is a template, here used in two nodes' scopes.
        admin = IdentityConfig("admin")
        a = node("a", "10.0.0.2", identities=[admin])
        b = node("b", "10.0.0.3", identities=[admin],
                 passive_services=[service("bash", owner="root",
                                           data=[DataConfig(owner="", foreign_owner=admin, description="x",
                                                            path="/x")])])

        with self.assertRaises(ConfigurationError):
            configure(a, b)

    def test_0006_only_shared_scopes_are_configured(self):
        with self.assertRaises(ConfigurationError):
            configure(ScopeConfig(type=ScopeType.NODE, name="node"))

    def test_0007_identity_names_are_unique_in_a_scope(self):
        with self.assertRaises(ConfigurationError):
            configure(node("server", "10.0.0.2", identities=[IdentityConfig("root"), IdentityConfig("root")]))

    def test_0008_identifiers_are_unique_in_a_scope(self):
        with self.assertRaises(ConfigurationError):
            configure(node("server", "10.0.0.2", identities=[IdentityConfig("root", identifier="0"),
                                                             IdentityConfig("toor", identifier="0")]))


# ----------------------------------------------------------------------------------------------------------------------
# Trust
# ----------------------------------------------------------------------------------------------------------------------
class TrustTest(IdentityTestCase):

    def test_0000_own_scope(self):
        root = self.local(self.server, "root")

        self.assertTrue(self.identity.is_valid_in(root, self.identity.get_scope(self.server)))
        self.assertFalse(self.identity.is_valid_in(root, self.identity.get_scope(self.workstation)))

    def test_0001_trusted_scope(self):
        alice = self.identity.get_identity(self.corp, "alice")

        self.assertTrue(self.identity.is_valid_in(alice, self.identity.get_scope(self.server)))
        self.assertFalse(self.identity.is_valid_in(alice, self.identity.get_scope(self.workstation)))

    def test_0002_trust_is_one_way(self):
        root = self.local(self.server, "root")

        self.assertFalse(self.identity.is_valid_in(root, self.corp))

    def test_0003_trust_is_not_transitive(self):
        # The server trusts CORP, and CORP trusts FOREST.
        admin = self.identity.get_identity(self.forest, "enterprise_admin")

        self.assertTrue(self.identity.is_valid_in(admin, self.corp))
        self.assertFalse(self.identity.is_valid_in(admin, self.identity.get_scope(self.server)))

    def test_0004_service_scope_trusts_nothing_by_default(self):
        db = self.identity.get_scope(self.server, self.server.services["postgres"])

        self.assertFalse(self.identity.is_valid_in(self.local(self.server, "root"), db))

    def test_0005_joining_and_leaving(self):
        workstation = self.identity.get_scope(self.workstation)
        alice = self.identity.get_identity(self.corp, "alice")

        self.identity.add_trust(workstation, self.corp, context=None)
        self.assertTrue(self.identity.is_valid_in(alice, workstation))
        self.assertEqual(self.identity.trusts(workstation), [self.corp])

        self.identity.remove_trust(workstation, self.corp, context=None)
        self.assertFalse(self.identity.is_valid_in(alice, workstation))


# ----------------------------------------------------------------------------------------------------------------------
# Runtime
# ----------------------------------------------------------------------------------------------------------------------
class RuntimeTest(IdentityTestCase):

    def test_0000_create_a_shared_scope(self):
        site = self.identity.create_scope(ScopeType.SITE, "headquarters")
        guard = self.identity.create_identity(site, "guard", context=None)

        self.assertEqual((site.type, site.name), (ScopeType.SITE, "headquarters"))
        self.assertIs(self.identity.get_identity(site, "guard"), guard)
        self.assertIs(guard.scope, site)

    def test_0001_node_and_service_scopes_come_with_them(self):
        for type in (ScopeType.NODE, ScopeType.SERVICE):
            with self.assertRaises(ValueError):
                self.identity.create_scope(type, "x")

    def test_0002_names_and_identifiers_are_unique_in_a_scope(self):
        alice = self.identity.get_identity(self.corp, "alice")
        with self.assertRaises(ValueError):
            self.identity.create_identity(self.corp, "alice", context=None)
        with self.assertRaises(ValueError):
            self.identity.create_identity(self.corp, "alicia", identifier=alice.identifier, context=None)

    def test_0003_deleted_and_created_again_is_another_identity(self):
        scope = self.identity.get_scope(self.server)
        old = self.local(self.server, "root")

        self.identity.delete_identity(old, context=None)
        self.assertIsNone(self.local(self.server, "root"))
        self.assertEqual(self.identity.state(old), IdentityState.DELETED)
        new = self.identity.create_identity(scope, "root", context=None)

        self.assertIsNot(new, old)
        self.assertNotEqual(new.identifier, old.identifier)
        self.assertIs(self.local(self.server, "root"), new)
        # What referred to the old one is orphaned: it keeps the identifier, which no longer has a name.
        owner = self.server.services["ssh"].owner
        self.assertIs(owner, old)
        self.assertEqual((owner.identifier, owner.name), ("0", ""))

    def test_0004_reused_identifier(self):
        scope = self.identity.get_scope(self.server)
        self.identity.delete_identity(self.local(self.server, "root"), context=None)

        # As a reused UID: the new identity owns what the old one did
        toor = self.identity.create_identity(scope, "toor", identifier="0", context=None)

        self.assertIs(self.server.services["ssh"].owner, toor)

    def test_0005_rename(self):
        root = self.local(self.server, "root")

        self.identity.rename_identity(root, "admin", context=None)

        self.assertIs(self.local(self.server, "admin"), root)
        self.assertIsNone(self.local(self.server, "root"))
        self.assertEqual((root.identifier, root.name), ("0", "admin"))
        self.assertIs(self.server.services["ssh"].owner, root)
        with self.assertRaises(ValueError):
            self.identity.rename_identity(root, "backup", context=None)

    def test_0006_disable_and_enable(self):
        alice = self.identity.get_identity(self.corp, "alice")

        self.identity.set_enabled(alice, False, context=None)
        self.assertEqual(self.identity.state(alice), IdentityState.DISABLED)
        self.identity.set_enabled(alice, True, context=None)
        self.assertEqual(self.identity.state(alice), IdentityState.ENABLED)

    def test_0007_deleted_is_not_disabled(self):
        alice = self.identity.get_identity(self.corp, "alice")
        self.identity.set_enabled(alice, False, context=None)

        self.identity.delete_identity(alice, context=None)

        self.assertEqual(self.identity.state(alice), IdentityState.DELETED)
        self.assertNotIn(alice, self.identity.identities(self.corp))
        with self.assertRaises(ValueError):
            self.identity.set_enabled(alice, True, context=None)
        with self.assertRaises(ValueError):
            self.identity.rename_identity(alice, "alice2", context=None)

    def test_0008_active_service_owned_by_a_name(self):
        agent = self._env.configuration.service.create_active_service("scripted_actor", "operator", "agent",
                                                                      self.workstation)

        self.assertIs(agent.owner, self.local(self.workstation, "operator"))

    def test_0009_active_service_owned_by_an_identity(self):
        alice = self.identity.get_identity(self.corp, "alice")
        agent = self._env.configuration.service.create_active_service("scripted_actor", alice, "agent", self.server)

        self.assertIs(agent.owner, alice)
        with self.assertRaises(ValueError):
            self._env.configuration.service.create_active_service("scripted_actor", alice, "agent", self.workstation)

    def test_0010_passive_service_owner_is_resolved_on_its_node(self):
        service = self._env.configuration.service.create_passive_service("cron", owner="root", version="1.0.0")
        with self.assertRaises(RuntimeError):
            service.owner

        self._env.configuration.node.add_service(self.workstation, service)
        self.assertIs(service.owner, self.local(self.workstation, "root"))

    def test_0011_data_owned_by_a_name_or_an_identity(self):
        data = self._env.configuration.data
        volume = data.create_volume("scratch")
        data.mount(volume, "/tmp", node=self.server)
        alice = self.identity.get_identity(self.corp, "alice")

        by_name = data.create(self.server, "/tmp/a", owner="root", content="a", size=1, context=None)
        by_identity = data.create(self.server, "/tmp/b", owner=alice, content="b", size=1, context=None)

        self.assertIs(by_name.owner, self.local(self.server, "root"))
        self.assertIs(by_identity.owner, alice)


if __name__ == '__main__':
    unittest.main()
