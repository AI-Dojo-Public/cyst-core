"""
Managing identities under a context.

- changes of identities, groups, privileges, scopes, credentials, and inboxes take the context they are made under;
  with none, the environment makes them and nothing is checked,
- a context must be active; a scope's own settings (trust, identity grants, anonymous access) need ELEVATED there, the
  rest the privilege identity:manage, which ELEVATED implies,
- nobody reaches above themselves: what has privileges the context's don't cover can't be changed, and such privileges
  can't be given,
- anyone may manage their own credentials and inboxes, but not enable or disable their credentials,
- a context counts with its own privileges in its scope, and in another one with its identity's there, unless the
  context holds fewer than its identity.
"""
import unittest

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, PassiveServiceConfig, InterfaceConfig, AccessLevel, \
    AuthenticationProviderConfig, CredentialConfig, AccessSchemeConfig, AuthenticationProviderType, CredentialType, \
    CredentialSecurity, IdentityConfig, ScopeConfig, GroupConfig, MountConfig, VolumeConfig
from cyst.api.environment.environment import Environment
from cyst.api.host.service import Service
from cyst.api.logic.context import Context, ContextKind
from cyst.api.logic.identity import GrantProof, IdentityGrant, Scope, ScopeType
from cyst.api.logic.privilege import Privileges, DATA_READ_ANY, IDENTITY_MANAGE
from cyst.api.network.node import Node


def create_configuration():
    """
    A server joined to a domain, whose administrators include the domain's admins. On the server: root; toor, an
    administrator who may not manage identities; an account operator; and two ordinary users.
    """
    password = AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL,
                                            credential_type=CredentialType.PASSWORD,
                                            credential_security=CredentialSecurity.SEALED)
    kdc = AuthenticationProviderConfig(provider_type=AuthenticationProviderType.REMOTE,
                                       credential_type=CredentialType.PASSWORD,
                                       credential_security=CredentialSecurity.SEALED, ip=IPAddress("10.0.0.9"))

    def account(name, privileges=Privileges(), provider=password):
        return IdentityConfig(name, privileges=privileges, credentials=[CredentialConfig([provider], content=name)])

    dadmin = account("dadmin", provider=kdc)
    domain_admins = GroupConfig("Domain Admins", members=[dadmin], privileges=Privileges(AccessLevel.ELEVATED))
    corp = ScopeConfig(type=ScopeType.DOMAIN, name="CORP", authorities=[kdc], groups=[domain_admins],
                       identities=[dadmin, account("dave", provider=kdc)])

    ssh = PassiveServiceConfig(name="ssh", owner="root", version="1.0.0", local=False, access_level=AccessLevel.LIMITED,
                               access_schemes=[AccessSchemeConfig(authentication_providers=[password],
                                                                  issues=ContextKind.TOKEN),
                                               AccessSchemeConfig(authentication_providers=[kdc],
                                                                  issues=ContextKind.TOKEN)])
    server = NodeConfig(
        active_services=[], passive_services=[ssh], shell="", traffic_processors=[],
        interfaces=[InterfaceConfig(IPAddress("10.0.0.2"), IPNetwork("10.0.0.0/24"))], trusts=[corp],
        identities=[account("root", Privileges(AccessLevel.ELEVATED)),
                    account("toor", Privileges(AccessLevel.ELEVATED, excluded=frozenset({IDENTITY_MANAGE}))),
                    account("operator", Privileges(AccessLevel.LIMITED, granted=frozenset({IDENTITY_MANAGE}))),
                    account("alice"), account("bob")],
        groups=[GroupConfig("Administrators", members=[domain_admins], privileges=Privileges(AccessLevel.ELEVATED)),
                GroupConfig("staff")],
        mounts=[MountConfig(volume=VolumeConfig(), path="/var/mail")],
        id="server")
    return [corp, server]


class ManagementTestCase(unittest.TestCase):

    def setUp(self) -> None:
        self._env = Environment.create()
        self._env.configure(*create_configuration())
        self._env.control.init()
        general = self._env.configuration.general
        self.identity = self._env.configuration.identity
        self.access = self._env.configuration.access
        self.contexts = self._env.configuration.context
        self.server = general.get_object_by_id("server", Node)
        self.ssh = general.get_object_by_id("server.ssh", Service)
        self.local = self.identity.get_scope(self.server)
        self.corp = general.get_object_by_id("CORP", Scope)

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def login(self, name: str) -> Context:
        context = self.contexts.establish(self.ssh, name, [name])
        self.assertIsNotNone(context)
        return context

    def account(self, name: str):
        return self.identity.get_identity(self.local, name)

    def group(self, name: str):
        return self.identity.get_group(self.local, name)

    def credential(self, name: str):
        return self.access.credentials(self.account(name))[0]

    def provider(self):
        return self.ssh.passive_service.access_schemes[0].factors[0][0]


class EnvironmentTest(ManagementTestCase):

    def test_0000_without_a_context_nothing_is_checked(self):
        carol = self.identity.create_identity(self.local, "carol", context=None)
        self.identity.set_privileges(carol, Privileges(AccessLevel.ELEVATED), context=None)
        self.identity.add_member(self.group("Administrators"), carol, context=None)
        self.identity.set_anonymous_access(self.local, True, context=None)
        self.assertTrue(self.identity.anonymous_access(self.local))


class OrdinaryUserTest(ManagementTestCase):

    def test_0000_manages_no_one(self):
        alice = self.login("alice")
        for change in (lambda: self.identity.create_identity(self.local, "carol", context=alice),
                       lambda: self.identity.rename_identity(self.account("bob"), "robert", context=alice),
                       lambda: self.identity.add_member(self.group("staff"), self.account("alice"), context=alice),
                       lambda: self.identity.set_privileges(self.account("alice"),
                                                            Privileges(AccessLevel.ELEVATED), context=alice),
                       lambda: self.access.set_credential_content(self.credential("bob"), "x", context=alice)):
            with self.assertRaises(PermissionError):
                change()

    def test_0001_manages_its_own_credentials(self):
        alice = self.login("alice")
        self.access.set_credential_content(self.credential("alice"), "n3w", context=alice)
        self.assertIsNotNone(self.contexts.establish(self.ssh, "alice", ["n3w"]))

        key = self.access.create_credential(self.account("alice"), CredentialType.PASSWORD,
                                            CredentialSecurity.OPEN, "second", context=alice)
        self.access.register_credential(self.provider(), key, context=alice)
        self.assertIsNotNone(self.contexts.establish(self.ssh, "alice", ["second"]))
        self.access.unregister_credential(self.provider(), key, context=alice)

        self.access.create_inbox(self.account("alice"), self.server, "alice@server", "/var/mail/alice", context=alice)

    def test_0002_but_doesnt_unlock_them(self):
        alice = self.login("alice")
        for change in (lambda: self.access.disable_credential(self.provider(), self.credential("alice"), 0.0,
                                                              context=alice),
                       lambda: self.access.enable_credential(self.provider(), self.credential("alice"), context=alice)):
            with self.assertRaises(PermissionError):
                change()

    def test_0003_an_ended_context_manages_nothing(self):
        alice = self.login("alice")
        self.contexts.end(alice)
        with self.assertRaises(PermissionError):
            self.access.set_credential_content(self.credential("alice"), "n3w", context=alice)


class AccountOperatorTest(ManagementTestCase):

    def test_0000_manages_ordinary_accounts(self):
        operator = self.login("operator")
        carol = self.identity.create_identity(self.local, "carol", context=operator)
        self.identity.rename_identity(self.account("bob"), "robert", context=operator)
        self.identity.add_member(self.group("staff"), carol, context=operator)
        self.access.set_credential_content(self.credential("alice"), "reset", context=operator)
        self.identity.set_enabled(self.account("alice"), False, context=operator)
        self.identity.delete_identity(carol, context=operator)

    def test_0001_gives_only_what_it_has(self):
        operator = self.login("operator")
        bob = self.account("bob")
        self.identity.set_privileges(bob, Privileges(AccessLevel.LIMITED, granted=frozenset({IDENTITY_MANAGE})),
                                     context=operator)
        with self.assertRaises(PermissionError):
            self.identity.set_privileges(bob, Privileges(AccessLevel.LIMITED, granted=frozenset({DATA_READ_ANY})),
                                         context=operator)
        with self.assertRaises(PermissionError):
            self.identity.set_privileges(bob, Privileges(AccessLevel.ELEVATED), context=operator)

    def test_0002_doesnt_reach_above_itself(self):
        operator = self.login("operator")
        for change in (lambda: self.identity.add_member(self.group("Administrators"),
                                                        self.account("operator"), context=operator),
                       lambda: self.access.set_credential_content(self.credential("root"), "mine", context=operator),
                       lambda: self.identity.delete_identity(self.account("root"), context=operator)):
            with self.assertRaises(PermissionError):
                change()

    def test_0003_doesnt_administer_the_scope(self):
        operator = self.login("operator")
        grant = IdentityGrant(self.account("operator"), self.account("root"), GrantProof.NONE)
        for change in (lambda: self.identity.set_anonymous_access(self.local, True, context=operator),
                       lambda: self.identity.add_identity_grant(self.local, grant, context=operator),
                       lambda: self.identity.remove_trust(self.local, self.corp, context=operator)):
            with self.assertRaises(PermissionError):
                change()


class AdministratorTest(ManagementTestCase):

    def test_0000_administers_the_scope(self):
        root = self.login("root")
        self.identity.set_privileges(self.account("bob"), Privileges(AccessLevel.ELEVATED), context=root)
        self.identity.add_identity_grant(self.local, IdentityGrant(self.account("alice"), self.account("root"),
                                                                         GrantProof.SUBJECT), context=root)
        self.identity.set_anonymous_access(self.local, True, context=root)
        self.access.disable_credential(self.provider(), self.credential("alice"), float("inf"), context=root)

    def test_0001_a_restricted_administrator_doesnt(self):
        toor = self.login("toor")
        for change in (lambda: self.identity.create_identity(self.local, "carol", context=toor),
                       lambda: self.identity.set_anonymous_access(self.local, True, context=toor)):
            with self.assertRaises(PermissionError):
                change()

    def test_0002_nor_does_a_restricted_context(self):
        root = self.contexts.change_privileges(self.login("root"), Privileges(AccessLevel.LIMITED))
        with self.assertRaises(PermissionError):
            self.identity.create_identity(self.local, "carol", context=root)


class DomainTest(ManagementTestCase):

    def test_0000_a_domain_admin_manages_the_server_and_the_domain(self):
        dadmin = self.login("dadmin")
        self.identity.create_identity(self.local, "carol", context=dadmin)
        self.identity.create_identity(self.corp, "carol", context=dadmin)

    def test_0001_a_domain_user_doesnt(self):
        with self.assertRaises(PermissionError):
            self.identity.create_identity(self.corp, "carol", context=self.login("dave"))

    def test_0002_nor_does_a_restricted_domain_admin(self):
        dadmin = self.contexts.change_privileges(self.login("dadmin"), Privileges(AccessLevel.LIMITED))
        with self.assertRaises(PermissionError):
            self.identity.create_identity(self.corp, "carol", context=dadmin)


if __name__ == '__main__':
    unittest.main()
