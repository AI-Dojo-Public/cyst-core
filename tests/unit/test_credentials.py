"""
Credentials and authentication.

- a credential is an authority's record of a proof of an identity: its kind, how it's stored, and its content, a
  string; it is registered with the providers that verify the identity's scope: a local provider of a service the
  scope of the service, or of its node if the service keeps no users; a remote provider the scope it is the authority
  of, e.g., a domain,
- an actor authenticates with the name of an identity and proofs, strings, one for each factor of an access scheme;
  a proof is accepted if it equals the content of a registered credential of that identity, e.g., a password read
  from a file whose content is the same,
- the same content in two credentials is a reused password; a credential configured for an identity configured on
  several nodes has the same content on each,
- a disabled credential is refused until it is enabled; a disabled or deleted identity can't authenticate; a changed
  content is the new password,
- a multi-factor scheme needs all its proofs at once: the exchange, one factor after another, isn't modelled yet,
- the context has the identity's privileges in the node's scope.
"""
import unittest
from dataclasses import FrozenInstanceError

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, PassiveServiceConfig, InterfaceConfig, AccessLevel, DataConfig, \
    AuthenticationProviderConfig, CredentialConfig, AccessSchemeConfig, AuthenticationProviderType, CredentialType, \
    CredentialSecurity, IdentityConfig, ScopeConfig, InboxConfig, MountConfig, VolumeConfig, Verification
from cyst.api.environment.environment import Environment
from cyst.api.environment.errors import ConfigurationError
from cyst.api.host.service import Service
from cyst.api.logic.access import AuthenticationProvider, CredentialType as Kind
from cyst.api.logic.context import Context, ContextKind, ContextState
from cyst.api.logic.data import DataAccess
from cyst.api.utils.duration import secs
from cyst.api.logic.identity import Scope, ScopeType
from cyst.api.logic.privilege import Privileges
from cyst.api.network.node import Node


def local(kind: CredentialType = CredentialType.PASSWORD) -> AuthenticationProviderConfig:
    return AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL, credential_type=kind,
                                        credential_security=CredentialSecurity.SEALED)


def service(name: str, *schemes, owner="root", identities=None) -> PassiveServiceConfig:
    return PassiveServiceConfig(name=name, owner=owner, version="1.0.0", local=False, access_level=AccessLevel.LIMITED,
                                access_schemes=[AccessSchemeConfig(authentication_providers=s, issues=ContextKind.TOKEN)
                                                for s in schemes],
                                identities=identities or [])


def node(id: str, ip: str, *services, identities=None, trusts=None, mounts=None, inboxes=None) -> NodeConfig:
    return NodeConfig(active_services=[], passive_services=list(services), shell="", traffic_processors=[],
                      interfaces=[InterfaceConfig(IPAddress(ip), IPNetwork("10.0.0.0/24"))],
                      identities=identities or [], trusts=trusts or [], mounts=mounts or [], inboxes=inboxes or [],
                      id=id)


def create_configuration():
    """
    The Equifax-like case: a web server with a configuration file holding the database password in plaintext; a
    database with its own users; an SSH with a password and a one-time code; and a domain whose controller verifies
    domain accounts on the server. A portal on the server sends a code by SMS to the operator's phone; the server's
    helpdesk mailbox is shared by root and the operator.
    """
    ssh_password, ssh_otp, ssh_key = local(), local(), local(CredentialType.DEVICE)
    sms = AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL,
                                       credential_type=CredentialType.DEVICE,
                                       credential_security=CredentialSecurity.SEALED,
                                       verification=Verification.DELIVERED, timeout=secs(60))
    db_password = local()
    kdc = AuthenticationProviderConfig(provider_type=AuthenticationProviderType.REMOTE,
                                       credential_type=CredentialType.PASSWORD,
                                       credential_security=CredentialSecurity.SEALED, ip=IPAddress("10.0.0.9"),
                                       name="kdc")
    corp = ScopeConfig(type=ScopeType.DOMAIN, name="CORP", authorities=[kdc],
                       identities=[IdentityConfig("alice",
                                                  credentials=[CredentialConfig([kdc], content="Winter2017")])])

    root = IdentityConfig("root", privileges=Privileges(AccessLevel.ELEVATED),
                          credentials=[CredentialConfig([ssh_password], content="toor")])
    # The same password as the database's: reused
    operator = IdentityConfig("operator", credentials=[CredentialConfig([ssh_password], content="s3cr3t"),
                                                       CredentialConfig([ssh_otp], content="123456"),
                                                       CredentialConfig([ssh_key], content="yubikey"),
                                                       CredentialConfig([sms], address="+420111222333")])
    server = node(
        "server", "10.0.0.2",
        service("ssh", [ssh_password], [ssh_password, ssh_otp], [kdc]),
        service("vpn", [ssh_password, ssh_key]),
        service("portal", [ssh_password, sms]),
        service("db", [db_password], identities=[
            IdentityConfig("dbuser", credentials=[CredentialConfig([db_password], content="s3cr3t")])]),
        PassiveServiceConfig(name="web", owner="www", version="2.3.31", local=False, access_level=AccessLevel.LIMITED,
                             private_data=[DataConfig(owner="www", description="the database connection",
                                                      path="/srv/app/db.properties", content="s3cr3t")]),
        trusts=[corp],
        identities=[root, operator, IdentityConfig("guest")],
        mounts=[MountConfig(volume=VolumeConfig(), path="/var/mail")],
        inboxes=[InboxConfig(root, "helpdesk@corp", "/var/mail/helpdesk", name="helpdesk"),
                 InboxConfig(operator, "helpdesk@corp", "/var/mail/helpdesk", name="helpdesk")])
    phone = node("phone", "10.0.0.7", mounts=[MountConfig(volume=VolumeConfig(), path="/messages")],
                 inboxes=[InboxConfig(operator, "+420111222333", "/messages")])
    return [corp, server, phone]


class CredentialTestCase(unittest.TestCase):

    def setUp(self) -> None:
        self._env = Environment.create()
        self._env.configure(*create_configuration())
        self._env.control.init()
        self.general = self._env.configuration.general
        self.access = self._env.configuration.access
        self.identity = self._env.configuration.identity
        self.server = self.general.get_object_by_id("server", Node)
        self.local = self.identity.get_scope(self.server)

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def authenticate(self, service: str, identity: str, *proofs: str):
        # A login issuing a token: these tests are about credentials, which need no session
        return self._env.configuration.context.establish(self.general.get_object_by_id("server." + service, Service),
                                                         identity, list(proofs))

    def account(self, name: str):
        return self.identity.get_identity(self.local, name)

    def provider(self, service: str, scheme: int = 0, factor: int = 0) -> AuthenticationProvider:
        passive = self.general.get_object_by_id("server." + service, Service).passive_service
        return passive.access_schemes[scheme].factors[factor][0]


# ----------------------------------------------------------------------------------------------------------------------
# Authentication
# ----------------------------------------------------------------------------------------------------------------------
class AuthenticationTest(CredentialTestCase):

    def test_0000_a_registered_proof_is_accepted(self):
        context = self.authenticate("ssh", "root", "toor")

        self.assertIsInstance(context, Context)
        self.assertIs(context.identity, self.account("root"))

    def test_0001_a_wrong_proof_or_name_is_refused(self):
        self.assertIsNone(self.authenticate("ssh", "root", "wrong"))
        self.assertIsNone(self.authenticate("ssh", "nobody", "toor"))
        self.assertIsNone(self.authenticate("ssh", "operator", "toor"))

    def test_0002_a_password_found_in_a_file_logs_in(self):
        # The web's configuration file holds the database password; reading it is the theft.
        web = self.general.get_object_by_id("server.web", Service).passive_service
        [properties] = self._env.configuration.service.private_data(web)
        found = "s3cr3t"  # what reading the file gives; Data objects carry no content
        self.assertEqual(properties.path, "/srv/app/db.properties")

        self.assertIsInstance(self.authenticate("db", "dbuser", found), Context)

    def test_0003_a_reused_password_works_elsewhere(self):
        # The operator uses the database's password for SSH
        self.assertIsInstance(self.authenticate("ssh", "operator", "s3cr3t", "123456"), Context)

    def test_0004_a_credential_of_another_scope_is_refused(self):
        # dbuser is a user of the database, not an account of the server
        self.assertIsNone(self.authenticate("ssh", "dbuser", "s3cr3t"))

    def test_0005_a_domain_account(self):
        context = self.authenticate("ssh", "alice", "Winter2017")

        self.assertIsInstance(context, Context)
        self.assertEqual(context.identity.scope.name, "CORP")

    def test_0006_privileges(self):
        self.assertEqual(self.authenticate("ssh", "root", "toor").privileges.level, AccessLevel.ELEVATED)
        self.assertEqual(self.authenticate("ssh", "alice", "Winter2017").privileges.level, AccessLevel.LIMITED)


class MultiFactorTest(CredentialTestCase):

    def test_0000_all_proofs_at_once(self):
        self.assertIsInstance(self.authenticate("ssh", "operator", "s3cr3t", "123456"), Context)
        self.assertIsInstance(self.authenticate("vpn", "operator", "s3cr3t", "yubikey"), Context)

    def test_0001_one_wrong_proof_is_refused(self):
        self.assertIsNone(self.authenticate("ssh", "operator", "s3cr3t", "654321"))
        self.assertIsNone(self.authenticate("ssh", "operator", "123456", "s3cr3t"))

    def test_0002_the_last_factor_alone_is_not_enough(self):
        # It used to be: the second factor's token gave the authorization directly. Here it matches no scheme of one
        # factor.
        self.assertIsNone(self.authenticate("ssh", "operator", "123456"))

    def test_0003_fewer_proofs_start_an_exchange(self):
        context = self.authenticate("vpn", "operator", "s3cr3t")

        self.assertEqual(context.state, ContextState.PENDING)
        challenge = self._env.configuration.context.get_challenge(context)
        self.assertEqual(challenge.credential_types, [Kind.DEVICE])
        # A value, which names the service as agents know it, never by its ID
        self.assertEqual(challenge.service, "vpn")
        self.assertRaises(FrozenInstanceError, setattr, challenge, "service", "elsewhere")
        self.assertIsNotNone(self._env.configuration.context.get_token(context))

        self._env.configuration.context.advance(context, ["yubikey"])

        self.assertEqual(context.state, ContextState.ACTIVE)
        self.assertEqual(context.identity.name, "operator")

    def test_0004_a_wrong_next_proof_ends_it(self):
        context = self.authenticate("vpn", "operator", "s3cr3t")

        self._env.configuration.context.advance(context, ["wrong"])

        self.assertEqual(context.state, ContextState.ENDED)
        with self.assertRaises(ValueError):
            self._env.configuration.context.advance(context, ["yubikey"])

    def test_0005_one_proof_at_a_time(self):
        # A pending login takes the proofs of its next factors; the identity is the one it started with
        context = self.authenticate("ssh", "operator", "s3cr3t", "123456")
        self.assertEqual(context.state, ContextState.ACTIVE)

    def test_0006_no_access_while_pending(self):
        context = self.authenticate("vpn", "operator", "s3cr3t")
        data = self._env.configuration.data
        volume = data.create_volume("files")
        data.mount(volume, "/files", node=self.server)
        file = data.create(self.server, "/files/notes", "operator", "notes", 5, context=None)

        self.assertFalse(data.check_access(file, DataAccess.READ, context=context))


class StateTest(CredentialTestCase):

    def test_0000_disabled_credential(self):
        provider = self.provider("ssh")
        [credential] = self.access.credentials(self.account("root"))

        self.access.disable_credential(provider, credential, float("inf"), context=None)
        self.assertIsNone(self.authenticate("ssh", "root", "toor"))

        self.access.enable_credential(provider, credential, context=None)
        self.assertIsInstance(self.authenticate("ssh", "root", "toor"), Context)

    def test_0001_disabled_or_deleted_identity(self):
        root = self.account("root")

        self.identity.set_enabled(root, False, context=None)
        self.assertIsNone(self.authenticate("ssh", "root", "toor"))

        self.identity.set_enabled(root, True, context=None)
        self.identity.delete_identity(root, context=None)
        self.assertIsNone(self.authenticate("ssh", "root", "toor"))

    def test_0002_changed_password(self):
        [credential] = self.access.credentials(self.account("root"))

        self.access.set_credential_content(credential, "n3w", context=None)

        self.assertIsNone(self.authenticate("ssh", "root", "toor"))
        self.assertIsInstance(self.authenticate("ssh", "root", "n3w"), Context)

    def test_0003_unregistered(self):
        [credential] = self.access.credentials(self.account("root"))

        self.access.unregister_credential(self.provider("ssh"), credential, context=None)

        self.assertIsNone(self.authenticate("ssh", "root", "toor"))


# ----------------------------------------------------------------------------------------------------------------------
# Credentials at runtime
# ----------------------------------------------------------------------------------------------------------------------
class RuntimeTest(CredentialTestCase):

    def test_0000_configured_credentials(self):
        [credential] = self.access.credentials(self.account("root"))

        self.assertEqual((credential.identity, credential.type, credential.security),
                         (self.account("root"), Kind.PASSWORD, CredentialSecurity.SEALED))
        self.assertEqual(self.access.credential_content(credential), "toor")
        self.assertEqual(self.access.credentials(self.account("guest")), [])

    def test_0001_create_and_register(self):
        guest = self.account("guest")
        credential = self.access.create_credential(guest, CredentialType.PASSWORD, CredentialSecurity.OPEN, "guest",
                                                   context=None)

        self.assertIsNone(self.authenticate("ssh", "guest", "guest"))
        self.access.register_credential(self.provider("ssh"), credential, context=None)
        self.assertIsInstance(self.authenticate("ssh", "guest", "guest"), Context)

    def test_0002_generated_content(self):
        credential = self.access.create_credential(self.account("guest"), CredentialType.PASSWORD,
                                                   CredentialSecurity.OPEN, context=None)

        self.assertTrue(self.access.credential_content(credential))

    def test_0003_registration_checks_the_kind_and_the_scope(self):
        key = self.access.create_credential(self.account("guest"), CredentialType.DEVICE, CredentialSecurity.OPEN,
                                            context=None)
        with self.assertRaises(ValueError):
            self.access.register_credential(self.provider("ssh"), key, context=None)

        alice = self.identity.get_identity(self.general.get_object_by_id("CORP", Scope), "alice")
        foreign = self.access.create_credential(alice, CredentialType.PASSWORD, CredentialSecurity.OPEN, context=None)
        with self.assertRaises(ValueError):
            self.access.register_credential(self.provider("ssh"), foreign, context=None)

    def test_0004_service_access(self):
        guest = self.account("guest")
        credentials = self.access.create_service_access(self.general.get_object_by_id("server.vpn", Service),
                                                        guest, ["pw", "key"], context=None)

        self.assertEqual([c.type for c in credentials], [Kind.PASSWORD, Kind.DEVICE])
        self.assertIsInstance(self.authenticate("vpn", "guest", "pw", "key"), Context)


class ConfigurationErrorTest(unittest.TestCase):

    @staticmethod
    def configure(*items) -> None:
        env = Environment.create()
        try:
            env.configure(*items)
        finally:
            env.control.cleanup(force=True)

    def test_0000_providers_of_different_kinds(self):
        password, key = local(), local(CredentialType.DEVICE)

        with self.assertRaises(ConfigurationError):
            self.configure(node("server", "10.0.0.2", service("ssh", [password, key]), identities=[
                IdentityConfig("root", credentials=[CredentialConfig([password, key])])]))

    def test_0001_providers_that_do_not_verify_the_scope(self):
        # The database keeps its own users; a server account's credential can't be registered there
        db_password = local()

        with self.assertRaises(ConfigurationError):
            self.configure(node("server", "10.0.0.2",
                                service("db", [db_password], identities=[IdentityConfig("dbuser")]),
                                identities=[IdentityConfig("root", credentials=[CredentialConfig([db_password])])]))

    def test_0002_a_local_provider_as_an_authority(self):
        with self.assertRaises(ConfigurationError):
            self.configure(ScopeConfig(type=ScopeType.DOMAIN, name="CORP", authorities=[local()]))



# ----------------------------------------------------------------------------------------------------------------------
# Delivered proofs and inboxes
# ----------------------------------------------------------------------------------------------------------------------
class DeliveryTest(CredentialTestCase):

    def setUp(self) -> None:
        super().setUp()
        self.phone = self.general.get_object_by_id("phone", Node)
        self.data = self._env.configuration.data

    def messages(self):
        return self.data.list(self.phone, "/messages")

    def test_0000_the_challenge_delivers_a_proof(self):
        context = self.authenticate("portal", "operator", "s3cr3t")

        self.assertEqual(context.state, ContextState.PENDING)
        self.assertEqual(self._env.configuration.context.get_challenge(context).verification, Verification.DELIVERED)
        [(path, sms)] = self.messages()
        self.assertEqual(sms.owner, self.account("operator"))

        self._env.configuration.context.advance(context, [self.data.read(self.phone, path, context=None)])
        self.assertEqual(context.state, ContextState.ACTIVE)

    def test_0001_the_proof_is_for_one_login(self):
        self.authenticate("portal", "operator", "s3cr3t")
        [(path, _)] = self.messages()
        first_proof = self.data.read(self.phone, path, context=None)

        second = self.authenticate("portal", "operator", "s3cr3t")
        self._env.configuration.context.advance(second, [first_proof])

        self.assertEqual(second.state, ContextState.ENDED)

    def test_0002_a_known_proof_is_not_a_delivered_one(self):
        context = self.authenticate("portal", "operator", "s3cr3t")

        # The operator's other codes are of other providers
        self._env.configuration.context.advance(context, ["123456"])

        self.assertEqual(context.state, ContextState.ENDED)

    def test_0003_the_holder_reads_it_others_do_not(self):
        self.authenticate("portal", "operator", "s3cr3t")
        [(path, sms)] = self.messages()
        access = self._env.configuration.access

        identity = self._env.configuration.identity
        phone_user = identity.create_identity(identity.get_scope(self.phone), "someone", context=None)
        self.assertIn(self.account("operator"), sms.access)
        self.assertNotIn(phone_user, sms.access)
        self.assertEqual([a for a, _ in access.inboxes(self.account("operator"))],
                         ["helpdesk@corp", "+420111222333"])

    def test_0004_a_shared_inbox(self):
        access = self._env.configuration.access
        [(_, root_inbox)] = access.inboxes(self.account("root"))
        helpdesk = [i for a, i in access.inboxes(self.account("operator")) if a == "helpdesk@corp"][0]

        self.assertIs(root_inbox, helpdesk)
        self.assertEqual((helpdesk.name, helpdesk.path), ("helpdesk", "/var/mail/helpdesk"))

    def test_0005_runtime_inboxes(self):
        access = self._env.configuration.access
        guest = self.account("guest")

        inbox = access.create_inbox(guest, self.server, "guest@corp", "/var/mail/guest", context=None)
        shared = access.create_inbox(guest, self.server, "helpdesk@corp", "/var/mail/helpdesk", "helpdesk",
                                     context=None)

        self.assertNotEqual(inbox.name, "helpdesk")
        self.assertEqual(shared.name, "helpdesk")
        with self.assertRaises(ValueError):
            access.create_inbox(guest, self.server, "x", "/elsewhere/helpdesk", "helpdesk", context=None)
        with self.assertRaises(ValueError):
            access.create_inbox(guest, self.server, "x", "/nowhere/mail", context=None)

    def test_0006_the_challenge_expires(self):
        context = self.authenticate("portal", "operator", "s3cr3t")
        clock = self._env.platform.clock
        deadline = context.pending.deadline
        self.assertEqual(deadline, clock.current_time() + 60)

        context.pending.deadline = clock.current_time() - 1

        self.assertEqual(context.state, ContextState.ENDED)


if __name__ == '__main__':
    unittest.main()
