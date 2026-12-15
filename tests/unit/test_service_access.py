"""
Access per service: a configuration of an access scheme is a template.

- each passive service using a scheme configuration gets its own scheme, with its own local providers; remote and
  proxy providers are shared, being the authorities of shared scopes,
- granting access through one service changes only that service,
- a credential configured for an identity configured on several nodes has the same content on each, so a password
  stolen on one works on the others,
- without explicit IDs, the IDs are derived from the service: "<service ID>.<name>"; an explicit ID can be used by one
  service only.
"""
import unittest

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, PassiveServiceConfig, InterfaceConfig, AccessLevel, \
    AuthenticationProviderConfig, CredentialConfig, AccessSchemeConfig, AuthenticationProviderType, CredentialType, \
    CredentialSecurity, IdentityConfig, ScopeConfig
from cyst.api.environment.environment import Environment
from cyst.api.environment.errors import ConfigurationError
from cyst.api.host.service import Service
from cyst.api.logic.access import AccessScheme, AuthenticationProvider
from cyst.api.logic.context import Context, ContextKind
from cyst.api.logic.identity import ScopeType
from cyst.api.network.node import Node


def local_provider(id: str = "") -> AuthenticationProviderConfig:
    return AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL,
                                        credential_type=CredentialType.PASSWORD,
                                        credential_security=CredentialSecurity.OPEN, id=id)


def remote_provider() -> AuthenticationProviderConfig:
    return AuthenticationProviderConfig(provider_type=AuthenticationProviderType.REMOTE,
                                        credential_type=CredentialType.PASSWORD,
                                        credential_security=CredentialSecurity.OPEN, ip=IPAddress("192.168.0.9"),
                                        name="ldap")


def scheme(providers, id: str = "") -> AccessSchemeConfig:
    # Issuing tokens: these tests are about access per service, which needs no session
    return AccessSchemeConfig(authentication_providers=providers, id=id, issues=ContextKind.TOKEN)


def ssh(scheme_cfg: AccessSchemeConfig, **kwargs) -> PassiveServiceConfig:
    return PassiveServiceConfig(name="ssh", owner="root", version="8.9.0", local=False,
                                access_level=AccessLevel.LIMITED, access_schemes=[scheme_cfg], **kwargs)


def node(id: str, ip: str, *services: PassiveServiceConfig, identities=None, trusts=None) -> NodeConfig:
    return NodeConfig(active_services=[], passive_services=list(services), shell="", traffic_processors=[],
                      interfaces=[InterfaceConfig(IPAddress(ip), IPNetwork("192.168.0.0/24"))],
                      identities=identities or [], trusts=trusts or [], id=id)


class ServiceAccessTestCase(unittest.TestCase):

    def configure(self, *items) -> None:
        self._env = Environment.create()
        self.addCleanup(self._env.control.cleanup, True)
        self._env.configure(*items)
        self._env.control.init()
        self.general = self._env.configuration.general

    def name(self, item) -> str:
        """The name of a configuration item, as the environment processed it."""
        return self.general.get_configuration_by_ref(item.ref, type(item)).name

    def service(self, id: str) -> Service:
        return self.general.get_object_by_id(id, Service)

    def authenticate(self, service_id: str, identity: str, proof: str):
        node = self.general.get_object_by_id(service_id.split(".")[0], Node)
        return self._env.configuration.context.establish(self.service(service_id), identity, [proof])


class TemplateTest(ServiceAccessTestCase):

    def setUp(self) -> None:
        # One scheme configuration, with one local provider, on two servers, and one user configured on both
        self.provider = local_provider()
        self.shared = scheme([self.provider])
        user1 = IdentityConfig("user1", credentials=[CredentialConfig([self.provider], content="hunter2")])
        self.configure(node("alpha", "192.168.0.2", ssh(self.shared), identities=[user1]),
                       node("beta", "192.168.0.3", ssh(self.shared), identities=[user1]))

    def test_0000_each_service_has_its_own_scheme(self):
        alpha = self.general.get_object_by_id(f"alpha.ssh.{self.name(self.shared)}", AccessScheme)
        beta = self.general.get_object_by_id(f"beta.ssh.{self.name(self.shared)}", AccessScheme)

        self.assertIsNot(alpha, beta)
        self.assertIsNot(alpha.factors[0][0], beta.factors[0][0])

    def test_0001_granting_access_on_one_service_changes_only_it(self):
        identity = self._env.configuration.identity
        intruder_alpha = identity.create_identity(identity.get_scope(self.general.get_object_by_id("alpha", Node)),
                                                  "intruder", context=None)
        identity.create_identity(identity.get_scope(self.general.get_object_by_id("beta", Node)), "intruder",
                                 context=None)

        self._env.configuration.access.create_service_access(self.service("alpha.ssh"), intruder_alpha,
                                                             ["letmein"], context=None)

        self.assertIsInstance(self.authenticate("alpha.ssh", "intruder", "letmein"), Context)
        self.assertIsNone(self.authenticate("beta.ssh", "intruder", "letmein"))

    def test_0002_a_configured_password_works_on_every_copy(self):
        # The same password set up on both: stolen on one, it works on the other
        self.assertIsInstance(self.authenticate("alpha.ssh", "user1", "hunter2"), Context)
        self.assertIsInstance(self.authenticate("beta.ssh", "user1", "hunter2"), Context)

    def test_0003_a_generated_password_is_the_same_on_every_copy(self):
        provider = local_provider()
        shared = scheme([provider])
        user1 = IdentityConfig("user1", credentials=[CredentialConfig([provider])])
        self.configure(node("alpha", "192.168.0.2", ssh(shared), identities=[user1]),
                       node("beta", "192.168.0.3", ssh(shared), identities=[user1]))
        identity, access = self._env.configuration.identity, self._env.configuration.access

        contents = {access.credential_content(c)
                    for n in ("alpha", "beta")
                    for c in access.credentials(identity.get_identity(
                        identity.get_scope(self.general.get_object_by_id(n, Node)), "user1"))}
        self.assertEqual(len(contents), 1)
        self.assertIsInstance(self.authenticate("beta.ssh", "user1", contents.pop()), Context)


class SharingTest(ServiceAccessTestCase):

    def test_0000_a_remote_provider_is_shared(self):
        ldap = remote_provider()
        corp = ScopeConfig(type=ScopeType.DOMAIN, name="CORP", authorities=[ldap],
                           identities=[IdentityConfig("user1", credentials=[CredentialConfig([ldap], content="pw")])])
        shared = scheme([ldap])
        self.configure(corp, node("alpha", "192.168.0.2", ssh(shared), trusts=[corp]),
                       node("beta", "192.168.0.3", ssh(shared), trusts=[corp]))

        alpha = self.general.get_object_by_id(f"alpha.ssh.{self.name(shared)}", AccessScheme)
        beta = self.general.get_object_by_id(f"beta.ssh.{self.name(shared)}", AccessScheme)
        self.assertIs(alpha.factors[0][0], beta.factors[0][0])
        self.assertIsInstance(self.authenticate("alpha.ssh", "user1", "pw"), Context)
        self.assertIsInstance(self.authenticate("beta.ssh", "user1", "pw"), Context)

    def test_0001_a_remote_provider_needs_a_scope(self):
        with self.assertRaises(ConfigurationError):
            self.configure(node("alpha", "192.168.0.2", ssh(scheme([remote_provider()]))))

    def test_0002_an_explicit_id_is_for_one_service(self):
        shared = scheme([local_provider()], id="ssh_scheme")

        with self.assertRaisesRegex(ConfigurationError, "ssh_scheme"):
            self.configure(node("alpha", "192.168.0.2", ssh(shared)), node("beta", "192.168.0.3", ssh(shared)))

    def test_0003_an_explicit_id_for_one_service_is_kept(self):
        provider = local_provider("ssh_auth")
        self.configure(node("alpha", "192.168.0.2", ssh(scheme([provider], id="ssh_scheme"))))

        self.assertIsInstance(self.general.get_object_by_id("ssh_scheme", AccessScheme), AccessScheme)
        self.assertIsInstance(self.general.get_object_by_id("ssh_auth", AuthenticationProvider),
                              AuthenticationProvider)


if __name__ == '__main__':
    unittest.main()
