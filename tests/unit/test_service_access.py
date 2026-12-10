"""
Access per service: a configuration of an access scheme is a template.

- each passive service using a scheme configuration gets its own scheme, with its own local providers and
  authorizations; remote and proxy providers are shared,
- granting access through one service changes only that service,
- the tokens generated for an identity have the same content on every service sharing the configuration, so a
  credential stolen on one works on the others,
- without explicit IDs, the IDs are derived from the service: "<service ID>.<name>", and "<provider ID>.<identity>" for
  generated tokens; an explicit ID can be used by one service only,
- a token configured on its own is one token, registered with the providers of every service that uses them.
"""
import unittest

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, PassiveServiceConfig, InterfaceConfig, AccessLevel, \
    AuthenticationProviderConfig, AuthenticationTokenConfig, AccessSchemeConfig, AuthorizationDomainConfig, \
    AuthorizationDomainType, AuthorizationConfig, AuthenticationProviderType, AuthenticationTokenType, \
    AuthenticationTokenSecurity
from cyst.api.environment.environment import Environment
from cyst.api.environment.errors import ConfigurationError
from cyst.api.host.service import Service
from cyst.api.logic.access import AuthenticationToken, Authorization, AccessScheme, AuthenticationProvider
from cyst.api.network.node import Node


def local_provider(id: str = "") -> AuthenticationProviderConfig:
    return AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL,
                                        token_type=AuthenticationTokenType.PASSWORD,
                                        token_security=AuthenticationTokenSecurity.OPEN, id=id)


def remote_provider() -> AuthenticationProviderConfig:
    return AuthenticationProviderConfig(provider_type=AuthenticationProviderType.REMOTE,
                                        token_type=AuthenticationTokenType.PASSWORD,
                                        token_security=AuthenticationTokenSecurity.OPEN, ip=IPAddress("192.168.0.9"),
                                        name="ldap")


def scheme(providers, *identities, id: str = "") -> AccessSchemeConfig:
    return AccessSchemeConfig(authentication_providers=providers, authorization_domain=AuthorizationDomainConfig(
        type=AuthorizationDomainType.LOCAL,
        authorizations=[AuthorizationConfig(identity, AccessLevel.LIMITED) for identity in identities]), id=id)


def ssh(scheme_cfg: AccessSchemeConfig, **kwargs) -> PassiveServiceConfig:
    return PassiveServiceConfig(name="ssh", owner="root", version="8.9.0", local=False,
                                access_level=AccessLevel.LIMITED, access_schemes=[scheme_cfg], **kwargs)


def node(id: str, ip: str, *services: PassiveServiceConfig) -> NodeConfig:
    return NodeConfig(active_services=[], passive_services=list(services), shell="", traffic_processors=[],
                      interfaces=[InterfaceConfig(IPAddress(ip), IPNetwork("192.168.0.0/24"))], id=id)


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

    def evaluate(self, service_id: str, token: AuthenticationToken):
        node = self.general.get_object_by_id(service_id.split(".")[0], Node)
        return self._env.configuration.access.evaluate_token_for_service(self.service(service_id), token, node,
                                                                       IPAddress("192.168.0.100"))


class TemplateTest(ServiceAccessTestCase):

    def setUp(self) -> None:
        # One scheme configuration, with one local provider, on two servers
        self.shared = scheme([local_provider()], "user1")
        self.configure(node("alpha", "192.168.0.2", ssh(self.shared)), node("beta", "192.168.0.3", ssh(self.shared)))

    def test_0000_each_service_has_its_own_scheme(self):
        alpha = self.general.get_object_by_id(f"alpha.ssh.{self.name(self.shared)}", AccessScheme)
        beta = self.general.get_object_by_id(f"beta.ssh.{self.name(self.shared)}", AccessScheme)

        self.assertIsNot(alpha, beta)
        self.assertIsNot(alpha.factors[0][0], beta.factors[0][0])

    def test_0001_granting_access_on_one_service_changes_only_it(self):
        access = self._env.configuration.access
        tokens = access.create_service_access(self.service("alpha.ssh").passive_service, "intruder",
                                              AccessLevel.ELEVATED)

        self.assertTrue(tokens)
        self.assertIsInstance(self.evaluate("alpha.ssh", tokens[0]), Authorization)
        self.assertIsNone(self.evaluate("beta.ssh", tokens[0]))

    def test_0002_a_generated_credential_works_on_every_copy(self):
        provider_name = self.name(self.shared.authentication_providers[0])
        alpha_token = self.general.get_object_by_id(f"alpha.ssh.{provider_name}.user1", AuthenticationToken)
        beta_token = self.general.get_object_by_id(f"beta.ssh.{provider_name}.user1", AuthenticationToken)

        self.assertIsNot(alpha_token, beta_token)
        # The same password set up on both: stolen on one, it works on the other
        self.assertIsInstance(self.evaluate("beta.ssh", alpha_token), Authorization)
        self.assertIsInstance(self.evaluate("alpha.ssh", beta_token), Authorization)

    def test_0003_authorizations_are_per_service(self):
        authorization = self.shared.authorization_domain.authorizations[0]

        alpha = self.general.get_object_by_id(f"alpha.ssh.{self.name(authorization)}", Authorization)
        beta = self.general.get_object_by_id(f"beta.ssh.{self.name(authorization)}", Authorization)
        self.assertIsNot(alpha, beta)


class SharingTest(ServiceAccessTestCase):

    def test_0000_a_remote_provider_is_shared(self):
        ldap = remote_provider()
        shared = scheme([ldap], "user1")
        self.configure(node("alpha", "192.168.0.2", ssh(shared)), node("beta", "192.168.0.3", ssh(shared)))

        alpha = self.general.get_object_by_id(f"alpha.ssh.{self.name(shared)}", AccessScheme)
        beta = self.general.get_object_by_id(f"beta.ssh.{self.name(shared)}", AccessScheme)
        self.assertIs(alpha.factors[0][0], beta.factors[0][0])

    def test_0001_an_explicit_id_is_for_one_service(self):
        shared = scheme([local_provider()], "user1", id="ssh_scheme")

        with self.assertRaisesRegex(ConfigurationError, "ssh_scheme"):
            self.configure(node("alpha", "192.168.0.2", ssh(shared)), node("beta", "192.168.0.3", ssh(shared)))

    def test_0002_an_explicit_id_for_one_service_is_kept(self):
        provider = local_provider("ssh_auth")
        self.configure(node("alpha", "192.168.0.2", ssh(scheme([provider], "user1", id="ssh_scheme"))))

        self.assertIsInstance(self.general.get_object_by_id("ssh_scheme", AccessScheme), AccessScheme)
        self.assertIsInstance(self.general.get_object_by_id("ssh_auth", AuthenticationProvider),
                              AuthenticationProvider)
        self.assertIsInstance(self.general.get_object_by_id("ssh_auth.user1", AuthenticationToken),
                              AuthenticationToken)

    def test_0003_a_token_configured_on_its_own_works_on_every_copy(self):
        provider = local_provider()
        token = AuthenticationTokenConfig(identity="user1", providers=[provider.ref], id="reused_password")
        shared = scheme([provider], "user1")
        self.configure(token, node("alpha", "192.168.0.2", ssh(shared)), node("beta", "192.168.0.3", ssh(shared)))

        reused = self.general.get_object_by_id("reused_password", AuthenticationToken)
        self.assertIsInstance(self.evaluate("alpha.ssh", reused), Authorization)
        self.assertIsInstance(self.evaluate("beta.ssh", reused), Authorization)


if __name__ == '__main__':
    unittest.main()
