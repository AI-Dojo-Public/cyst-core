"""
Authentication tokens: an interim fix until tokens are redesigned.

- a token is valid for a provider only if it is one the provider registered, compared by its content (a generated
  UUID), not by identity alone; a copy, e.g., a stolen one, is valid too,
- tokens created for authorizations of access schemes have predictable IDs, "<provider ID>.<identity>",
- tokens configured at the top level are instantiated, and a token configuration referenced from several places is
  instantiated once,
- a token referring to a provider that is not a part of any access scheme fails with a clear error.
"""
import unittest
from copy import deepcopy

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, PassiveServiceConfig, InterfaceConfig, AccessLevel, \
    AuthenticationProviderConfig, AuthenticationTokenConfig, AccessSchemeConfig, AuthorizationDomainConfig, \
    AuthorizationDomainType, AuthorizationConfig, AuthenticationProviderType, AuthenticationTokenType, \
    AuthenticationTokenSecurity
from cyst.api.environment.environment import Environment
from cyst.api.host.service import Service
from cyst.api.logic.access import AuthenticationToken, Authorization, AuthenticationTarget
from cyst.api.network.node import Node
from cyst.api.environment.errors import ConfigurationError


def provider(id: str) -> AuthenticationProviderConfig:
    return AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL,
                                        token_type=AuthenticationTokenType.PASSWORD,
                                        token_security=AuthenticationTokenSecurity.OPEN, id=id)


def scheme(providers, *identities) -> AccessSchemeConfig:
    return AccessSchemeConfig(authentication_providers=providers, authorization_domain=AuthorizationDomainConfig(
        type=AuthorizationDomainType.LOCAL,
        authorizations=[AuthorizationConfig(identity, AccessLevel.LIMITED) for identity in identities]))


def create_configuration():
    # A provider belongs to one service.
    ssh_auth = provider("ssh_auth")
    web_auth = provider("web_auth")
    vault_password = provider("vault_password")
    vault_otp = provider("vault_otp")

    # Configured only here, not stored anywhere in the infrastructure.
    top_level_token = AuthenticationTokenConfig(identity="backup", providers=[ssh_auth.ref], id="top_level_token")
    # Configured here, stored in two places on the laptop, and valid for two services.
    stored_token = AuthenticationTokenConfig(identity="user1", providers=[ssh_auth.ref, web_auth.ref],
                                             id="stored_token")

    server = NodeConfig(
        active_services=[],
        passive_services=[
            PassiveServiceConfig(name="ssh", owner="root", version="8.9.0", local=False,
                                 access_level=AccessLevel.LIMITED, authentication_providers=[ssh_auth],
                                 access_schemes=[scheme([ssh_auth], "user1", "backup")]),
            PassiveServiceConfig(name="web", owner="www", version="1.4.62", local=False,
                                 access_level=AccessLevel.LIMITED, authentication_providers=[web_auth],
                                 access_schemes=[scheme([web_auth], "user1")]),
            # Two factors.
            PassiveServiceConfig(name="vault", owner="root", version="1.15.0", local=False,
                                 access_level=AccessLevel.LIMITED, authentication_providers=[vault_password, vault_otp],
                                 access_schemes=[scheme([vault_password, vault_otp], "admin")]),
        ],
        shell="",
        traffic_processors=[],
        interfaces=[InterfaceConfig(IPAddress("192.168.0.2"), IPNetwork("192.168.0.0/24"))],
        id="server",
    )
    laptop = NodeConfig(
        active_services=[],
        passive_services=[
            PassiveServiceConfig(name="home", owner="user1", version="1.0.0", local=True,
                                 access_level=AccessLevel.LIMITED, private_authorizations=[stored_token]),
            PassiveServiceConfig(name="backup_disk", owner="user1", version="1.0.0", local=True,
                                 access_level=AccessLevel.LIMITED, private_authorizations=[stored_token]),
        ],
        shell="",
        traffic_processors=[],
        interfaces=[InterfaceConfig(IPAddress("192.168.0.3"), IPNetwork("192.168.0.0/24"))],
        id="laptop",
    )
    return [ssh_auth, web_auth, vault_password, vault_otp, top_level_token, stored_token, server, laptop]


class TokenTestCase(unittest.TestCase):

    def setUp(self) -> None:
        self._env = Environment.create()
        self._env.configure(*create_configuration())
        self._env.control.init()
        self.general = self._env.configuration.general
        self.server = self.general.get_object_by_id("server", Node)

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def token(self, id: str) -> AuthenticationToken:
        return self.general.get_object_by_id(id, AuthenticationToken)

    def evaluate(self, service: str, token: AuthenticationToken):
        return self._env.configuration.access.evaluate_token_for_service(
            self.general.get_object_by_id("server." + service, Service), token, self.server, IPAddress("192.168.0.3"))


class ValidationTest(TokenTestCase):

    def test_0000_registered_token_is_valid(self):
        result = self.evaluate("ssh", self.token("ssh_auth.user1"))

        self.assertIsInstance(result, Authorization)
        self.assertEqual(result.identity, "user1")

    def test_0001_copy_of_a_registered_token_is_valid(self):
        # A stolen token is a copy, and it works.
        self.assertIsInstance(self.evaluate("ssh", deepcopy(self.token("ssh_auth.user1"))), Authorization)

    def test_0002_token_with_the_right_identity_but_not_registered_is_invalid(self):
        forged = self._env.configuration.access.create_authentication_token(
            AuthenticationTokenType.PASSWORD, AuthenticationTokenSecurity.OPEN, "user1", True)

        self.assertIsNone(self.evaluate("ssh", forged))

    def test_0003_token_of_another_service_is_invalid(self):
        # Both authorize user1, each through its own provider.
        self.assertIsNone(self.evaluate("ssh", self.token("web_auth.user1")))


class PredictableIdTest(TokenTestCase):

    def test_0000_token_for_an_authorization(self):
        token = self.token("ssh_auth.user1")

        self.assertEqual(token.identity, "user1")
        self.assertEqual(self.general.get_object_id(token), "ssh_auth.user1")

    def test_0001_one_token_per_service(self):
        self.assertIsInstance(self.evaluate("ssh", self.token("ssh_auth.user1")), Authorization)
        self.assertIsInstance(self.evaluate("web", self.token("web_auth.user1")), Authorization)

    def test_0002_one_token_per_factor(self):
        first = self.token("vault_password.admin")
        second = self.token("vault_otp.admin")

        self.assertIsInstance(self.evaluate("vault", first), AuthenticationTarget)
        self.assertIsInstance(self.evaluate("vault", second), Authorization)


class TopLevelTokenTest(TokenTestCase):

    def test_0000_token_configured_only_at_the_top_level(self):
        token = self.token("top_level_token")

        self.assertEqual(token.identity, "backup")
        self.assertIsInstance(self.evaluate("ssh", token), Authorization)

    def test_0001_token_configured_in_several_places_is_one_token(self):
        token = self.token("stored_token")
        laptop = self.general.get_object_by_id("laptop", Node)

        for service in ("home", "backup_disk"):
            with self.subTest(service=service):
                stored = self._env.configuration.service.private_authorizations(
                    laptop.services[service].passive_service)
                self.assertEqual(len(stored), 1)
                self.assertIs(stored[0], token)
        # Registered with both of its providers.
        self.assertIsInstance(self.evaluate("ssh", token), Authorization)
        self.assertIsInstance(self.evaluate("web", token), Authorization)


class ConfigurationErrorTest(unittest.TestCase):

    def test_0000_token_for_a_provider_outside_access_schemes(self):
        # The provider is attached to a service, but no access scheme uses it, so it is never instantiated.
        unused = provider("unused_auth")
        token = AuthenticationTokenConfig(identity="user1", providers=[unused.ref], id="orphan_token")
        node = NodeConfig(
            active_services=[],
            passive_services=[PassiveServiceConfig(name="ssh", owner="root", version="8.9.0", local=False,
                                                   access_level=AccessLevel.LIMITED,
                                                   authentication_providers=[unused],
                                                   private_authorizations=[token])],
            shell="",
            traffic_processors=[],
            interfaces=[InterfaceConfig(IPAddress("192.168.0.2"), IPNetwork("192.168.0.0/24"))],
            id="server",
        )

        env = Environment.create()
        with self.assertRaisesRegex(ConfigurationError, "unused_auth"):
            env.configure(unused, token, node)
            env.control.init()


if __name__ == '__main__':
    unittest.main()
