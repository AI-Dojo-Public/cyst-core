"""
References in the configuration.

- a configuration item refers to another by the object itself, or by its `ref`; `id` is for the runtime, never a
  reference,
- only fields typed as references (`Union[XConfig, str]`, or a list of them) are resolved. Any other string, an `id`,
  a `name`, an identity, stays what it is, even if it equals some item's `ref`,
- a string in a reference field that is no item's `ref` fails the configuration, with the item, the field and the
  value; if it is some item's `id`, the error says that references go by `ref`,
- a list of references keeps every element, in order,
- the providers of a credential are references like any other.
"""
import unittest
from typing import List

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, PassiveServiceConfig, InterfaceConfig, AccessLevel, \
    AuthenticationProviderConfig, CredentialConfig, AccessSchemeConfig, AuthenticationProviderType, CredentialType, \
    CredentialSecurity, IdentityConfig
from cyst.api.environment.environment import Environment
from cyst.api.host.service import Service
from cyst.api.logic.access import Authorization
from cyst.api.network.node import Node
from cyst.api.environment.errors import ConfigurationError


def provider(id: str) -> AuthenticationProviderConfig:
    return AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL,
                                        credential_type=CredentialType.PASSWORD,
                                        credential_security=CredentialSecurity.OPEN, id=id)


def server(providers: List[AuthenticationProviderConfig], scheme_providers: List, owner: str = "root",
           id: str = "server", ref: str = "", credential_providers: List = None) -> NodeConfig:
    """A server with one service, ssh, whose access scheme refers to its providers as given. user1 has a credential,
    "secret", for the credential providers, the providers of the service unless given."""
    user1 = IdentityConfig("user1", credentials=[CredentialConfig(
        providers=credential_providers if credential_providers is not None else list(providers), content="secret")])
    node = NodeConfig(
        identities=[user1],
        active_services=[],
        passive_services=[PassiveServiceConfig(
            name="ssh", owner=owner, version="8.9.0", local=False, access_level=AccessLevel.LIMITED,
            authentication_providers=providers,
            access_schemes=[AccessSchemeConfig(authentication_providers=scheme_providers)],
            id=f"{id}.ssh")],
        shell="",
        traffic_processors=[],
        interfaces=[InterfaceConfig(IPAddress("192.168.0.2"), IPNetwork("192.168.0.0/24"))],
        id=id,
    )
    if ref:
        node.ref = ref
    return node


class ReferenceTestCase(unittest.TestCase):

    def setUp(self) -> None:
        self._env = None

    def tearDown(self) -> None:
        if self._env:
            self._env.control.cleanup(force=True)
            self._env.control.commit()

    def start(self, *items) -> Environment:
        self._env = Environment.create()
        self._env.configure(*items)
        self._env.control.init()
        return self._env

    def fails(self, *items) -> str:
        """Configures the items, expecting a failure. Returns its message."""
        env = Environment.create()
        with self.assertRaises(ConfigurationError) as context:
            env.configure(*items)
            env.control.init()
        return str(context.exception)

    def authorizes(self) -> bool:
        general = self._env.configuration.general
        node = general.get_object_by_id("server", Node)
        result = self._env.configuration.access.authenticate(general.get_object_by_id("server.ssh", Service), node,
                                                             "user1", ["secret"])
        return isinstance(result, Authorization)


# ----------------------------------------------------------------------------------------------------------------------
# By object or by ref
# ----------------------------------------------------------------------------------------------------------------------
class ReferenceTest(ReferenceTestCase):

    def test_0000_by_object(self):
        ssh_auth = provider("ssh_auth")
        self.start(ssh_auth, server([ssh_auth], [ssh_auth]))

        self.assertTrue(self.authorizes())

    def test_0001_by_ref(self):
        ssh_auth = provider("ssh_auth")
        self.start(ssh_auth, server([ssh_auth], [ssh_auth.ref]))

        self.assertTrue(self.authorizes())

    def test_0002_a_list_keeps_every_element_in_order(self):
        password, otp = provider("password"), provider("otp")
        self.start(password, otp, server([password, otp], [password.ref, otp], credential_providers=[password]))

        [node] = [item for item in self._env.configuration.general.get_configuration()
                  if isinstance(item, NodeConfig)]
        [scheme] = node.passive_services[0].access_schemes
        self.assertEqual([p.id for p in scheme.authentication_providers], ["password", "otp"])


# ----------------------------------------------------------------------------------------------------------------------
# Not a reference
# ----------------------------------------------------------------------------------------------------------------------
class NotAReferenceTest(ReferenceTestCase):

    def test_0000_by_id_fails(self):
        # The docstring example used to do this. Nothing failed, the scheme just authorized nobody.
        ssh_auth = provider("ssh_auth")

        message = self.fails(ssh_auth, server([ssh_auth], ["ssh_auth"]))
        self.assertIn("authentication_providers", message)
        self.assertIn("'ssh_auth'", message)
        self.assertIn("ref", message)
        self.assertIn("id", message)

    def test_0001_an_unknown_ref_fails(self):
        ssh_auth = provider("ssh_auth")

        message = self.fails(ssh_auth, server([ssh_auth], ["no-such-ref"]))
        self.assertIn("authentication_providers", message)
        self.assertIn("'no-such-ref'", message)

    def test_0002_one_unknown_ref_in_a_list_fails(self):
        password, otp = provider("password"), provider("otp")

        message = self.fails(password, otp, server([password, otp], [password, "no-such-ref"]))
        self.assertIn("'no-such-ref'", message)

    def test_0003_an_id_equal_to_the_ref_is_not_a_reference(self):
        # Used to recurse forever: the id was resolved as a reference to the item itself.
        ssh_auth = provider("ssh_auth")
        self.start(ssh_auth, server([ssh_auth], [ssh_auth], ref="server"))

        self.assertEqual(self._env.configuration.general.get_object_id(
            self._env.configuration.general.get_object_by_id("server", Node)), "server")

    def test_0004_other_strings_stay_strings(self):
        # The owner happens to equal the ref of the provider; it's still a name.
        ssh_auth = provider("ssh_auth")
        self.start(ssh_auth, server([ssh_auth], [ssh_auth], owner=ssh_auth.ref))

        service = self._env.configuration.general.get_object_by_id("server.ssh", Service)
        self.assertEqual(service.owner.name, ssh_auth.ref)


# ----------------------------------------------------------------------------------------------------------------------
# Credentials
# ----------------------------------------------------------------------------------------------------------------------
class CredentialProvidersTest(ReferenceTestCase):

    def test_0000_by_ref(self):
        ssh_auth = provider("ssh_auth")
        self.start(ssh_auth, server([ssh_auth], [ssh_auth], credential_providers=[ssh_auth.ref]))

        self.assertTrue(self.authorizes())

    def test_0001_by_id_fails(self):
        ssh_auth = provider("ssh_auth")

        message = self.fails(ssh_auth, server([ssh_auth], [ssh_auth], credential_providers=["ssh_auth"]))
        self.assertIn("providers", message)
        self.assertIn("'ssh_auth'", message)


if __name__ == '__main__':
    unittest.main()
