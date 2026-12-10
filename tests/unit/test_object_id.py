"""
`GeneralConfiguration.get_object_id`: the inverse of `get_object_by_id`.

IDs are deliberately not part of the interfaces agents can reach (e.g., `Node`), because agents get hold of those
objects through actions. Behavioral models and applications using CYST get `EnvironmentConfiguration`, and through it
the ID of any object that has one.
"""
import unittest

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, RouterConfig, PassiveServiceConfig, ActiveServiceConfig, \
    InterfaceConfig, ConnectionConfig, AccessLevel, AuthenticationProviderConfig, AuthenticationTokenConfig, \
    AuthenticationProviderType, AuthenticationTokenType, AuthenticationTokenSecurity, AccessSchemeConfig, \
    AuthorizationDomainConfig, AuthorizationDomainType, AuthorizationConfig
from cyst.api.environment.environment import Environment
from cyst.api.host.service import Service, ActiveService, PassiveService
from cyst.api.logic.access import AuthenticationToken
from cyst.api.network.node import Node


def create_configuration():
    provider = AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL,
                                            token_type=AuthenticationTokenType.PASSWORD,
                                            token_security=AuthenticationTokenSecurity.OPEN, id="local_auth")
    token = AuthenticationTokenConfig(identity="user", providers=[provider.ref], id="user_token")

    target = NodeConfig(
        active_services=[],
        passive_services=[
            PassiveServiceConfig(name="lighttpd", owner="www", version="1.4.62", access_level=AccessLevel.LIMITED,
                                 local=False, authentication_providers=[provider],
                                 access_schemes=[AccessSchemeConfig(
                                     authentication_providers=[provider],
                                     authorization_domain=AuthorizationDomainConfig(
                                         type=AuthorizationDomainType.LOCAL,
                                         authorizations=[AuthorizationConfig("user", AccessLevel.LIMITED)]))]),
            PassiveServiceConfig(name="home", owner="user", version="1.0.0", access_level=AccessLevel.LIMITED,
                                 local=True, private_authorizations=[token]),
        ],
        shell="",
        traffic_processors=[],
        interfaces=[InterfaceConfig(IPAddress("192.168.0.2"), IPNetwork("192.168.0.0/24"))],
        id="target",
    )
    attacker = NodeConfig(
        active_services=[ActiveServiceConfig(type="scripted_actor", name="attacker", owner="attacker",
                                             access_level=AccessLevel.LIMITED)],
        passive_services=[],
        shell="",
        traffic_processors=[],
        interfaces=[InterfaceConfig(IPAddress("192.168.0.3"), IPNetwork("192.168.0.0/24"))],
        id="attacker_node",
    )
    router = RouterConfig(
        interfaces=[InterfaceConfig(IPAddress("192.168.0.1"), IPNetwork("192.168.0.0/24"), index=0),
                    InterfaceConfig(IPAddress("192.168.0.1"), IPNetwork("192.168.0.0/24"), index=1)],
        traffic_processors=[],
        id="router",
    )
    return [provider, token, target, attacker, router,
            ConnectionConfig(target, 0, router, 0), ConnectionConfig(attacker, 0, router, 1)]


class ObjectIdTest(unittest.TestCase):

    def setUp(self) -> None:
        self._env = Environment.create()
        self._env.configure(*create_configuration())
        self._env.control.init()
        self.general = self._env.configuration.general

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def test_0000_node(self):
        node = self.general.get_object_by_id("target", Node)

        self.assertEqual(self.general.get_object_id(node), "target")

    def test_0001_router(self):
        router = self.general.get_object_by_id("router", Node)

        self.assertEqual(self.general.get_object_id(router), "router")

    def test_0002_passive_service_under_all_its_faces(self):
        # A passive service is reachable as a Service, as a PassiveService, and through the node it runs on.
        as_service = self.general.get_object_by_id("target.lighttpd", Service)
        as_passive = self.general.get_object_by_id("target.lighttpd", PassiveService)
        from_node = self.general.get_object_by_id("target", Node).services["lighttpd"]

        for obj in (as_service, as_passive, from_node):
            self.assertEqual(self.general.get_object_id(obj), "target.lighttpd")

    def test_0003_active_service(self):
        # Through the Service wrapper. The ActiveService itself is the service's implementation, which has no ID, so
        # that agents don't see it (see test_0009).
        service = self.general.get_object_by_id("attacker_node.attacker", Service)

        self.assertEqual(self.general.get_object_id(service), "attacker_node.attacker")

    def test_0004_configured_token(self):
        token = self.general.get_object_by_id("user_token", AuthenticationToken)

        self.assertEqual(self.general.get_object_id(token), "user_token")

    def test_0005_objects_created_at_runtime(self):
        node = self._env.configuration.node.create_node("runtime_node")
        service = self._env.configuration.service.create_passive_service("minio", owner="minio", version="1.0.0")

        self.assertEqual(self.general.get_object_id(node), "runtime_node")
        # Without an explicit ID, the service gets a generated one, which works both ways.
        service_id = self.general.get_object_id(service)
        self.assertIs(self.general.get_object_by_id(service_id, Service), service)

    def test_0006_tokens_created_at_runtime(self):
        access = self._env.configuration.access
        named = access.create_authentication_token(AuthenticationTokenType.PASSWORD, AuthenticationTokenSecurity.OPEN,
                                                   "user", True, id="named_token")
        generated = access.create_authentication_token(AuthenticationTokenType.PASSWORD,
                                                       AuthenticationTokenSecurity.OPEN, "user", True)

        self.assertEqual(self.general.get_object_id(named), "named_token")
        self.assertIs(self.general.get_object_by_id(self.general.get_object_id(generated), AuthenticationToken),
                      generated)

    def test_0007_tokens_created_by_granting_access(self):
        # Tokens created by the providers of an access scheme are registered like all others.
        service = self.general.get_object_by_id("target.lighttpd", Service)
        tokens = self._env.configuration.access.create_service_access(service, "new_user", AccessLevel.LIMITED)

        self.assertTrue(tokens)
        for token in tokens:
            self.assertIs(self.general.get_object_by_id(self.general.get_object_id(token), AuthenticationToken), token)

    def test_0008_round_trip(self):
        for id, object_type in (("target", Node), ("target.lighttpd", Service), ("attacker_node.attacker", Service),
                                ("user_token", AuthenticationToken)):
            with self.subTest(id=id):
                obj = self.general.get_object_by_id(id, object_type)
                self.assertIs(self.general.get_object_by_id(self.general.get_object_id(obj), object_type), obj)

    def test_0009_objects_without_an_id_fail(self):
        active = self.general.get_object_by_id("attacker_node.attacker", ActiveService)

        for obj in (object(), active):
            with self.subTest(obj=type(obj).__name__):
                with self.assertRaises(ValueError):
                    self.general.get_object_id(obj)


if __name__ == '__main__':
    unittest.main()
