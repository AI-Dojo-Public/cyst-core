"""
`GeneralConfiguration.get_object_id`: the inverse of `get_object_by_id`.

IDs are deliberately not part of the interfaces agents can reach (e.g., `Node`), because agents get hold of those
objects through actions. Behavioral models and applications using CYST get `EnvironmentConfiguration`, and through it
the ID of any object that has one.

Nodes and services share one set of IDs in a run. Only an ID given explicitly (or derived from an explicit name) can
clash; one derived from a name starting with "__" is numbered so that it is unique. A service configuration placed on
several nodes is a service on each of them, with its ID derived from its node.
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
from cyst.api.utils.counter import Counter
from cyst.api.environment.errors import ConfigurationError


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


class UniqueIdTest(unittest.TestCase):

    def setUp(self) -> None:
        self._env = Environment.create()

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def start(self, *extra) -> None:
        self._env.configure(*create_configuration(), *extra)
        self._env.control.init()

    @staticmethod
    def node(id: str, *services: ActiveServiceConfig) -> NodeConfig:
        return NodeConfig(active_services=list(services), passive_services=[], shell="", traffic_processors=[],
                          interfaces=[], id=id)

    @staticmethod
    def agent(name: str, id: str = "") -> ActiveServiceConfig:
        return ActiveServiceConfig(type="scripted_actor", name=name, owner="agent", access_level=AccessLevel.LIMITED,
                                   id=id)

    def test_0000_a_configured_id_used_twice_fails(self):
        with self.assertRaisesRegex(ConfigurationError, "'target'"):
            self.start(self.node("target"))

    def test_0001_kinds_share_the_ids(self):
        # A service can't have the ID of a node
        with self.assertRaisesRegex(ConfigurationError, "'router'"):
            self.start(self.node("uid_kinds", self.agent("agent", id="router")))

    def test_0002_a_name_used_twice_on_a_node_fails(self):
        with self.assertRaisesRegex(ConfigurationError, "'uid_names.agent'"):
            self.start(self.node("uid_names", self.agent("agent"), self.agent("agent")))

    def test_0003_numbered_names_get_unique_ids(self):
        # The counter is shared by the process, so the numbers depend on what ran before; the explicit ID takes the
        # number the counter would give next, and the derived ones skip it.
        taken = f"uid_numbered.agent_{Counter().get('uid_numbered.agent') + 1}"
        self.start(self.node("uid_numbered", self.agent("__agent"), self.agent("__agent"),
                             self.agent("explicit", id=taken)))

        node = self._env.configuration.general.get_object_by_id("uid_numbered", Node)
        ids = {self._env.configuration.general.get_object_id(
            self._env.configuration.general.get_object_by_id(f"uid_numbered.{name}", Service))
            for name in node.services if name.startswith("agent_")}
        self.assertEqual(len(ids), 2)
        self.assertNotIn(taken, ids)

    def test_0004_a_node_created_at_runtime_with_a_used_id_fails(self):
        self.start()

        with self.assertRaisesRegex(ConfigurationError, "'target'"):
            self._env.configuration.node.create_node("target")

    def test_0005_a_service_created_at_runtime_with_a_used_id_fails(self):
        self.start()
        node = self._env.configuration.general.get_object_by_id("target", Node)
        services = len(self._env.infrastructure.service_store.get_active_services())

        with self.assertRaisesRegex(ConfigurationError, "'attacker_node.attacker'"):
            self._env.configuration.service.create_active_service("scripted_actor", "agent", "agent", node,
                                                                  id="attacker_node.attacker")
        # Nothing was constructed
        self.assertEqual(len(self._env.infrastructure.service_store.get_active_services()), services)

    def test_0006_a_service_created_at_runtime_derives_its_id(self):
        self.start()
        node = self._env.configuration.general.get_object_by_id("target", Node)

        plain = self._env.configuration.service.create_active_service("scripted_actor", "agent", "probe", node)
        first = self._env.configuration.service.create_active_service("scripted_actor", "agent", "__probe", node)
        second = self._env.configuration.service.create_active_service("scripted_actor", "agent", "__probe", node)

        general = self._env.configuration.general
        self.assertEqual(general.get_object_id(plain), "target.probe")
        self.assertRegex(general.get_object_id(first), r"^target\.probe_\d+$")
        self.assertRegex(general.get_object_id(second), r"^target\.probe_\d+$")
        self.assertNotEqual(general.get_object_id(first), general.get_object_id(second))
        # An explicit name used twice still clashes
        with self.assertRaisesRegex(ConfigurationError, "'target.probe'"):
            self._env.configuration.service.create_active_service("scripted_actor", "agent", "probe", node)

    def test_0007_the_service_store_derives_ids_too(self):
        # The store is what every platform creates services through
        self.start()
        node = self._env.configuration.general.get_object_by_id("target", Node)
        store = self._env.infrastructure.service_store

        service = store.create_active_service("scripted_actor", "agent", "direct", node)

        self.assertIs(store.get_active_service("target.direct"), service)
        with self.assertRaisesRegex(ConfigurationError, "'target.direct'"):
            store.create_active_service("scripted_actor", "agent", "direct", node)

    def test_0008_a_shared_service_configuration_is_a_service_per_node(self):
        # One configuration placed on two nodes: a service on each, with its ID from its node
        agent = self.agent("shared_agent")
        web = PassiveServiceConfig(name="shared_web", owner="www", version="1.0.0", access_level=AccessLevel.LIMITED,
                                   local=False)
        first, second = self.node("uid_first", agent), self.node("uid_second", agent)
        first.passive_services.append(web)
        second.passive_services.append(web)
        self.start(first, second)

        general = self._env.configuration.general
        for kind, name in ((ActiveService, "shared_agent"), (PassiveService, "shared_web")):
            with self.subTest(name=name):
                one = general.get_object_by_id(f"uid_first.{name}", kind)
                other = general.get_object_by_id(f"uid_second.{name}", kind)
                self.assertIsNot(one, other)
        self.assertIsNot(general.get_object_by_id("uid_first", Node).services["shared_web"],
                         general.get_object_by_id("uid_second", Node).services["shared_web"])

    def test_0009_a_shared_service_configuration_with_an_id_fails(self):
        # An explicit ID can't be shared by the services
        agent = self.agent("shared_agent", id="the_agent")

        with self.assertRaisesRegex(ConfigurationError, "'the_agent'"):
            self.start(self.node("uid_first", agent), self.node("uid_second", agent))


if __name__ == '__main__':
    unittest.main()
