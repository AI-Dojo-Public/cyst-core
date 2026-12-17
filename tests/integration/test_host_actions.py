import unittest

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import AuthenticationProviderConfig, PassiveServiceConfig, AccessSchemeConfig, \
    IdentityConfig, CredentialConfig, NodeConfig, InterfaceConfig, \
    ActiveServiceConfig, RouterConfig, ConnectionConfig, FirewallConfig, FirewallChainConfig
from cyst.api.host.service import Service
from cyst.api.logic.access import AccessLevel, AuthenticationProviderType, CredentialType, CredentialSecurity, \
    AuthenticationProvider
from cyst.api.logic.privilege import Privileges
from cyst.api.environment.environment import Environment
from cyst.api.environment.control import EnvironmentState
from cyst.api.environment.configuration import ServiceParameter
from cyst.api.environment.message import StatusOrigin, StatusValue, Status
from cyst.api.network.firewall import FirewallPolicy, FirewallChainType
from cyst.api.network.node import Node, NodeDescription
from cyst.api.network.session import Session
from cyst.api.utils.duration import secs

from cyst_services.scripted_actor.main import ScriptedActorControl

local_password_auth = AuthenticationProviderConfig(
    provider_type=AuthenticationProviderType.LOCAL,
    credential_type=CredentialType.PASSWORD,
    credential_security=CredentialSecurity.SEALED,
    timeout=secs(30)
)

ssh_service = PassiveServiceConfig(
    name="openssh",
    owner="ssh",
    version="8.1.0",
    local=False,
    access_level=AccessLevel.ELEVATED,
    authentication_providers=[local_password_auth("openssh_local_auth", id="openssh_local_auth_id")],
    access_schemes=[AccessSchemeConfig(authentication_providers=["openssh_local_auth"])],
    parameters=[
        (ServiceParameter.ENABLE_SESSION, True)
    ]
)

target1 = NodeConfig(name="target1", active_services=[], passive_services=[ssh_service],
                     identities=[IdentityConfig("root", privileges=Privileges(AccessLevel.ELEVATED),
                                                credentials=[CredentialConfig(["openssh_local_auth"], content="toor")])],
                     traffic_processors=[],
                     shell="bash", interfaces=[InterfaceConfig(IPAddress("192.168.0.3"), IPNetwork("192.168.0.1/24"))])

attacker1 = NodeConfig(
    active_services=[
        ActiveServiceConfig(
            type="scripted_actor",
            name="scripted_attacker",
            owner="attacker",
            access_level=AccessLevel.LIMITED,
        )
    ],
    passive_services=[],
    traffic_processors=[],
    interfaces=[
        InterfaceConfig(IPAddress("192.168.0.5"), IPNetwork("192.168.0.1/24"))
    ],
    shell="",
    name="attacker_node"
)

router1 = RouterConfig(
    interfaces=[
        InterfaceConfig(IPAddress("192.168.0.1"), IPNetwork("192.168.0.1/24"), index=0),
        InterfaceConfig(IPAddress("192.168.0.1"), IPNetwork("192.168.0.1/24"), index=1)
    ],
    traffic_processors=[
        FirewallConfig(
            default_policy=FirewallPolicy.DENY,
            chains=[
                FirewallChainConfig(
                    type=FirewallChainType.FORWARD,
                    policy=FirewallPolicy.ALLOW,
                    rules=[]
                )
            ]
        )
    ],
)

connections = [
    ConnectionConfig(attacker1, 0, router1, 0),
    ConnectionConfig(target1, 0, router1, 1),
]


class HostActionTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        cls._env: Environment = Environment.create().configure(target1, attacker1, router1, *connections)
        cls._env.control.init()

        cls._actions = {action.id: action for action in cls._env.resources.action_store.get_prefixed("cyst")}

        cls._env.control.add_pause_on_response("attacker_node.scripted_attacker")

        cls._target = cls._env.configuration.general.get_object_by_id("target1", Node)
        attacker_service = cls._env.configuration.general.get_object_by_id("attacker_node.scripted_attacker", Service)
        cls._attacker: ScriptedActorControl = cls._env.configuration.service.get_service_interface(
            attacker_service.active_service, ScriptedActorControl)


    @classmethod
    def tearDownClass(cls) -> None:
        cls._env.control.cleanup(force=True)
        cls._env.control.commit()

    def test_0000_inspect_node(self) -> None:

        # Local inspection
        self._attacker.execute_action("127.0.0.1", "", self._actions["cyst:host:inspect"])

        result, state, _ = self._env.control.run()
        message = self._attacker.get_last_response()

        self.assertEqual((result, state), (True, EnvironmentState.PAUSED), "Task ran and was successfully paused.")
        self.assertEqual(message.status, Status(StatusOrigin.NODE, StatusValue.SUCCESS), "Action was successful")
        self.assertTrue(message.content and isinstance(message.content, NodeDescription),
                        "Received a node description back")

        # Remote inspection
        # Connect the attacker to the target: an SSH login, whose session carries root's context
        action = self._actions["cyst:network:create_session"]
        action.parameters["identity"].value = "root"
        action.parameters["proofs"].value = ["toor"]
        target = self._target.interfaces[0].ip

        self._attacker.execute_action(str(target), "openssh", action)

        result, state, _ = self._env.control.run()
        message = self._attacker.get_last_response()

        self.assertEqual((result, state), (True, EnvironmentState.PAUSED), "Task ran and was successfully paused.")
        self.assertEqual(message.status, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS), "Action was successful")
        self.assertTrue(message.session and isinstance(message.session, Session), "Received a session back")

        session = message.session
        action = self._actions["cyst:host:inspect"]

        self._attacker.execute_action(str(target), "", action, session=session)

        result, state, _ = self._env.control.run()
        message = self._attacker.get_last_response()

        self.assertEqual((result, state), (True, EnvironmentState.PAUSED), "Task ran and was successfully paused.")
        self.assertEqual(message.status, Status(StatusOrigin.NODE, StatusValue.SUCCESS), "Action was successful")
        self.assertTrue(message.content and isinstance(message.content, NodeDescription),
                        "Received a node description back")

        node: NodeDescription = message.content
        self.assertEqual(IPAddress("192.168.0.3"), node.interfaces[0].ip, "Got correct IP address back")
