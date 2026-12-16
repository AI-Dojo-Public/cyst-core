"""
Logins over the network: an actor sends the name of an identity and a proof for each factor of an access
scheme of a service, and gets a token or a session back, or the reason it didn't.

- without an identity or proofs, nothing is authenticated,
- a wrong proof is refused; a right one gives what the scheme issues: a token, through cyst:identity:authenticate, or a
  session with the identity's context at its end, through cyst:network:create_session,
- a multi-factor scheme takes all its proofs at once, or one after another: with fewer, the login is pending, answered
  with a challenge for the next factor and continued with a pending token,
- a domain account is verified by the domain's authority.
"""
import unittest

from cyst.api.configuration import *
from cyst.api.environment.control import EnvironmentState
from cyst.api.environment.environment import Environment
from cyst.api.environment.message import Status, StatusOrigin, StatusValue, StatusDetail
from cyst.api.host.service import Service
from cyst.api.logic.access import AuthenticationTarget
from cyst.api.logic.context import ContextKind
from cyst.api.logic.identity import ScopeType
from cyst.api.utils.duration import secs
from cyst_services.scripted_actor.main import ScriptedActorControl


"""Environment configuration"""
local_password_auth = AuthenticationProviderConfig(
    provider_type=AuthenticationProviderType.LOCAL,
    credential_type=CredentialType.PASSWORD,
    credential_security=CredentialSecurity.SEALED,
    timeout=secs(30)
)

local_otp_auth = AuthenticationProviderConfig(
    provider_type=AuthenticationProviderType.LOCAL,
    credential_type=CredentialType.PASSWORD,
    credential_security=CredentialSecurity.SEALED,
    timeout=secs(30)
)

kdc_auth = AuthenticationProviderConfig(
    provider_type=AuthenticationProviderType.REMOTE,
    credential_type=CredentialType.PASSWORD,
    credential_security=CredentialSecurity.SEALED,
    ip=IPAddress("192.168.0.2"),
    timeout=secs(60)
)

corp = ScopeConfig(type=ScopeType.DOMAIN, name="CORP", authorities=[kdc_auth],
                   identities=[IdentityConfig("alice",
                                              credentials=[CredentialConfig([kdc_auth], content="Winter2017")])])

ssh_service = PassiveServiceConfig(
    name="ssh",
    owner="ssh",
    version="5.1.4",
    local=False,
    access_level=AccessLevel.LIMITED,
    authentication_providers=[local_password_auth(ref="ssh_service_local_auth_ref", id="ssh_service_local_auth_id")],
    access_schemes=[AccessSchemeConfig(authentication_providers=["ssh_service_local_auth_ref"]),
                    AccessSchemeConfig(authentication_providers=[kdc_auth])]
)

# A web application whose logins issue session cookies: its own users' passwords, or a domain account (a Kerberos ticket
# in reality, a session cookie here)
webapp = PassiveServiceConfig(
    name="webapp",
    owner="www",
    version="1.0.0",
    local=False,
    access_level=AccessLevel.LIMITED,
    authentication_providers=[local_password_auth(ref="webapp_auth_ref", id="webapp_auth_id")],
    access_schemes=[AccessSchemeConfig(authentication_providers=["webapp_auth_ref"], issues=ContextKind.TOKEN),
                    AccessSchemeConfig(authentication_providers=[kdc_auth], issues=ContextKind.TOKEN)]
)

my_custom_service = PassiveServiceConfig(
    name="my_custom_service",
    owner="custom",
    version="1.0.0",
    local=True,
    access_level=AccessLevel.LIMITED,
    authentication_providers=[local_password_auth("my_custom_service_auth_ref", id="my_custom_service_auth_id"),
                              local_otp_auth("my_custom_service_otp_ref", id="my_custom_service_otp_id")],
    access_schemes=[AccessSchemeConfig(authentication_providers=["my_custom_service_auth_ref",
                                                                 "my_custom_service_otp_ref"],
                                       issues=ContextKind.TOKEN)]
)

kdc_service = PassiveServiceConfig(
    name="kdc",
    owner="kdc",
    version="3.3.3",
    local=False,
    access_level=AccessLevel.LIMITED,
    authentication_providers=[kdc_auth]
)

dc = NodeConfig(name="dc_node", active_services=[], passive_services=[kdc_service], shell="bash",
                traffic_processors=[],
                interfaces=[InterfaceConfig(IPAddress("192.168.0.2"), IPNetwork("192.168.0.1/24"))])
target = NodeConfig(name="target_node", active_services=[], passive_services=[ssh_service, webapp, my_custom_service],
                    traffic_processors=[], trusts=[corp],
                    identities=[IdentityConfig("user1", credentials=[
                        CredentialConfig(["ssh_service_local_auth_ref", "webapp_auth_ref", "my_custom_service_auth_ref"],
                                         content="pw1"),
                        CredentialConfig(["my_custom_service_otp_ref"], content="123456")])],
                    shell="bash", interfaces=[InterfaceConfig(IPAddress("192.168.0.4"), IPNetwork("192.168.0.1/24"))])

router1 = RouterConfig(
    interfaces=[
        InterfaceConfig(IPAddress("192.168.0.1"), IPNetwork("192.168.0.1/24"), index=0),
        InterfaceConfig(IPAddress("192.168.0.1"), IPNetwork("192.168.0.1/24"), index=1),
        InterfaceConfig(IPAddress("192.168.0.1"), IPNetwork("192.168.0.1/24"), index=2)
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
    name="router1"
)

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

connections = [
    ConnectionConfig(attacker1, 0, router1, 0),
    ConnectionConfig(target, 0, router1, 1),
    ConnectionConfig(dc, 0, router1, 2)
]


class AuthenticationTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        cls._env = Environment.create().configure(corp, dc, target, router1, attacker1, *connections)
        cls._env.control.init()

        cls._actions = {action.id: action for action in cls._env.resources.action_store.get_prefixed("cyst")}

        attacker_service = cls._env.configuration.general.get_object_by_id("attacker_node.scripted_attacker", Service)
        cls._attacker: ScriptedActorControl = cls._env.configuration.service.get_service_interface(
            attacker_service.active_service, ScriptedActorControl)

        cls._env.control.add_pause_on_response("attacker_node.scripted_attacker")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._env.control.cleanup(force=True)
        cls._env.control.commit()

    def authenticate(self, service: str, identity=None, proofs=None, tokens=None):
        action = self._actions["cyst:identity:authenticate"].copy()
        if identity is not None:
            action.parameters["identity"].value = identity
        if proofs is not None:
            action.parameters["proofs"].value = proofs

        self._attacker.execute_action("192.168.0.4", service, action, presented_tokens=tokens)
        result, state, _ = self._env.control.run()
        self.assertEqual((True, EnvironmentState.PAUSED), (result, state), "Task run failed.")
        return self._attacker.get_last_response()

    def test_000_nothing_provided(self):
        message = self.authenticate("webapp")

        self.assertEqual(message.status, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                StatusDetail.AUTHENTICATION_NOT_PROVIDED))
        self.assertEqual(message.content, "No identity or proofs provided")

    def test_001_wrong_proof(self):
        message = self.authenticate("webapp", "user1", ["wrong"])

        self.assertEqual(message.status, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                StatusDetail.AUTHENTICATION_NOT_APPLICABLE))
        self.assertEqual(message.content, "Authentication failed")

    def test_002_good_proof_gets_a_token(self):
        message = self.authenticate("webapp", "user1", ["pw1"])

        self.assertEqual(message.status, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS))
        self.assertEqual(len(message.issued_tokens), 1)
        self.assertEqual(message.content, "Authorized")

    def test_003_all_factors_at_once(self):
        message = self.authenticate("my_custom_service", "user1", ["pw1", "123456"])

        self.assertEqual(message.status, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS))
        self.assertEqual(len(message.issued_tokens), 1)

    def test_004_fewer_proofs_than_factors(self):
        # The start of an exchange: a challenge for the next factor, and a pending token to continue with
        message = self.authenticate("my_custom_service", "user1", ["pw1"])

        self.assertEqual(message.status, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                StatusDetail.AUTHENTICATION_NEXT))
        self.assertIsInstance(message.content, AuthenticationTarget)
        self.assertEqual(len(message.issued_tokens), 1)

    def test_005_domain_account(self):
        message = self.authenticate("webapp", "alice", ["Winter2017"])

        self.assertEqual(message.status, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS))
        self.assertEqual(len(message.issued_tokens), 1)

    def test_006_multi_factor_exchange(self):
        """
        Proofs given one factor after another. The first proof creates a pending context, which lasts until the next
        factor's provider's timeout; the response is a challenge for the next factor (AUTHENTICATION_NEXT, with the
        next factor's authentication target) and a pending token. The next proof, carried with the pending token,
        continues it; after the last factor, the login is complete and its token issued. A wrong next proof ends it.
        """
        started = self.authenticate("my_custom_service", "user1", ["pw1"])
        completed = self.authenticate("my_custom_service", proofs=["123456"], tokens=started.issued_tokens)

        self.assertEqual(completed.status, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS))
        self.assertEqual(len(completed.issued_tokens), 1)

        started = self.authenticate("my_custom_service", "user1", ["pw1"])
        failed = self.authenticate("my_custom_service", proofs=["654321"], tokens=started.issued_tokens)

        self.assertEqual(failed.status, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                               StatusDetail.AUTHENTICATION_NOT_APPLICABLE))
        # An ended login can't be continued
        again = self.authenticate("my_custom_service", proofs=["123456"], tokens=started.issued_tokens)
        self.assertNotEqual(again.status.value, StatusValue.SUCCESS)

    def test_007_authentication_within_a_request(self):
        """
        A request carrying proofs is authenticated first, and its action then runs under the established context: a
        cyst:network:create_session to ssh with the identity and a password is a login, whose session has the
        identity's context at its end. Wrong proofs refuse the request with
        SERVICE|FAILURE|AUTHENTICATION_NOT_APPLICABLE, and give no session. (A multi-factor scheme with proofs missing
        answers with the challenge of test_006; a bearer context, an issued artifact, is test_008.)
        """
        action = self._actions["cyst:network:create_session"].copy()
        action.parameters["identity"].value = "user1"
        action.parameters["proofs"].value = ["pw1"]
        self._attacker.execute_action("192.168.0.4", "ssh", action)
        self._env.control.run()
        message = self._attacker.get_last_response()

        self.assertEqual(message.status, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS))
        [context] = self._env.configuration.context.get_contexts(message.session)
        self.assertEqual(context.identity.name, "user1")

        action = self._actions["cyst:network:create_session"].copy()
        action.parameters["identity"].value = "user1"
        action.parameters["proofs"].value = ["wrong"]
        self._attacker.execute_action("192.168.0.4", "ssh", action)
        self._env.control.run()
        message = self._attacker.get_last_response()

        self.assertEqual(message.status, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                StatusDetail.AUTHENTICATION_NOT_APPLICABLE))
        self.assertIsNone(message.session)

    def test_008_authentication_issues_a_token(self):
        """
        Authenticating against a service whose scheme issues tokens, e.g., a web login, answers with an issued token,
        which the actor presents in later requests; those are performed under the context it references too, at the
        services whose token schemes end with the provider that verified it (test_contexts.TokenTest covers that, the
        copy, and the logout). Each login issues another token, and the response doesn't send back what the request
        carried.
        """
        first = self.authenticate("webapp", "user1", ["pw1"]).issued_tokens
        second = self.authenticate("webapp", "user1", ["pw1"]).issued_tokens

        self.assertEqual(len(first), 1)
        self.assertNotEqual(first, second)

if __name__ == '__main__':
    unittest.main()
