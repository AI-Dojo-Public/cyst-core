"""
meta:authenticate over the network: an actor sends the name of an identity and a proof for each factor of an access
scheme of a service, and gets an authorization back, or the reason it didn't.

- without an identity or proofs, nothing is authenticated,
- a wrong proof is refused; a right one gives an authorization for the identity,
- a multi-factor scheme takes all its proofs at once; with fewer, the exchange it would need isn't modelled yet,
- a domain account is verified by the domain's authority.

Skipped until the later steps of contexts, so that the behaviour isn't forgotten: the exchange of a multi-factor
scheme, one factor after another, and bearer contexts, artifacts issued by an authentication.
"""
import unittest

from cyst.api.configuration import *
from cyst.api.environment.control import EnvironmentState
from cyst.api.environment.environment import Environment
from cyst.api.environment.message import Status, StatusOrigin, StatusValue, StatusDetail
from cyst.api.host.service import Service
from cyst.api.logic.access import Authorization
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

my_custom_service = PassiveServiceConfig(
    name="my_custom_service",
    owner="custom",
    version="1.0.0",
    local=True,
    access_level=AccessLevel.LIMITED,
    authentication_providers=[local_password_auth("my_custom_service_auth_ref", id="my_custom_service_auth_id"),
                              local_otp_auth("my_custom_service_otp_ref", id="my_custom_service_otp_id")],
    access_schemes=[AccessSchemeConfig(authentication_providers=["my_custom_service_auth_ref",
                                                                 "my_custom_service_otp_ref"])]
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
target = NodeConfig(name="target_node", active_services=[], passive_services=[ssh_service, my_custom_service],
                    traffic_processors=[], trusts=[corp],
                    identities=[IdentityConfig("user1", credentials=[
                        CredentialConfig(["ssh_service_local_auth_ref", "my_custom_service_auth_ref"], content="pw1"),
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


class TestMetaAuth(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        cls._env = Environment.create().configure(corp, dc, target, router1, attacker1, *connections)
        cls._env.control.init()

        cls._actions = {}
        for prefix in ("meta", "cyst"):
            for action in cls._env.resources.action_store.get_prefixed(prefix):
                cls._actions[action.id] = action

        attacker_service = cls._env.configuration.general.get_object_by_id("attacker_node.scripted_attacker", Service)
        cls._attacker: ScriptedActorControl = cls._env.configuration.service.get_service_interface(
            attacker_service.active_service, ScriptedActorControl)

        cls._env.control.add_pause_on_response("attacker_node.scripted_attacker")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._env.control.cleanup(force=True)
        cls._env.control.commit()

    def authenticate(self, service: str, identity=None, proofs=None):
        action = self._actions["meta:authenticate"].copy()
        if identity is not None:
            action.parameters["identity"].value = identity
        if proofs is not None:
            action.parameters["proofs"].value = proofs

        self._attacker.execute_action("192.168.0.4", service, action)
        result, state, _ = self._env.control.run()
        self.assertEqual((True, EnvironmentState.PAUSED), (result, state), "Task run failed.")
        return self._attacker.get_last_response()

    def test_000_nothing_provided(self):
        message = self.authenticate("ssh")

        self.assertEqual(message.status, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                StatusDetail.AUTHENTICATION_NOT_PROVIDED))
        self.assertEqual(message.content, "No identity or proofs provided")

    def test_001_wrong_proof(self):
        message = self.authenticate("ssh", "user1", ["wrong"])

        self.assertEqual(message.status, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                StatusDetail.AUTHENTICATION_NOT_APPLICABLE))
        self.assertEqual(message.content, "Authentication failed")

    def test_002_good_proof_gets_an_authorization(self):
        message = self.authenticate("ssh", "user1", ["pw1"])

        self.assertEqual(message.status, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS))
        self.assertIsInstance(message.auth, Authorization)
        self.assertEqual(message.auth.identity.name, "user1")
        self.assertEqual(message.content, "Authorized")

    def test_003_all_factors_at_once(self):
        message = self.authenticate("my_custom_service", "user1", ["pw1", "123456"])

        self.assertEqual(message.status, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS))
        self.assertIsInstance(message.auth, Authorization)

    def test_004_fewer_proofs_than_factors(self):
        message = self.authenticate("my_custom_service", "user1", ["pw1"])

        self.assertEqual(message.status, Status(StatusOrigin.SERVICE, StatusValue.ERROR))

    def test_005_domain_account(self):
        message = self.authenticate("ssh", "alice", ["Winter2017"])

        self.assertEqual(message.status, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS))
        self.assertEqual(message.auth.identity.scope.name, "CORP")

    @unittest.skip("Needs contexts: the exchange of a multi-factor scheme keeps a pending context between factors.")
    def test_006_multi_factor_exchange(self):
        """
        Proofs given one factor after another. The first proof creates a pending context, bound to where the attempt
        happens, which lasts until the provider's timeout; the response is a challenge for the next factor:
        SERVICE|FAILURE|AUTHENTICATION_NEXT, naming what kind of proof is needed next and where (the next factor's
        authentication target). The next proof continues the pending context; after the last factor, the context is
        usable. A proof for a later factor alone, without the earlier ones, gives nothing (it used to give the
        authorization directly). An attempt not continued within the timeout is discarded.

        The test it replaces asserted, after the first factor of my_custom_service:

            self.assertEqual(message.status, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                    StatusDetail.AUTHENTICATION_NEXT))
            self.assertIsInstance(message.auth, AuthenticationTarget)
            self.assertEqual(message.auth.address, <the address of the next factor>)
            self.assertEqual(message.content, "Continue with next factor")
        """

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
        context = self._env.configuration.context.get_context(message.session)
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

    @unittest.skip("Needs bearer contexts: an authentication can issue an artifact, e.g., a cookie, in the response.")
    def test_008_authentication_issues_an_artifact(self):
        """
        Authenticating against a service whose authority gives bearer contexts, e.g., a web login, answers with an
        issued artifact (a cookie, a ticket), which the actor presents in later requests; those are performed under the
        context it references. A copied artifact works too (cookie theft); an artifact presented to another authority
        doesn't. The tests that preceded test_007 asserted a good token swapped for an Authorization in the response.
        """

if __name__ == '__main__':
    unittest.main()
