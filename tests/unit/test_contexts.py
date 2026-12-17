"""
Contexts: under which identity something acts.

- every service has its own context, the identity it runs as: its owner, with the owner's privileges in the node's
  scope, capped by the service's access level; an owner created from a name holds the access level of the services
  naming it, the highest,
- a request is performed under the context bound at the end of the session it came through, if the session ends
  where it is performed; otherwise, under the own context of its sender if the sender is on the same node; otherwise
  it is anonymous: a remote request presents nothing that carries an identity,
- an exploit taking a service over binds the service's own context at the end of the new session (inherit); a session
  created with the name of an identity and proofs is a login, binding that identity's context at its end
  (establish); a session created with neither binds nothing,
- a login through a scheme issuing tokens answers with a token; requests carrying it are performed under its context
  too, at the services whose token schemes end with the provider that verified it, and nowhere else; a copy works as
  well as the original; an ended token context is revoked,
- privileges are fixed when a context is established; a context ends with its session, or when ended; the own
  context of a service can't be ended.
"""
import unittest
from typing import Any, List, Tuple

from netaddr import IPNetwork, IPAddress

from cyst.api.configuration import NodeConfig, PassiveServiceConfig, AccessLevel, ExploitConfig, \
    VulnerableServiceConfig, ActiveServiceConfig, RouterConfig, InterfaceConfig, ConnectionConfig, FirewallConfig, \
    FirewallChainConfig, IdentityConfig, CredentialConfig, AccessSchemeConfig, AuthenticationProviderConfig, \
    AuthenticationProviderType, CredentialType, CredentialSecurity, ServiceParameter, IdentityGrantConfig, GroupConfig
from cyst.api.logic.identity import GrantProof, IdentityGrant
from cyst.api.environment.configuration import EnvironmentConfiguration
from cyst.api.environment.control import EnvironmentState
from cyst.api.environment.environment import Environment
from cyst.api.environment.message import Request, Response, Status, StatusOrigin, StatusValue, StatusDetail, Message
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.platform_specification import PlatformType, PlatformSpecification
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import Service
from cyst.api.logic.access import AccessLevel as Level
from cyst.api.logic.action import ActionDescription, ActionType, Action
from cyst.api.logic.behavioral_model import BehavioralModel
from cyst.api.logic.context import ContextKind, ContextState
from cyst.api.logic.exploit import ExploitLocality, ExploitCategory
from cyst.api.logic.privilege import Privileges

from cyst.platform.logic.context import ContextImpl
from cyst.platform.logic.identity import IdentityImpl, ScopeImpl
from cyst.api.network.firewall import FirewallPolicy, FirewallChainType
from cyst.api.network.node import Node
from cyst.api.utils.duration import Duration, msecs

from cyst_services.scripted_actor.main import ScriptedActorControl


class WhoAmIModel(BehavioralModel):
    """Answers with the identity the request is performed under, as `whoami` would."""

    def __init__(self, configuration: EnvironmentConfiguration, resources: EnvironmentResources,
                 messaging: EnvironmentMessaging) -> None:
        self._configuration = configuration
        self._messaging = messaging
        resources.action_store.add(ActionDescription(
            id="ctx:whoami", type=ActionType.DIRECT,
            platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"),
                      PlatformSpecification(PlatformType.REAL_TIME, "CYST")],
            description="The identity a request is performed under", parameters=[]))
        resources.action_store.add(ActionDescription(
            id="ctx:logout", type=ActionType.DIRECT,
            platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"),
                      PlatformSpecification(PlatformType.REAL_TIME, "CYST")],
            description="Ends the contexts of the tokens the request carries", parameters=[]))

    async def action_flow(self, message: Request) -> Tuple[Duration, Response]:
        raise RuntimeError("No composite actions")

    async def action_effect(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        # What the request is performed under, and the contexts of the tokens it carries
        contexts = self._configuration.context.get_contexts(message)
        if message.action.id == "ctx:logout":
            for context in contexts:
                if context.kind == ContextKind.TOKEN:
                    self._configuration.context.end(context)
        # Only an active context can be acted under; a pending login can't
        performer = next((c for c in contexts if c.kind != ContextKind.TOKEN and c.state == ContextState.ACTIVE), None)
        content = {"as": (performer.identity.name, performer.privileges.level) if performer else None,
                   "tokens": [c.identity.name for c in contexts
                              if c.kind == ContextKind.TOKEN and c.state == ContextState.ACTIVE]}
        return msecs(1), self._messaging.create_response(message, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS),
                                                         content, session=message.session)

    async def action_components(self, message: Message) -> List[Action]:
        return []


ssh_password = AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL,
                                            credential_type=CredentialType.PASSWORD,
                                            credential_security=CredentialSecurity.SEALED)
web_password = AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL,
                                            credential_type=CredentialType.PASSWORD,
                                            credential_security=CredentialSecurity.SEALED)
otp = AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL,
                                   credential_type=CredentialType.DEVICE,
                                   credential_security=CredentialSecurity.SEALED)
shop_password = AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL,
                                             credential_type=CredentialType.PASSWORD,
                                             credential_security=CredentialSecurity.SEALED)

root = IdentityConfig("root", privileges=Privileges(Level.ELEVATED),
                      credentials=[CredentialConfig([ssh_password], content="toor")])
user1 = IdentityConfig("user1", credentials=[CredentialConfig([ssh_password], content="pw1"),
                                             CredentialConfig([otp], content="424242"),
                                             CredentialConfig([web_password, shop_password], content="web1")])
svc = IdentityConfig("svc")

target = NodeConfig(
    identities=[root, user1, IdentityConfig("user2", credentials=[CredentialConfig([ssh_password], content="pw2")]),
                svc],
    # sudoers: user1 may become root with its own password, and the service account with nothing
    grants=[IdentityGrantConfig(user1, root, GrantProof.SUBJECT), IdentityGrantConfig(user1, svc, GrantProof.NONE)],
    active_services=[],
    passive_services=[
        PassiveServiceConfig(name="ssh", owner="root", version="8.9.0", access_level=Level.ELEVATED, local=False,
                             access_schemes=[AccessSchemeConfig(authentication_providers=[ssh_password])],
                             parameters=[(ServiceParameter.ENABLE_SESSION, True)]),
        # A bastion: SSH with a password and a one-time code
        PassiveServiceConfig(name="bastion", owner="root", version="8.9.0", access_level=Level.ELEVATED, local=False,
                             access_schemes=[AccessSchemeConfig(authentication_providers=[ssh_password, otp])]),
        # Runs as a configured root, but capped
        PassiveServiceConfig(name="cron", owner="root", version="1.0.0", access_level=Level.LIMITED, local=True),
        # The owner, created from its name, gets the levels of the services naming it
        PassiveServiceConfig(name="lighttpd", owner="www", version="1.4.62", access_level=Level.LIMITED, local=False),
        PassiveServiceConfig(name="php", owner="www", version="8.1.0", access_level=Level.ELEVATED, local=True),
        # Web logins, each issuing its own session cookies
        PassiveServiceConfig(name="webapp", owner="www", version="1.0.0", access_level=Level.LIMITED, local=False,
                             access_schemes=[AccessSchemeConfig(authentication_providers=[web_password],
                                                                issues=ContextKind.TOKEN)]),
        PassiveServiceConfig(name="shop", owner="www", version="1.0.0", access_level=Level.LIMITED, local=False,
                             access_schemes=[AccessSchemeConfig(authentication_providers=[shop_password],
                                                                issues=ContextKind.TOKEN)]),
    ],
    interfaces=[InterfaceConfig(IPAddress("192.168.0.2"), IPNetwork("192.168.0.0/24"))],
    shell="", traffic_processors=[], id="target")

attacker = NodeConfig(
    active_services=[ActiveServiceConfig(type="scripted_actor", name="attacker", owner="attacker",
                                         access_level=Level.LIMITED)],
    passive_services=[], interfaces=[InterfaceConfig(IPAddress("192.168.0.3"), IPNetwork("192.168.0.0/24"))],
    shell="", traffic_processors=[], id="attacker_node")

router = RouterConfig(
    interfaces=[InterfaceConfig(ip=IPAddress("192.168.0.1"), net=IPNetwork("192.168.0.0/24"), index=0),
                InterfaceConfig(ip=IPAddress("192.168.0.1"), net=IPNetwork("192.168.0.0/24"), index=1)],
    traffic_processors=[FirewallConfig(default_policy=FirewallPolicy.ALLOW,
                                       chains=[FirewallChainConfig(type=FirewallChainType.FORWARD,
                                                                   policy=FirewallPolicy.ALLOW, rules=[])])],
    id="router")

exploit = ExploitConfig(services=[VulnerableServiceConfig(service="lighttpd", min_version="1.4.62",
                                                          max_version="1.4.62")],
                        locality=ExploitLocality.REMOTE, category=ExploitCategory.CODE_EXECUTION, id="http_exploit")


class ContextTestCase(unittest.TestCase):

    def setUp(self) -> None:
        self._env = Environment.create()
        # Bypassing private guards, as the composite action tests do, to add a test model
        self._env._behavioral_models["ctx"] = WhoAmIModel(self._env.configuration, self._env.resources,
                                                          self._env.messaging)
        self._env.configure(target, attacker, router, exploit,
                            ConnectionConfig(src_ref=target.ref, src_port=-1, dst_ref=router.ref, dst_port=0),
                            ConnectionConfig(src_ref=attacker.ref, src_port=-1, dst_ref=router.ref, dst_port=1))
        self._env.control.init()
        self._env.control.add_pause_on_response("attacker_node.attacker")

        general = self._env.configuration.general
        self.context = self._env.configuration.context
        self.target = general.get_object_by_id("target", Node)
        self.attacker_service = general.get_object_by_id("attacker_node.attacker", Service)
        self.attacker = self._env.configuration.service.get_service_interface(self.attacker_service.active_service,
                                                                             ScriptedActorControl)
        self.actions = {a.id: a for prefix in ("cyst", "ctx")
                        for a in self._env.resources.action_store.get_prefixed(prefix)}

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def send(self, target: str, service: str, action_id: str, session=None, tokens=None, **parameters) -> Response:
        action = self.actions[action_id].copy()
        for name, value in parameters.items():
            action.parameters[name].value = value
        if action_id == "cyst:compound:session_after_exploit":
            action.set_exploit(self._env.resources.exploit_store.get_exploit(id="http_exploit")[0])
        self.attacker.execute_action(target, service, action, session=session, presented_tokens=tokens)
        result, state, _ = self._env.control.run()
        self.assertEqual((result, state), (True, EnvironmentState.PAUSED))
        return self.attacker.get_last_response()

    def whoami(self, session=None, target: str = "192.168.0.2") -> Any:
        return self.send(target, "ssh", "ctx:whoami", session=session).content["as"]

    def token_identities(self, service: str, tokens: List[str]) -> List[str]:
        return self.send("192.168.0.2", service, "ctx:whoami", tokens=tokens).content["tokens"]

    def service(self, name: str) -> Service:
        return self.target.services[name]

    def first(self, holder):
        """The context of a service or a session, which has at most one."""
        contexts = self.context.get_contexts(holder)
        return contexts[0] if contexts else None


# ----------------------------------------------------------------------------------------------------------------------
# Own contexts
# ----------------------------------------------------------------------------------------------------------------------
class OwnContextTest(ContextTestCase):

    def test_0000_a_service_runs_as_its_owner(self):
        own = self.first(self.service("ssh"))

        self.assertEqual((own.kind, own.identity.name, own.privileges.level), (ContextKind.OWN, "root", Level.ELEVATED))
        self.assertIs(own.service, self.service("ssh"))
        self.assertIsNone(own.session)

    def test_0001_capped_by_the_access_level(self):
        self.assertEqual(self.first(self.service("cron")).privileges.level, Level.LIMITED)

    def test_0002_an_owner_from_a_name_gets_the_highest_level(self):
        www = self.service("lighttpd").owner

        self.assertEqual(self._env.configuration.identity.held_privileges(www).level, Level.ELEVATED)
        # Still capped by each service's own level
        self.assertEqual(self.first(self.service("lighttpd")).privileges.level, Level.LIMITED)
        self.assertEqual(self.first(self.service("php")).privileges.level, Level.ELEVATED)

    def test_0003_can_not_be_ended(self):
        with self.assertRaises(ValueError):
            self.context.end(self.first(self.service("ssh")))


# ----------------------------------------------------------------------------------------------------------------------
# The context of a request
# ----------------------------------------------------------------------------------------------------------------------
class RequestTest(ContextTestCase):

    def test_0000_a_remote_request_is_anonymous(self):
        self.assertEqual(self.whoami(), ("Anonymous", Level.NONE))

    def test_0001_a_bare_session_gives_nothing(self):
        session = self.send("192.168.0.2", "ssh", "cyst:network:create_session").session

        self.assertIsNotNone(session)
        self.assertEqual(self.context.get_contexts(session), [])
        self.assertEqual(self.whoami(session), ("Anonymous", Level.NONE))

    def test_0002_a_login_gives_the_identity(self):
        response = self.send("192.168.0.2", "ssh", "cyst:network:create_session", identity="user1", proofs=["pw1"])

        self.assertEqual(response.status, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS))
        bound = self.first(response.session)
        self.assertEqual((bound.kind, bound.identity.name), (ContextKind.CHANNEL, "user1"))
        self.assertEqual(self.whoami(response.session), ("user1", Level.LIMITED))

    def test_0003_a_failed_login_gives_no_session(self):
        response = self.send("192.168.0.2", "ssh", "cyst:network:create_session", identity="user1", proofs=["wrong"])

        self.assertEqual(response.status, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                 StatusDetail.AUTHENTICATION_NOT_APPLICABLE))
        self.assertIsNone(response.session)

    def test_0004_an_exploit_gives_what_the_service_runs_as(self):
        response = self.send("192.168.0.2", "lighttpd", "cyst:compound:session_after_exploit")

        self.assertEqual(response.status, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS))
        self.assertEqual(self.whoami(response.session), ("www", Level.LIMITED))

    def test_0005_a_local_request_is_performed_under_the_sender(self):
        # The attacker asks its own node: it acts as itself
        self.assertEqual(self.send("127.0.0.1", "", "ctx:whoami").content["as"], ("attacker", Level.LIMITED))


# ----------------------------------------------------------------------------------------------------------------------
# Operations
# ----------------------------------------------------------------------------------------------------------------------
class OperationTest(ContextTestCase):

    def session(self):
        return self.send("192.168.0.2", "ssh", "cyst:network:create_session").session

    def test_0000_establish(self):
        session = self.session()

        context = self.context.establish(session, "root", ["toor"])

        self.assertEqual((context.identity.name, context.privileges.level), ("root", Level.ELEVATED))
        self.assertIs(self.first(session), context)
        self.assertIsNone(self.context.establish(self.session(), "root", ["wrong"]))

    def test_0001_one_context_at_a_session_end(self):
        session = self.session()
        self.context.establish(session, "user1", ["pw1"])

        with self.assertRaises(ValueError):
            self.context.establish(session, "root", ["toor"])
        with self.assertRaises(ValueError):
            self.context.inherit(session, self.service("ssh"))

    def test_0002_inherit_only_the_service_at_the_end(self):
        with self.assertRaises(ValueError):
            self.context.inherit(self.session(), self.service("cron"))

        context = self.context.inherit(self.session(), self.service("ssh"))
        self.assertEqual(context.identity.name, "root")

    def test_0003_ends_with_its_session(self):
        session = self.session()
        context = self.context.establish(session, "user1", ["pw1"])

        self._env.configuration.network.close_session(session)

        self.assertEqual(context.state, ContextState.ENDED)
        self.assertEqual(self.context.get_contexts(session), [])

    def test_0004_end(self):
        session = self.session()
        context = self.context.establish(session, "user1", ["pw1"])

        self.context.end(context)

        self.assertEqual(context.state, ContextState.ENDED)
        self.assertEqual(self.whoami(session), ("Anonymous", Level.NONE))

    def test_0006_a_session_login_one_factor_at_a_time(self):
        # The session carries the pending login; the next proof goes through it
        started = self.send("192.168.0.2", "bastion", "cyst:network:create_session", identity="user1", proofs=["pw1"])

        self.assertEqual(started.status, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                StatusDetail.AUTHENTICATION_NEXT))
        self.assertEqual([c.state for c in self.context.get_contexts(started.session)], [ContextState.PENDING])
        self.assertIsNone(self.whoami(started.session))

        completed = self.send("192.168.0.2", "bastion", "cyst:identity:authenticate", session=started.session,
                              proofs=["424242"])

        self.assertEqual(completed.status, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS))
        self.assertEqual(self.whoami(started.session), ("user1", Level.LIMITED))

    def test_0005_privileges_are_fixed(self):
        session = self.session()
        user1 = self.context.establish(session, "user1", ["pw1"]).identity

        self._env.configuration.identity.set_privileges(user1, Privileges(Level.ELEVATED), context=None)

        self.assertEqual(self.first(session).privileges.level, Level.LIMITED)



# ----------------------------------------------------------------------------------------------------------------------
# Tokens
# ----------------------------------------------------------------------------------------------------------------------
class TokenTest(ContextTestCase):

    def login(self, service: str = "webapp", proof: str = "web1") -> Response:
        return self.send("192.168.0.2", service, "cyst:identity:authenticate", identity="user1", proofs=[proof])

    def test_0000_a_login_issues_a_token(self):
        response = self.login()

        self.assertEqual(response.status, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS))
        self.assertEqual(len(response.issued_tokens), 1)
        self.assertIsNone(response.session)

    def test_0001_a_failed_login_issues_nothing(self):
        response = self.login(proof="wrong")

        self.assertEqual(response.status, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                 StatusDetail.AUTHENTICATION_NOT_APPLICABLE))
        self.assertEqual(response.issued_tokens, [])

    def test_0002_the_token_is_valid_where_its_issuer_authenticates(self):
        [token] = self.login().issued_tokens

        self.assertEqual(self.token_identities("webapp", [token]), ["user1"])
        # The shop verifies the same password, but through its own provider: the webapp's cookie means nothing there
        self.assertEqual(self.token_identities("shop", [token]), [])
        self.assertEqual(self.token_identities("ssh", [token]), [])

    def test_0003_a_token_does_not_change_what_a_request_is_performed_under(self):
        [token] = self.login().issued_tokens

        content = self.send("192.168.0.2", "webapp", "ctx:whoami", tokens=[token]).content
        self.assertEqual((content["as"], content["tokens"]), (("Anonymous", Level.NONE), ["user1"]))

    def test_0004_a_copy_works(self):
        # Whoever holds the token can use it: a cookie read from a browser profile is the same string
        stolen = "".join(self.login().issued_tokens[0])

        self.assertEqual(self.token_identities("webapp", [stolen]), ["user1"])

    def test_0005_an_unknown_token_is_nothing(self):
        self.assertEqual(self.token_identities("webapp", ["forged"]), [])

    def test_0006_a_logged_out_token(self):
        [token] = self.login().issued_tokens

        self.send("192.168.0.2", "webapp", "ctx:logout", tokens=[token])

        self.assertEqual(self.token_identities("webapp", [token]), [])

    def test_0007_a_login_over_a_channel_needs_a_channel_scheme(self):
        # The webapp issues tokens, so a session login to it has no scheme to go through
        response = self.send("192.168.0.2", "webapp", "cyst:network:create_session", identity="user1",
                             proofs=["web1"])

        self.assertEqual(response.status.value, StatusValue.FAILURE)
        self.assertIsNone(response.session)



# ----------------------------------------------------------------------------------------------------------------------
# Assuming identities, privileges, and children
# ----------------------------------------------------------------------------------------------------------------------
class AssumeTest(ContextTestCase):

    def login(self, identity: str, proof: str):
        session = self.send("192.168.0.2", "ssh", "cyst:network:create_session", identity=identity,
                            proofs=[proof]).session
        return session, self.first(session)

    def test_0000_with_the_target_proof(self):
        # The default grant: anyone who knows root's password, as su
        session, user2 = self.login("user2", "pw2")

        assumed = self.context.assume(user2, "root", ["toor"])

        self.assertEqual(self.whoami(session), ("root", Level.ELEVATED))
        self.assertIs(self.first(session), assumed)

    def test_0001_refused_without_a_grant(self):
        session, user2 = self.login("user2", "pw2")

        # user2's own password is no use: no grant lets user2 become root with it
        self.assertIsNone(self.context.assume(user2, "root", ["pw2"]))
        self.assertIsNone(self.context.assume(user2, "root", ["wrong"]))
        self.assertEqual(self.whoami(session), ("user2", Level.LIMITED))

    def test_0002_with_the_subject_proof(self):
        # As sudo: user1's own password
        session, user1_context = self.login("user1", "pw1")

        self.assertIsNotNone(self.context.assume(user1_context, "root", ["pw1"]))
        self.assertEqual(self.whoami(session), ("root", Level.ELEVATED))

    def test_0003_with_no_proof(self):
        session, user1_context = self.login("user1", "pw1")

        self.assertIsNotNone(self.context.assume(user1_context, "svc", []))
        self.assertEqual(self.whoami(session)[0], "svc")

    def test_0004_ending_returns(self):
        session, user1_context = self.login("user1", "pw1")
        root_context = self.context.assume(user1_context, "root", ["pw1"])

        self.context.end(root_context)

        self.assertEqual(self.whoami(session), ("user1", Level.LIMITED))

    def test_0005_only_the_current_context(self):
        session, user1_context = self.login("user1", "pw1")
        self.context.assume(user1_context, "root", ["pw1"])

        with self.assertRaises(ValueError):
            self.context.assume(user1_context, "svc", [])
        with self.assertRaises(ValueError):
            self.context.assume(self.first(self.service("ssh")), "root", ["toor"])

    def test_0006_grants_at_runtime(self):
        identity = self._env.configuration.identity
        scope = identity.get_scope(self.target)
        session, user2 = self.login("user2", "pw2")
        grant = IdentityGrant(identity.get_identity(scope, "user2"), identity.get_identity(scope, "svc"),
                              GrantProof.NONE)

        identity.add_identity_grant(scope, grant, context=None)
        self.assertIsNotNone(self.context.assume(user2, "svc", []))
        identity.remove_identity_grant(scope, grant, context=None)
        self.assertNotIn(grant, identity.identity_grants(scope))


class WheelTest(ContextTestCase):
    """su restricted to a group, as pam_wheel does: the default grant removed, one for wheel to root."""

    def test_0000_only_the_group(self):
        identity = self._env.configuration.identity
        scope = identity.get_scope(self.target)
        for grant in identity.identity_grants(scope):
            if grant.subject is identity.everyone:
                identity.remove_identity_grant(scope, grant, context=None)
        wheel = identity.create_group(scope, "wheel", context=None)
        identity.add_member(wheel, identity.get_identity(scope, "user2"), context=None)
        identity.add_identity_grant(scope, IdentityGrant(wheel, identity.get_identity(scope, "root"),
                                                         GrantProof.TARGET), context=None)
        user1_session = self.send("192.168.0.2", "ssh", "cyst:network:create_session", identity="user1",
                                  proofs=["pw1"]).session

        # user1 knows root's password, but isn't in wheel; its sudoers grant still works
        self.assertIsNone(self.context.assume(self.first(user1_session), "root", ["toor"]))
        self.assertIsNotNone(self.context.assume(self.first(user1_session), "root", ["pw1"]))

        # user2 is in wheel
        user2_session = self.send("192.168.0.2", "ssh", "cyst:network:create_session", identity="user2",
                                  proofs=["pw2"]).session
        self.assertIsNotNone(self.context.assume(self.first(user2_session), "root", ["toor"]))

    def test_0001_configured_without_the_default(self):
        operator = IdentityConfig("operator")
        node = NodeConfig(identities=[IdentityConfig("admin"), operator], default_grants=False,
                          grants=[IdentityGrantConfig(operator, None, GrantProof.SUBJECT)],
                          active_services=[], passive_services=[], interfaces=[], shell="", traffic_processors=[],
                          id="host")
        env = Environment.create()
        env.configure(node)
        env.control.init()
        identity = env.configuration.identity
        [grant] = identity.identity_grants(identity.get_scope(env.configuration.general.get_object_by_id("host", Node)))

        self.assertEqual((grant.subject.name, grant.target, grant.proof), ("operator", None, GrantProof.SUBJECT))
        env.control.cleanup(force=True)
        env.control.commit()


class PrivilegeChangeTest(ContextTestCase):

    def test_0000_restrict_and_elevate_back(self):
        session = self.send("192.168.0.2", "ssh", "cyst:network:create_session", identity="root",
                            proofs=["toor"]).session
        root_context = self.first(session)

        self.context.change_privileges(root_context, Privileges(Level.LIMITED))
        self.assertEqual(self.whoami(session), ("root", Level.LIMITED))

        self.context.change_privileges(root_context, Privileges(Level.ELEVATED))
        self.assertEqual(self.whoami(session), ("root", Level.ELEVATED))

    def test_0001_not_beyond_the_identity(self):
        session = self.send("192.168.0.2", "ssh", "cyst:network:create_session", identity="user1",
                            proofs=["pw1"]).session

        with self.assertRaises(ValueError):
            self.context.change_privileges(self.first(session), Privileges(Level.ELEVATED))


class AssumeActionTest(ContextTestCase):
    """cyst:identity:assume, as an actor in a shell runs su or sudo."""

    login = AssumeTest.login

    def assume(self, session, identity: str, *proofs: str) -> Response:
        return self.send("192.168.0.2", "ssh", "cyst:identity:assume", session=session, identity=identity,
                         proofs=list(proofs))

    def test_0000_with_the_target_proof(self):
        session, _ = self.login("user2", "pw2")

        response = self.assume(session, "root", "toor")

        self.assertEqual(response.status, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS))
        self.assertEqual(self.whoami(session), ("root", Level.ELEVATED))

    def test_0001_refused_without_a_grant(self):
        session, _ = self.login("user2", "pw2")

        response = self.assume(session, "root", "pw2")

        self.assertEqual(response.status, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                 StatusDetail.AUTHENTICATION_NOT_APPLICABLE))
        self.assertEqual(self.whoami(session), ("user2", Level.LIMITED))

    def test_0002_with_the_subject_proof(self):
        session, _ = self.login("user1", "pw1")

        self.assume(session, "root", "pw1")

        self.assertEqual(self.whoami(session), ("root", Level.ELEVATED))

    def test_0003_only_in_a_session_ending_on_the_node(self):
        response = self.assume(None, "root", "toor")

        self.assertEqual(response.status, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                 StatusDetail.AUTHORIZATION_NOT_PROVIDED))

    def test_0004_needs_an_identity(self):
        session, _ = self.login("user2", "pw2")

        self.assertEqual(self.assume(session, "").status.detail, StatusDetail.AUTHENTICATION_NOT_PROVIDED)


class DeriveTest(ContextTestCase):

    def test_0000_a_child_in_another_session(self):
        first = self.send("192.168.0.2", "ssh", "cyst:network:create_session", identity="user1",
                          proofs=["pw1"]).session
        # Another session to the node, e.g., to a shell the child listens with
        second = self.send("192.168.0.2", "bastion", "cyst:network:create_session").session

        child = self.context.derive(self.first(first), second)

        self.assertEqual(self.whoami(second), ("user1", Level.LIMITED))
        self._env.configuration.network.close_session(first)
        self.assertEqual(child.state, ContextState.ACTIVE)
        with self.assertRaises(ValueError):
            self.context.derive(self.first(second), second)

    def test_0001_nothing_from_an_anonymous_context(self):
        session = self.send("192.168.0.2", "bastion", "cyst:network:create_session").session
        identities = self._env.configuration.identity
        anonymous = ContextImpl(ContextKind.ANONYMOUS, IdentityImpl.cast_from(identities.anonymous),
                                Privileges(Level.NONE), ScopeImpl.cast_from(identities.get_scope(self.target)),
                                self.target, None)

        with self.assertRaises(ValueError):
            self.context.derive(anonymous, session)


if __name__ == '__main__':
    unittest.main()
