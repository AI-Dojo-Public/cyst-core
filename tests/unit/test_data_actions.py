"""
The data actions of the `cyst` model: cyst:data:list, read, write, encrypt, decrypt, crack and delete.

The scenario: an application server whose app service is vulnerable, a share mounted on it with the app's configuration,
and a database server whose service serves its data to whoever logs in to it.

- Data is what the destination service sees: the node's mounts and its own.
- Through a session ending on the node, e.g., the shell an exploit gives, any service serves data actions. Without one,
  only a service that declares it (ServiceParameter.ENABLE_DATA).
- Access is checked under the context the request is performed under, e.g., the exploited service's, the logged-in
  identity's, or that of a token the request carries; without any, anonymously in the node's scope.
- Listing gives metadata without the read right; reading needs it; writing and deleting need the write right, and new
  data is owned by the identity the request is performed under.
"""
import unittest
from typing import List, Optional

from cyst.api.configuration import *
from cyst.api.environment.control import EnvironmentState
from cyst.api.environment.environment import Environment
from cyst.api.environment.message import Response, StatusOrigin, StatusValue, StatusDetail
from cyst.api.host.service import Service
from cyst.api.logic.context import ContextKind
from cyst.api.logic.data import DataAccess
from cyst.api.logic.privilege import Privileges
from cyst.api.logic.sealing import Sealed
from cyst.api.network.node import Node

from cyst_services.scripted_actor.main import ScriptedActorControl

APP = "192.168.0.2"
DB = "192.168.0.4"
DB_PASSWORD = "db-password"

ssh_password = AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL,
                                            credential_type=CredentialType.PASSWORD,
                                            credential_security=CredentialSecurity.SEALED)
db_password = AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL,
                                           credential_type=CredentialType.PASSWORD,
                                           credential_security=CredentialSecurity.SEALED)

appuser = IdentityConfig("appuser")
dbuser = IdentityConfig("dbuser", credentials=[CredentialConfig([db_password], content=DB_PASSWORD)])

# The app's configuration share, and a read-only /etc
share = VolumeConfig(data=[
    DataConfig(owner="root", description="the app's database login", path="app.ini", content=DB_PASSWORD, size=64,
               access=[AccessConfig(appuser, [DataAccess.READ])]),
    DataConfig(owner="root", description="root's notes", path="notes.txt", content="sha256:notes", size=10),
])
etc = VolumeConfig(data=[
    DataConfig(owner="root", description="accounts", path="passwd", content="sha256:passwd", size=1024,
               access=[AccessConfig(EVERYONE, [DataAccess.READ])]),
])
records = VolumeConfig(data=[
    DataConfig(owner="dbadmin", description="the app's records", path="records", content="sha256:records",
               size=4096, access=[AccessConfig(dbuser, [DataAccess.READ])]),
    DataConfig(owner="dbadmin", description="message of the day", path="motd", content="welcome", size=7,
               access=[AccessConfig(EVERYONE, [DataAccess.READ])]),
])

app_server = NodeConfig(
    identities=[IdentityConfig("root", privileges=Privileges(AccessLevel.ELEVATED),
                               credentials=[CredentialConfig([ssh_password], content="toor")]),
                appuser],
    active_services=[],
    passive_services=[
        PassiveServiceConfig(name="app", owner="appuser", version="2.3.5", access_level=AccessLevel.LIMITED,
                             local=False),
        PassiveServiceConfig(name="ssh", owner="root", version="8.9.0", access_level=AccessLevel.ELEVATED, local=False,
                             access_schemes=[AccessSchemeConfig(authentication_providers=[ssh_password])],
                             parameters=[(ServiceParameter.ENABLE_SESSION, True)]),
    ],
    mounts=[MountConfig(volume=share, path="/mnt/share"), MountConfig(volume=etc, path="/etc", read_only=True)],
    interfaces=[InterfaceConfig(IPAddress(APP), IPNetwork("192.168.0.0/24"))],
    shell="", traffic_processors=[], id="app_server")

db_server = NodeConfig(
    identities=[dbuser],
    anonymous_access=True,
    active_services=[],
    passive_services=[
        # Its logins issue tokens, and it serves the data it sees
        PassiveServiceConfig(name="db", owner="dbadmin", version="9.6.0", access_level=AccessLevel.LIMITED,
                             local=False,
                             access_schemes=[AccessSchemeConfig(authentication_providers=[db_password],
                                                                issues=ContextKind.TOKEN)],
                             parameters=[(ServiceParameter.ENABLE_DATA, True)]),
        # Sees the same data, but doesn't serve it
        PassiveServiceConfig(name="ssh", owner="root", version="8.9.0", access_level=AccessLevel.ELEVATED,
                             local=False),
    ],
    mounts=[MountConfig(volume=records, path="/var/db")],
    interfaces=[InterfaceConfig(IPAddress(DB), IPNetwork("192.168.0.0/24"))],
    shell="", traffic_processors=[], id="db_server")

client = NodeConfig(
    active_services=[ActiveServiceConfig(type="scripted_actor", name="client", owner="client",
                                         access_level=AccessLevel.LIMITED)],
    passive_services=[], interfaces=[InterfaceConfig(IPAddress("192.168.0.3"), IPNetwork("192.168.0.0/24"))],
    shell="", traffic_processors=[], id="client_node")

router = RouterConfig(
    interfaces=[InterfaceConfig(ip=IPAddress("192.168.0.1"), net=IPNetwork("192.168.0.0/24"), index=i)
                for i in range(3)],
    traffic_processors=[FirewallConfig(default_policy=FirewallPolicy.ALLOW,
                                       chains=[FirewallChainConfig(type=FirewallChainType.FORWARD,
                                                                   policy=FirewallPolicy.ALLOW, rules=[])])],
    id="router")

exploit = ExploitConfig(services=[VulnerableServiceConfig(service="app", min_version="2.3.5", max_version="2.3.5")],
                        locality=ExploitLocality.REMOTE, category=ExploitCategory.CODE_EXECUTION, id="app_exploit")


class DataActionTestCase(unittest.TestCase):

    def setUp(self) -> None:
        self._env = Environment.create()
        self._env.configure(app_server, db_server, client, router, exploit,
                            ConnectionConfig(app_server, 0, router, 0), ConnectionConfig(client, 0, router, 1),
                            ConnectionConfig(db_server, 0, router, 2))
        self._env.control.init()
        self._env.control.add_pause_on_response("client_node.client")

        general = self._env.configuration.general
        service = general.get_object_by_id("client_node.client", Service)
        self.client = self._env.configuration.service.get_service_interface(service.active_service,
                                                                           ScriptedActorControl)
        self.app_server = general.get_object_by_id("app_server", Node)

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def send(self, target: str, service: str, action_id: str, session=None, tokens: Optional[List[str]] = None,
             **parameters) -> Response:
        action = self._env.resources.action_store.get(action_id)
        for name, value in parameters.items():
            action.parameters[name].value = value
        if action_id == "cyst:compound:session_after_exploit":
            action.set_exploit(self._env.resources.exploit_store.get_exploit(id="app_exploit")[0])
        self.client.execute_action(target, service, action, session=session, presented_tokens=tokens)
        result, state, _ = self._env.control.run()
        self.assertEqual((result, state), (True, EnvironmentState.PAUSED))
        return self.client.get_last_response()

    def shell(self):
        """A session at the app, with the app's own context at its end, as an exploit gives."""
        return self.send(APP, "app", "cyst:compound:session_after_exploit").session

    def assertStatus(self, response: Response, value: StatusValue, detail: StatusDetail = StatusDetail.UNKNOWN,
                     origin: StatusOrigin = StatusOrigin.SERVICE) -> None:
        self.assertEqual((response.status.origin, response.status.value, response.status.detail),
                         (origin, value, detail), response.content)


class ShellTest(DataActionTestCase):
    """Through the session at the app, as appuser."""

    def test_0000_list_gives_metadata(self):
        response = self.send(APP, "app", "cyst:data:list", self.shell(), path="/mnt/share")

        self.assertStatus(response, StatusValue.SUCCESS)
        listing = dict(response.content)
        self.assertEqual(sorted(listing), ["/mnt/share/app.ini", "/mnt/share/notes.txt"])
        # Even of data appuser can't read
        self.assertEqual((listing["/mnt/share/notes.txt"].owner, listing["/mnt/share/notes.txt"].size),
                         ("root", 10))

    def test_0001_read_with_the_right(self):
        response = self.send(APP, "app", "cyst:data:read", self.shell(), path="/mnt/share/app.ini")

        self.assertStatus(response, StatusValue.SUCCESS)
        self.assertEqual(response.content, DB_PASSWORD)

    def test_0002_read_without_the_right(self):
        response = self.send(APP, "app", "cyst:data:read", self.shell(), path="/mnt/share/notes.txt")

        self.assertStatus(response, StatusValue.FAILURE, StatusDetail.DATA_ACCESS_DENIED)

    def test_0003_read_what_isnt_there(self):
        response = self.send(APP, "app", "cyst:data:read", self.shell(), path="/mnt/share/missing")

        self.assertStatus(response, StatusValue.FAILURE, StatusDetail.DATA_NOT_EXISTING)

    def test_0004_create_owned_by_the_context(self):
        shell = self.shell()
        response = self.send(APP, "app", "cyst:data:write", shell, path="/mnt/share/out.txt", content="sha256:out",
                             size=3)

        self.assertStatus(response, StatusValue.SUCCESS)
        data = self._env.configuration.data.resolve(self.app_server, "/mnt/share/out.txt")
        self.assertEqual((data.owner.name, data.size), ("appuser", 3))
        # Its owner can read it back, and delete it
        self.assertEqual(self.send(APP, "app", "cyst:data:read", shell, path="/mnt/share/out.txt").content,
                         "sha256:out")
        self.assertStatus(self.send(APP, "app", "cyst:data:delete", shell, path="/mnt/share/out.txt"),
                          StatusValue.SUCCESS)
        self.assertIsNone(self._env.configuration.data.resolve(self.app_server, "/mnt/share/out.txt"))

    def test_0005_write_without_the_right(self):
        shell = self.shell()

        for action, parameters in (("cyst:data:write", dict(content="x", size=1)), ("cyst:data:delete", {})):
            with self.subTest(action=action):
                response = self.send(APP, "app", action, shell, path="/mnt/share/app.ini", **parameters)
                self.assertStatus(response, StatusValue.FAILURE, StatusDetail.DATA_ACCESS_DENIED)

    def test_0006_write_on_a_read_only_mount_or_none(self):
        shell = self.shell()

        response = self.send(APP, "app", "cyst:data:write", shell, path="/etc/hosts", content="x", size=1)
        self.assertStatus(response, StatusValue.FAILURE, StatusDetail.DATA_ACCESS_DENIED)
        response = self.send(APP, "app", "cyst:data:write", shell, path="/tmp/x", content="x", size=1)
        self.assertStatus(response, StatusValue.FAILURE, StatusDetail.DATA_NOT_EXISTING)

    def test_0008_sealing(self):
        shell = self.shell()
        self.send(APP, "app", "cyst:data:write", shell, path="/mnt/share/out.txt", content="sha256:out", size=3)

        self.assertStatus(self.send(APP, "app", "cyst:data:encrypt", shell, path="/mnt/share/out.txt", key="ransom"),
                          StatusValue.SUCCESS)
        sealed = self.send(APP, "app", "cyst:data:read", shell, path="/mnt/share/out.txt").content
        self.assertIsInstance(sealed, Sealed)
        self.assertStatus(self.send(APP, "app", "cyst:data:read", shell, path="/mnt/share/out.txt", key="guess"),
                          StatusValue.FAILURE, StatusDetail.DATA_KEY_INVALID)
        self.assertEqual(self.send(APP, "app", "cyst:data:read", shell, path="/mnt/share/out.txt",
                                   key="ransom").content, "sha256:out")
        self.assertStatus(self.send(APP, "app", "cyst:data:decrypt", shell, path="/mnt/share/out.txt", key="guess"),
                          StatusValue.FAILURE, StatusDetail.DATA_KEY_INVALID)
        self.assertStatus(self.send(APP, "app", "cyst:data:decrypt", shell, path="/mnt/share/out.txt", key="ransom"),
                          StatusValue.SUCCESS)
        self.assertEqual(self.send(APP, "app", "cyst:data:read", shell, path="/mnt/share/out.txt").content,
                         "sha256:out")
        # What a read gave is written as it is, and a key seals what is written
        self.send(APP, "app", "cyst:data:write", shell, path="/mnt/share/copy", content=sealed, size=3)
        self.assertEqual(self.send(APP, "app", "cyst:data:read", shell, path="/mnt/share/copy",
                                   key="ransom").content, "sha256:out")
        self.send(APP, "app", "cyst:data:write", shell, path="/mnt/share/copy", content="x", size=1, key="k")
        self.assertEqual(self.send(APP, "app", "cyst:data:read", shell, path="/mnt/share/copy", key="k").content, "x")
        # Only what a read gives can be written
        self.assertStatus(self.send(APP, "app", "cyst:data:write", shell, path="/mnt/share/copy", content=[1],
                                    size=1), StatusValue.FAILURE, StatusDetail.ACTION_PARAMETER_NOT_APPLICABLE)

    def test_0009_cracking(self):
        shell = self.shell()
        self.send(APP, "app", "cyst:data:write", shell, path="/mnt/share/out.txt", content="sha256:out", size=3)
        before = self._env.resources.clock.current_time()

        response = self.send(APP, "app", "cyst:data:crack", shell, path="/mnt/share/out.txt")

        self.assertStatus(response, StatusValue.SUCCESS)
        self.assertEqual(response.content, "sha256:out")
        # It takes its time
        self.assertGreaterEqual(self._env.resources.clock.current_time() - before, 30 * 60)
        self.assertStatus(self.send(APP, "app", "cyst:data:crack", shell, path="/mnt/share/notes.txt"),
                          StatusValue.FAILURE, StatusDetail.DATA_ACCESS_DENIED)

    def test_0007_missing_parameters(self):
        shell = self.shell()

        self.assertStatus(self.send(APP, "app", "cyst:data:read", shell), StatusValue.FAILURE,
                          StatusDetail.ACTION_PARAMETER_NOT_PROVIDED)
        self.assertStatus(self.send(APP, "app", "cyst:data:write", shell, path="/mnt/share/y"), StatusValue.FAILURE,
                          StatusDetail.ACTION_PARAMETER_NOT_PROVIDED)


class LoginTest(DataActionTestCase):

    def test_0000_a_root_login_reads_anything(self):
        session = self.send(APP, "ssh", "cyst:network:create_session", identity="root", proofs=["toor"]).session

        response = self.send(APP, "ssh", "cyst:data:read", session, path="/mnt/share/notes.txt")

        self.assertStatus(response, StatusValue.SUCCESS)

    def test_0001_not_without_a_session(self):
        # The app doesn't serve data remotely
        response = self.send(APP, "app", "cyst:data:read", path="/mnt/share/app.ini")

        self.assertStatus(response, StatusValue.ERROR, StatusDetail.SESSION_NOT_PROVIDED, StatusOrigin.NODE)


class RemoteTest(DataActionTestCase):
    """The database serves its data: anonymously, or to whoever logs in with a password found in a file."""

    def test_0000_a_found_password_logs_in(self):
        password = self.send(APP, "app", "cyst:data:read", self.shell(), path="/mnt/share/app.ini").content
        login = self.send(DB, "db", "cyst:identity:authenticate", identity="dbuser", proofs=[password])
        self.assertEqual(len(login.issued_tokens), 1)

        response = self.send(DB, "db", "cyst:data:read", tokens=login.issued_tokens, path="/var/db/records")

        self.assertStatus(response, StatusValue.SUCCESS)
        self.assertEqual(response.content, "sha256:records")

    def test_0001_anonymously(self):
        self.assertStatus(self.send(DB, "db", "cyst:data:read", path="/var/db/records"), StatusValue.FAILURE,
                          StatusDetail.DATA_ACCESS_DENIED)
        response = self.send(DB, "db", "cyst:data:read", path="/var/db/motd")
        self.assertStatus(response, StatusValue.SUCCESS)
        self.assertEqual(response.content, "welcome")

    def test_0002_anonymous_requests_create_nothing(self):
        response = self.send(DB, "db", "cyst:data:write", path="/var/db/new", content="x", size=1)

        self.assertStatus(response, StatusValue.FAILURE, StatusDetail.DATA_ACCESS_DENIED)

    def test_0003_only_services_that_serve_data(self):
        response = self.send(DB, "ssh", "cyst:data:list", path="/var/db")

        self.assertStatus(response, StatusValue.ERROR, StatusDetail.SESSION_NOT_PROVIDED, StatusOrigin.NODE)


if __name__ == '__main__':
    unittest.main()
