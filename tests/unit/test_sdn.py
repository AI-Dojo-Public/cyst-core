"""
The mock SDN example (cyst_examples/sdn): forwarding processors programmed by a controller.

- the controller programs the switches through their messaging, as an ordinary active service,
- the switches forward by their flows, which can depend on the service,
- the controller can change the way the traffic goes during the run,
- a request without a flow isn't routable,
- sessions are built across the switches by where they would send a destination.
"""
import unittest

from netaddr import IPAddress

from cyst.api.environment.message import StatusOrigin, StatusValue
from cyst.api.host.service import Service

from cyst_examples.sdn.scenario import SERVER_IP, create_environment
from cyst_services.scripted_actor.main import ScriptedActorControl


class SdnTest(unittest.TestCase):

    def setUp(self) -> None:
        self._env = create_environment()
        self._env.control.init()
        self._env.control.add_pause_on_response("client.client")
        self._env.control.add_pause_on_response("controller.controller")

        self._client = self._env.configuration.service.get_service_interface(self.active("client.client"),
                                                                             ScriptedActorControl)
        self._controller = self.active("controller.controller")
        self._echo = self._env.resources.action_store.get("cyst:test:echo_success")
        # The controller applies its first policy as it starts
        self.settle()

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def active(self, id: str):
        return self._env.configuration.general.get_object_by_id(id, Service).active_service

    def settle(self) -> None:
        """Runs until every switch has answered the controller, and forgets what the switches did so far."""
        self._env.control.run()
        while self._controller.pending:
            self._env.control.run()
        self.forget()

    def forget(self) -> None:
        for switch in ("s1", "s2", "s3"):
            self.active(f"{switch}.switch").log.clear()

    def send(self, service: str, dst: IPAddress = SERVER_IP, session=None):
        self._client.execute_action(str(dst), service, self._echo, session=session)
        self._env.control.run()
        return self._client.get_last_response()

    def path(self) -> list:
        """The switches that forwarded a request, in the order they are on the paths."""
        return [switch for switch in ("s1", "s3", "s2") if self.active(f"{switch}.switch").log]

    def test_0000_the_controller_programs_the_switches(self):
        self.assertEqual(self._controller.answers, [("s1", "(SERVICE, SUCCESS)", 2), ("s2", "(SERVICE, SUCCESS)", 2),
                                                    ("s3", "(SERVICE, SUCCESS)", 0)])

    def test_0001_the_direct_way(self):
        self.assertEqual(self.send("web").status.value, StatusValue.SUCCESS)
        self.assertEqual(self.path(), ["s1", "s2"])

    def test_0002_the_web_through_the_inspection(self):
        self._controller.apply("inspect")
        self.settle()

        self.assertEqual(self.send("web").status.value, StatusValue.SUCCESS)
        self.assertEqual(self.path(), ["s1", "s3", "s2"])

        self.forget()
        self.assertEqual(self.send("ssh").status.value, StatusValue.SUCCESS)
        self.assertEqual(self.path(), ["s1", "s2"])

    def test_0003_no_flow(self):
        response = self.send("web", dst=IPAddress("10.0.3.5"))

        self.assertEqual((response.status.origin, response.status.value, response.content),
                         (StatusOrigin.NETWORK, StatusValue.FAILURE, "Network address 10.0.3.5 not routable"))
        self.assertEqual(self.active("s1.switch").log, [(IPAddress("10.0.3.5"), "web", None)])

    def test_0004_a_session_across_the_switches(self):
        # With the policy "inspect", the web goes through s3, but a session follows the flows without a service
        self._controller.apply("inspect")
        self.settle()
        session = self._env.configuration.network.create_session("user", ["client", "server"], src_service="client",
                                                                 dst_service="web")

        self.assertEqual([hop.dst.id for hop in session.path_id], ["s1", "s2", "server"])
        # The request in the session follows its path, whatever port s1's flow would take
        self.assertEqual(self.send("web", session=session).status.value, StatusValue.SUCCESS)
        self.assertEqual(self.path(), ["s1", "s2"])


if __name__ == '__main__':
    unittest.main()
