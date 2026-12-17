"""
Views of messages.

- the core and the platform keep a record of each request and response, with its envelope; every other party gets a
  view of it, an object of its own that forwards what the party may see,
- a service creates, sends and receives views: of a request, Request; of a response, Response; none of them is the
  record, and the record can't be had from them through the API,
- the behavioral model at a request's destination gets a ModelRequest, which shows where the request truly came from,
- the core finds the record behind a view, so that what a party hands in, e.g., to send it, is the message itself.
"""
import unittest
from typing import List, Tuple

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, PassiveServiceConfig, AccessLevel, ActiveServiceConfig, RouterConfig, \
    InterfaceConfig, ConnectionConfig
from cyst.api.environment.configuration import EnvironmentConfiguration
from cyst.api.environment.environment import Environment
from cyst.api.environment.message import Message, ModelRequest, Request, Response, Status, StatusOrigin, StatusValue
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.platform_interface import MessageRecord
from cyst.api.environment.platform_specification import PlatformType, PlatformSpecification
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import Service
from cyst.api.logic.action import ActionDescription, ActionType, Action
from cyst.api.logic.behavioral_model import BehavioralModel
from cyst.api.network.node import Node
from cyst.api.utils.duration import Duration, msecs

from cyst.core.environment.views import record_of

from cyst_services.scripted_actor.main import ScriptedActorControl


class ProbeModel(BehavioralModel):
    """Answers, and keeps what it got."""

    def __init__(self, resources: EnvironmentResources, messaging: EnvironmentMessaging) -> None:
        self._messaging = messaging
        self.received: List[Message] = []
        resources.action_store.add(ActionDescription(
            id="probe:echo", type=ActionType.DIRECT,
            platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"),
                      PlatformSpecification(PlatformType.REAL_TIME, "CYST")],
            description="Answers", parameters=[]))

    async def action_flow(self, message: ModelRequest) -> Tuple[Duration, Response]:
        raise RuntimeError("No composite actions")

    async def action_effect(self, message: ModelRequest, node: Node) -> Tuple[Duration, Response]:
        self.received.append(message)
        return msecs(1), self._messaging.create_response(message, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS),
                                                         "echo", session=message.session)

    async def action_components(self, message) -> List[Action]:
        return []


target = NodeConfig(
    active_services=[], traffic_processors=[], shell="",
    passive_services=[PassiveServiceConfig(name="svc", owner="root", version="1.0.0", local=False,
                                           access_level=AccessLevel.LIMITED)],
    interfaces=[InterfaceConfig(IPAddress("192.168.0.2"), IPNetwork("192.168.0.0/24"))], id="target")
client = NodeConfig(
    active_services=[ActiveServiceConfig(type="scripted_actor", name="client", owner="client",
                                         access_level=AccessLevel.LIMITED)],
    passive_services=[], traffic_processors=[], shell="",
    interfaces=[InterfaceConfig(IPAddress("192.168.0.3"), IPNetwork("192.168.0.0/24"))], id="client_node")
router = RouterConfig(
    interfaces=[InterfaceConfig(ip=IPAddress("192.168.0.1"), net=IPNetwork("192.168.0.0/24"), index=i)
                for i in range(2)], traffic_processors=[], id="router")


class ViewTest(unittest.TestCase):

    def setUp(self) -> None:
        self._env = Environment.create()
        # Bypassing private guards, as other tests do, to add a test model
        self.model = ProbeModel(self._env.resources, self._env.messaging)
        self._env._behavioral_models["probe"] = self.model
        self._env.configure(target, client, router, ConnectionConfig(target, 0, router, 0),
                            ConnectionConfig(client, 0, router, 1))
        self._env.control.init()
        self._env.control.add_pause_on_response("client_node.client")
        service = self._env.configuration.general.get_object_by_id("client_node.client", Service)
        self.client = self._env.configuration.service.get_service_interface(service.active_service,
                                                                           ScriptedActorControl)

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def echo(self) -> Tuple[Request, Response]:
        request = self.client.execute_action("192.168.0.2", "svc", self._env.resources.action_store.get("probe:echo"))
        self._env.control.run()
        return request, self.client.get_last_response()

    def test_0000_a_service_holds_views(self):
        request, response = self.echo()

        self.assertIsInstance(request, Request)
        self.assertIsInstance(response, Response)
        self.assertEqual(response.content, "echo")
        for message in (request, response):
            self.assertNotIsInstance(message, MessageRecord)
            self.assertFalse(hasattr(message, "envelope"))
            with self.assertRaises(ValueError):
                MessageRecord.cast_from(message)

    def test_0001_behind_a_view_is_the_record(self):
        request, response = self.echo()

        record = record_of(response)
        self.assertIsInstance(record, MessageRecord)
        self.assertEqual(record.id, request.id)
        self.assertEqual(record.envelope.sender.service_id, "client_node.client")

    def test_0002_a_model_sees_where_a_request_came_from(self):
        request, _ = self.echo()

        [received] = self.model.received
        self.assertIsInstance(received, ModelRequest)
        self.assertNotIsInstance(received, MessageRecord)
        self.assertEqual((received.origin_ip, received.origin_service), (IPAddress("192.168.0.3"), "client"))
        # Nothing claims another source yet, so the claimed one is the true one
        self.assertEqual((received.src_ip, received.src_service), (received.origin_ip, received.origin_service))
        self.assertEqual(received.id, request.id)

    def test_0003_a_service_doesnt_see_the_origin(self):
        request, response = self.echo()

        for message in (request, response):
            self.assertFalse(hasattr(message, "origin_ip"))


if __name__ == '__main__':
    unittest.main()
