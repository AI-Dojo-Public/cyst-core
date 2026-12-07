"""
The messaging of active services: each service gets its own, bound to its ID when it is created.

- a request a service sends is sent as from the service, from wherever in its code it is sent: its response comes back
  to the service,
- a request a service creates from another request (`original_request`) is sent as from the service too: a service
  can't act as the sender of a request it received,
- the environment's own messaging, which composite flows and behavioral models use, isn't bound: a request created from
  another one keeps that request's sender.

The topology: a client and a relay in one subnet, a target in another, one router.
"""
import unittest
from typing import List, Tuple

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, RouterConfig, PassiveServiceConfig, ActiveServiceConfig, \
    InterfaceConfig, ConnectionConfig, AccessLevel
from cyst.api.environment.environment import Environment
from cyst.api.environment.message import Message, Request, Response, StatusOrigin, StatusValue
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import Service
from cyst.api.utils.duration import Duration, secs

from cyst_services.scripted_actor.main import ScriptedActorControl

CLIENT_IP = IPAddress("10.0.0.2")
RELAY_IP = IPAddress("10.0.0.3")
TARGET_IP = IPAddress("10.0.1.2")


def create_configuration() -> List:
    def actor(node: str) -> ActiveServiceConfig:
        return ActiveServiceConfig(type="scripted_actor", name="actor", owner="actor", access_level=AccessLevel.LIMITED,
                                   id=f"{node}.actor")

    def node(id: str, ip: IPAddress, net: str, active=None, passive=None) -> NodeConfig:
        return NodeConfig(active_services=active or [], passive_services=passive or [], shell="", traffic_processors=[],
                          interfaces=[InterfaceConfig(ip, IPNetwork(net))], id=id)

    web = PassiveServiceConfig(name="web", owner="root", version="1.0.0", local=False, access_level=AccessLevel.LIMITED)

    client = node("client", CLIENT_IP, "10.0.0.0/24", active=[actor("client")])
    relay = node("relay", RELAY_IP, "10.0.0.0/24", active=[actor("relay")])
    target = node("target", TARGET_IP, "10.0.1.0/24", passive=[web])
    router = RouterConfig(
        interfaces=[InterfaceConfig(IPAddress("10.0.0.1"), IPNetwork("10.0.0.0/24"), index=0),
                    InterfaceConfig(IPAddress("10.0.0.1"), IPNetwork("10.0.0.0/24"), index=1),
                    InterfaceConfig(IPAddress("10.0.1.1"), IPNetwork("10.0.1.0/24"), index=2)],
        traffic_processors=[],
        id="router",
    )

    return [client, relay, target, router,
            ConnectionConfig(client, 0, router, 0),
            ConnectionConfig(relay, 0, router, 1),
            ConnectionConfig(target, 0, router, 2)]


class ServiceMessagingTest(unittest.TestCase):

    def setUp(self) -> None:
        self._env = Environment.create()
        self._env.configure(*create_configuration())
        self._env.control.add_pause_on_response("client.actor")
        self._env.control.add_pause_on_response("relay.actor")
        self._env.control.init()

        self._client = self.actor("client.actor")
        self._relay = self.actor("relay.actor")
        self._echo = self._env.resources.action_store.get("cyst:test:echo_success")

    def tearDown(self) -> None:
        self._env.control.commit()
        self._env.cleanup()

    def actor(self, id: str) -> ScriptedActorControl:
        service = self._env.configuration.general.get_object_by_id(id, Service)
        return self._env.configuration.service.get_service_interface(service.active_service, ScriptedActorControl)

    def assertSucceeded(self, response: Response) -> None:
        self.assertIsNotNone(response)
        self.assertEqual((response.status.origin, response.status.value), (StatusOrigin.SERVICE, StatusValue.SUCCESS),
                         str(response))

    def test_0000_sent_from_a_callback(self):
        # Not from a method of the service: from a function the service calls
        sent: List[Request] = []

        async def send_on_run(messaging: EnvironmentMessaging, resources: EnvironmentResources) -> None:
            request = messaging.create_request(TARGET_IP, "web", self._echo)
            sent.append(request)
            messaging.send_message(request)

        self._client.set_run_callback(send_on_run)
        self._env.control.run()

        response = self._client.get_last_response()
        self.assertSucceeded(response)
        self.assertEqual(response.id, sent[0].id)

    def test_0001_a_service_cant_act_as_the_sender_of_a_request_it_received(self):
        # The relay sends the client's request on as its own: the response comes back to the relay, not the client
        upstream: List[Request] = []

        def relay(messaging: EnvironmentMessaging, resources: EnvironmentResources, message: Message) -> Tuple[bool, Duration]:
            request = messaging.create_request(TARGET_IP, "web", self._echo, original_request=message.cast_to(Request))
            upstream.append(request)
            messaging.send_message(request)
            return True, secs(0)

        self._relay.set_request_callback(relay)
        self._client.execute_action(str(RELAY_IP), "actor", self._echo)
        self._env.control.run()

        response = self._relay.get_last_response()
        self.assertSucceeded(response)
        self.assertEqual(response.id, upstream[0].id)
        self.assertIsNone(self._client.get_last_response())

    def test_0002_the_environment_keeps_the_sender_of_the_original_request(self):
        # As a composite flow does: a request created by the environment's messaging from the client's request goes
        # back to the client
        def forward(messaging: EnvironmentMessaging, resources: EnvironmentResources, message: Message) -> Tuple[bool, Duration]:
            env_messaging = self._env.messaging
            env_messaging.send_message(env_messaging.create_request(TARGET_IP, "web", self._echo,
                                                                    original_request=message.cast_to(Request)))
            return True, secs(0)

        self._relay.set_request_callback(forward)
        self._client.execute_action(str(RELAY_IP), "actor", self._echo)
        self._env.control.run()

        self.assertSucceeded(self._client.get_last_response())
        self.assertIsNone(self._relay.get_last_response())


if __name__ == '__main__':
    unittest.main()
