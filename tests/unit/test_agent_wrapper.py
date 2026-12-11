"""
Wrappers and translators.

- a wrapper is an active service joined to another one on the same node, from the configuration or during the run; both
  are created independently, under their own IDs,
- wrap() is called once, after both are created and deployed and before either's run(); the wrapper's run() goes first,
- messages for both are held until both run() calls have returned; then the messages addressed to the wrapped service
  go to the wrapper, which can absorb or forward them; messages addressed to the wrapper are its own, and so are the
  timeouts a service sets for itself,
- the end signal goes to the wrapper only, which forwards it,
- a wrapper can't have a wrapper, it must implement ActiveServiceWrapper, a traffic processor can't have one, and a
  service already started can't be joined,
- a translator is registered as a plugin; the store gives a new instance for each lookup, and None for an unknown type.
"""
import asyncio
import unittest

from typing import Any, Callable, Dict, List, Optional
from unittest import mock
from importlib.metadata import entry_points

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import ActiveServiceConfig, AccessLevel, RouterConfig, NodeConfig, PassiveServiceConfig, \
    InterfaceConfig, ConnectionConfig
from cyst.api.environment.control import EnvironmentState
from cyst.api.environment.environment import Environment
from cyst.api.environment.message import Message, Request, Signal, ComponentState, Timeout
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.plugins import PluginOutcome, EnvironmentPlugins
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import ActiveService, ActiveServiceDescription, ActiveServiceWrapper
from cyst.api.host.translator import Translator, TranslatorDescription
from cyst.api.network.node import Node
from cyst.api.utils.duration import secs
from cyst.api.environment.errors import ConfigurationError

AGENT_IP = IPAddress("10.0.0.2")
OTHER_IP = IPAddress("10.0.0.3")
TARGET_IP = IPAddress("10.0.0.4")

# What the services of a test do, in order
ORDER: List[str] = []


class Recorded(ActiveService):
    """An active service whose run() is given in its configuration. It records what it receives and what it does."""

    def __init__(self, msg: EnvironmentMessaging, res: EnvironmentResources, id: str,
                 args: Optional[Dict[str, Any]]) -> None:
        self.msg = msg
        self.res = res
        self.id = id
        self.on_run = (args or {}).get("run")
        self.received: List[Message] = []
        self.run_called = 0

    async def run(self) -> None:
        self.run_called += 1
        ORDER.append(f"run {self.id}")
        if self.on_run:
            await self.on_run(self)
        ORDER.append(f"returned {self.id}")

    async def process_message(self, message: Message) -> None:
        ORDER.append(f"message {self.id}")
        self.received.append(message)

    def send_echo(self, ip: IPAddress, service: str) -> None:
        self.msg.send_message(self.msg.create_request(ip, service, self.res.action_store.get("cyst:test:echo_success")))

    def end_signals(self) -> List[Signal]:
        return [m for m in self.received if isinstance(m, Signal) and m.effect_origin == "__environment" and
                m.state in (ComponentState.FINISHED, ComponentState.LIMIT_EXCEEDED, ComponentState.TERMINATED,
                            ComponentState.CANCELLED)]


def scripted(name: str, node: str, **behaviour) -> ActiveServiceConfig:
    return ActiveServiceConfig(type="test_scripted", name=name, owner=name, access_level=AccessLevel.LIMITED,
                               configuration=behaviour, id=f"{node}.{name}")


def create_configuration(agent: Dict[str, Callable], other: Dict[str, Callable]) -> List:
    """The agent on node a, the other service on node b, and a web server on the target, all behind a router."""
    def node(id: str, ip: IPAddress, active: List, passive: List) -> NodeConfig:
        return NodeConfig(active_services=active, passive_services=passive, shell="", traffic_processors=[],
                          interfaces=[InterfaceConfig(ip, IPNetwork("10.0.0.0/24"))], id=id)

    web = PassiveServiceConfig(name="web", owner="www", version="1.0.0", local=False, access_level=AccessLevel.LIMITED)
    agent_node = node("a", AGENT_IP, [scripted("agent", "a", **agent)], [])
    other_node = node("b", OTHER_IP, [scripted("other", "b", **other)], [])
    target_node = node("target", TARGET_IP, [], [web])
    router = RouterConfig(interfaces=[InterfaceConfig(IPAddress("10.0.0.1"), IPNetwork("10.0.0.0/24"), index=i)
                                      for i in range(3)], traffic_processors=[], id="router")
    return [agent_node, other_node, target_node, router,
            ConnectionConfig(agent_node, 0, router, 0),
            ConnectionConfig(other_node, 0, router, 1),
            ConnectionConfig(target_node, 0, router, 2)]


class Wrapper(Recorded, ActiveServiceWrapper):
    """A wrapper that forwards everything, unless its configuration says `absorb`."""

    def __init__(self, msg, res, id, args) -> None:
        super().__init__(msg, res, id, args)
        self.absorb = (args or {}).get("absorb", False)
        self.wrapped: List[ActiveService] = []

    def wrap(self, service: ActiveService) -> None:
        ORDER.append(f"wrap {self.id}")
        self.wrapped.append(service)

    async def process_message(self, message: Message) -> None:
        await super().process_message(message)
        if self.wrapped and (not self.absorb or isinstance(message, Signal)):
            await self.wrapped[0].process_message(message)


def wrapper_cfg(name: str = "wrapper", **configuration) -> ActiveServiceConfig:
    return ActiveServiceConfig(type="test_wrapper", name=name, owner="root", access_level=AccessLevel.LIMITED,
                               configuration=configuration)


class WrapperTestCase(unittest.TestCase):

    def setUp(self) -> None:
        ORDER.clear()
        self._env: Optional[Environment] = None

    def tearDown(self) -> None:
        if self._env:
            self._env.control.cleanup(force=True)
            self._env.control.commit()

    def create(self) -> Environment:
        env = Environment.create()
        # Bypassing private guards, like test_run_loop.py does
        env._service_store.add_service(ActiveServiceDescription("test_scripted", "0.7.0", "A scripted service",
                                                                Recorded, frozenset()))
        env._service_store.add_service(ActiveServiceDescription("test_wrapper", "0.7.0", "A wrapper", Wrapper,
                                                                frozenset()))
        self._env = env
        return env

    def configure(self, agent: Optional[Dict[str, Callable]] = None, other: Optional[Dict[str, Callable]] = None,
                  wrapper: Optional[ActiveServiceConfig] = None,
                  agent_wrapper: Optional[ActiveServiceConfig] = None) -> Environment:
        """The run loop's configuration, with a wrapper for the other service (and for the agent)."""
        env = self.create()
        configuration = create_configuration(agent or {}, other or {})
        configuration[0].active_services[0].wrapper = agent_wrapper
        configuration[1].active_services[0].wrapper = wrapper if wrapper is not None else wrapper_cfg()
        env.configure(*configuration)
        env.control.init()
        return env

    def service(self, id: str) -> Any:
        return self._env.infrastructure.service_store.get_active_service(id)


class ConfiguredTest(WrapperTestCase):

    def test_0000_wrap_then_the_wrapper_runs_first(self):
        self.configure()
        self._env.control.run()

        wrapper, other = self.service("b.wrapper"), self.service("b.other")
        self.assertEqual(wrapper.wrapped, [other])
        b = [entry for entry in ORDER if entry.endswith(("b.wrapper", "b.other"))]
        self.assertEqual(b[:5], ["wrap b.wrapper", "run b.wrapper", "returned b.wrapper", "run b.other",
                                 "returned b.other"])

    def test_0001_a_message_for_the_wrapped_service_goes_to_the_wrapper(self):
        async def run(s: Recorded):
            s.send_echo(OTHER_IP, "other")

        self.configure(agent={"run": run})
        self._env.control.run()

        [request] = [m for m in self.service("b.wrapper").received if isinstance(m, Request)]
        self.assertEqual([m for m in self.service("b.other").received if isinstance(m, Request)], [request])

    def test_0002_the_wrapper_can_absorb_a_message(self):
        async def run(s: Recorded):
            s.send_echo(OTHER_IP, "other")

        self.configure(agent={"run": run}, wrapper=wrapper_cfg(absorb=True))
        self._env.control.run()

        self.assertEqual(len([m for m in self.service("b.wrapper").received if isinstance(m, Request)]), 1)
        self.assertEqual([m for m in self.service("b.other").received if isinstance(m, Request)], [])

    def test_0003_messages_are_held_until_both_runs_return(self):
        async def slow_run(s: Recorded):
            await asyncio.sleep(0.1)

        async def run(s: Recorded):
            s.send_echo(OTHER_IP, "other")

        self.configure(agent={"run": run}, other={"run": slow_run})
        self._env.control.run()

        self.assertLess(ORDER.index("returned b.other"), ORDER.index("message b.wrapper"))

    def test_0004_the_end_signal_goes_through_the_wrapper(self):
        self.configure()
        self._env.control.run()

        [signal] = self.service("b.wrapper").end_signals()
        self.assertEqual(len(self.service("b.other").end_signals()), 1)
        self.assertIs(self.service("b.other").end_signals()[0], signal)

    def test_0005_a_message_for_the_wrapper_is_its_own(self):
        async def run(s: Recorded):
            s.send_echo(OTHER_IP, "wrapper")

        self.configure(agent={"run": run}, wrapper=wrapper_cfg(absorb=True))
        self._env.control.run()

        self.assertEqual(len([m for m in self.service("b.wrapper").received if isinstance(m, Request)]), 1)
        self.assertEqual([m for m in self.service("b.other").received if isinstance(m, Request)], [])

    def test_0006_a_timeout_goes_to_the_service_that_set_it(self):
        async def run(s: Recorded):
            s.res.clock.timeout(s, secs(1))

        self.configure(other={"run": run}, wrapper=wrapper_cfg(absorb=True))
        self._env.control.run()

        self.assertEqual(len([m for m in self.service("b.other").received if isinstance(m, Timeout)]), 1)
        self.assertEqual([m for m in self.service("b.wrapper").received if isinstance(m, Timeout)], [])

    def test_0007_a_wrapper_configuration_is_one_per_node(self):
        shared = wrapper_cfg()
        self.configure(wrapper=shared, agent_wrapper=shared)
        self._env.control.run()

        self.assertEqual(self.service("a.wrapper").wrapped, [self.service("a.agent")])
        self.assertEqual(self.service("b.wrapper").wrapped, [self.service("b.other")])

    def test_0008_a_wrapper_with_a_wrapper_is_refused(self):
        env = self.create()
        configuration = create_configuration({}, {})
        configuration[1].active_services[0].wrapper = ActiveServiceConfig(
            type="test_wrapper", name="outer", owner="root", access_level=AccessLevel.LIMITED, wrapper=wrapper_cfg())

        with self.assertRaisesRegex(ValueError, "one level deep"):
            env.configure(*configuration)
        self.assertEqual(env.control.state, EnvironmentState.CREATED)
        self.assertIsNone(self.service("b.other"))

    def test_0009_a_wrapper_must_implement_the_interface(self):
        env = self.create()
        configuration = create_configuration({}, {})
        configuration[1].active_services[0].wrapper = ActiveServiceConfig(
            type="test_scripted", name="wrapper", owner="root", access_level=AccessLevel.LIMITED)

        # A configuration error, naming both services; the runtime wrap_active_service() raises TypeError instead
        with self.assertRaisesRegex(ConfigurationError, "'b.wrapper' of the service 'b.other'.*ActiveServiceWrapper"):
            env.configure(*configuration)
        self.assertEqual(env.control.state, EnvironmentState.CREATED)

    def test_0010_a_traffic_processor_cant_have_a_wrapper(self):
        env = self.create()
        configuration = create_configuration({}, {})
        router: RouterConfig = configuration[3]
        router.traffic_processors = [ActiveServiceConfig(type="test_scripted", name="tp", owner="root",
                                                         access_level=AccessLevel.LIMITED, wrapper=wrapper_cfg())]

        with self.assertRaisesRegex(ValueError, "traffic processor"):
            env.configure(*configuration)

    def test_0011_a_fault_in_wrap_ends_the_run_and_the_service_doesnt_run(self):
        self.configure()
        with mock.patch.object(Wrapper, "wrap", side_effect=RuntimeError("boom in wrap")):
            state = self._env.control.run()[1]

        self.assertEqual(state, EnvironmentState.TERMINATED)
        self.assertEqual(self.service("b.other").run_called, 0)


class RuntimeTest(WrapperTestCase):

    def spawn(self, node_id: str = "b", wrap: bool = True) -> List:
        """Creates a service and a wrapper on a node, joined at once."""
        configuration = self._env.configuration
        node = configuration.general.get_object_by_id(node_id, Node)
        service = configuration.service.create_active_service("test_scripted", "late", "late", node, id="b.late")
        wrapper = configuration.service.create_active_service("test_wrapper", "late", "__wrapper", node)
        configuration.node.add_service(node, service, wrapper)
        if wrap:
            configuration.service.wrap_active_service(wrapper, service)
        return [wrapper, service]

    def test_0000_a_pair_created_during_the_run(self):
        pair = []

        async def run(s: Recorded):
            s.res.clock.timeout(lambda m: pair.extend(self.spawn()), secs(1))

        self.configure(agent={"run": run})
        self._env.control.run()

        wrapper, service = (s.active_service for s in pair)
        self.assertEqual(wrapper.wrapped, [service])
        late = [entry for entry in ORDER if entry.endswith(("b.wrapper_0", "b.late"))]
        self.assertEqual(late[:5], ["wrap b.wrapper_0", "run b.wrapper_0", "returned b.wrapper_0", "run b.late",
                                    "returned b.late"])
        self.assertIs(service.end_signals()[0], wrapper.end_signals()[0])

    def test_0001_a_started_service_cant_be_joined(self):
        pair, errors = [], []

        def join(m):
            try:
                self._env.configuration.service.wrap_active_service(*pair)
            except RuntimeError as e:
                errors.append(str(e))

        async def run(s: Recorded):
            s.res.clock.timeout(lambda m: pair.extend(self.spawn(wrap=False)), secs(1))
            s.res.clock.timeout(join, secs(2))

        self.configure(agent={"run": run})
        self._env.control.run()

        self.assertEqual(len(errors), 1)
        self.assertIn("already started", errors[0])

    def test_0002_what_cant_be_joined(self):
        self.configure()
        configuration = self._env.configuration
        a = configuration.general.get_object_by_id("a", Node)
        b = configuration.general.get_object_by_id("b", Node)
        on_a = configuration.service.create_active_service("test_wrapper", "x", "w", a)
        on_b = configuration.service.create_active_service("test_scripted", "x", "s", b)
        wrapper = configuration.service.create_active_service("test_wrapper", "x", "w", b)
        configuration.node.add_service(a, on_a)
        configuration.node.add_service(b, on_b, wrapper)

        with self.assertRaisesRegex(ValueError, "same node"):
            configuration.service.wrap_active_service(on_a, on_b)
        with self.assertRaisesRegex(ValueError, "itself"):
            configuration.service.wrap_active_service(wrapper, wrapper)
        with self.assertRaisesRegex(TypeError, "ActiveServiceWrapper"):
            configuration.service.wrap_active_service(on_b, wrapper)
        configuration.service.wrap_active_service(wrapper, on_b)
        with self.assertRaisesRegex(ValueError, "one level deep"):
            configuration.service.wrap_active_service(wrapper, on_b)
        web = configuration.general.get_object_by_id("target", Node).services["web"]
        with self.assertRaisesRegex(ValueError, "passive"):
            configuration.service.wrap_active_service(wrapper, web)


# ----------------------------------------------------------------------------------------------------------------------
# Translators
# ----------------------------------------------------------------------------------------------------------------------
class Frames(Translator):

    def __init__(self, configuration: Optional[Dict[str, Any]]) -> None:
        self.configuration = configuration
        self.frames: List[str] = []

    def translate(self, message: Message) -> Any:
        self.frames.append(message.type.name)
        return list(self.frames)


class FakeEntryPoint:

    def __init__(self, name: str, target: Any) -> None:
        self.name = name
        self.target = target

    @property
    def value(self) -> str:
        return f"tests.translators:{self.name}"

    def load(self) -> Any:
        return self.target


def installed(*translators):
    def lookup(group: str):
        extra = [FakeEntryPoint(f"t{i}", t) for i, t in enumerate(translators)] if group == "cyst.translators" else []
        return list(entry_points(group=group)) + extra
    return mock.patch("cyst.core.environment.plugins.entry_points", side_effect=lookup)


class TranslatorTest(unittest.TestCase):

    def test_0000_each_lookup_is_a_new_instance(self):
        with installed(TranslatorDescription("frames", "1.0.0", "Stacks frames", Frames)):
            env = Environment.create()
        self.addCleanup(env.control.cleanup, True)

        first = env.resources.translator_store.get("frames", {"depth": 4})
        second = env.resources.translator_store.get("frames")

        self.assertIsInstance(first, Frames)
        self.assertIsNot(first, second)
        self.assertEqual(first.configuration, {"depth": 4})
        self.assertIsNone(env.resources.translator_store.get("unknown"))

    def test_0001_a_translator_without_a_version_is_refused(self):
        with installed(TranslatorDescription("frames", "", "Stacks frames", Frames)):
            report = EnvironmentPlugins.resolve()

        [entry] = report.entries["cyst.translators"]
        self.assertEqual(entry.outcome, PluginOutcome.REFUSED)


if __name__ == '__main__':
    unittest.main()
