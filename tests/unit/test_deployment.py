"""
Deployment hooks: what prepares the infrastructure of an active service before its run() is called, and releases it.

- a configured service's hook is the one its configuration names, checked: the service must require capabilities,
  and the hook must cover its type, provide them, and not be disabled. A service requiring capabilities must name a
  hook. Any failure, in the resolution or in deploy(), raises out of configure(), and nothing runs,
- a service created later gets the most specific suitable hook: an exact type beats a pattern, more literal
  characters beat fewer, fewer wildcards beat more; ties are narrowed by the capability preference, and a remaining
  tie is an error. The run's configurations give the settings. Any failure ends the run as TERMINATED,
- deploy() is awaited before the service's run(), with the run's ID and the service's ID,
- cleanup() tears down every successful deployment, then shuts every hook down; a failure there is only logged,
- one instance of each hook per environment.

The tests add fake entry points for hooks and services to the installed ones.
"""
import asyncio
import unittest

from dataclasses import dataclass
from importlib.metadata import entry_points
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest import mock

from cyst.api.configuration import NodeConfig, ActiveServiceConfig, AccessLevel, DeploymentHookConfiguration, \
    DeploymentHookRunConfig
from cyst.api.environment.control import EnvironmentState
from cyst.api.environment.environment import Environment
from cyst.api.environment.plugins import PluginOutcome, EnvironmentPlugins, CheckablePlugin
from cyst.api.host.deployment import DeploymentHook, DeploymentHookDescription, DeploymentHookError, \
    DeploymentHookResolutionError, DeploymentHookCleanupError
from cyst.api.host.service import ActiveService, ActiveServiceDescription, ActiveServiceWrapper
from cyst.api.network.node import Node
from cyst.api.environment.errors import ConfigurationError

from cyst.core.environment.deployment import Deployments
from cyst.core.environment.plugins import LivePlugins


# Everything the hooks and services do, in order
TRACE: List[Tuple] = []


class RecordingHook(DeploymentHook):

    def __init__(self, name: str, fail_deploy: bool = False, fail_teardown: bool = False, ready: Any = True) -> None:
        self.name = name
        self.fail_deploy = fail_deploy
        self.fail_teardown = fail_teardown
        # What check() returns, or an exception it raises
        self.ready = ready

    async def deploy(self, run_id: str, service_id: str, settings: Optional[Dict[str, Any]]) -> None:
        await asyncio.sleep(0)
        TRACE.append(("deploy", self.name, run_id, service_id, settings))
        if self.fail_deploy:
            raise DeploymentHookError(service_id, "the cluster is gone")

    async def check(self) -> bool:
        TRACE.append(("check", self.name))
        if isinstance(self.ready, BaseException):
            raise self.ready
        return self.ready

    async def teardown(self, run_id: str, service_id: Optional[str] = None) -> None:
        TRACE.append(("teardown", self.name, run_id, service_id))
        if self.fail_teardown:
            raise DeploymentHookCleanupError(service_id, "the pod is stuck")

    async def shutdown(self) -> None:
        TRACE.append(("shutdown", self.name))


class Agent(ActiveService):

    def __init__(self, id: str) -> None:
        self.id = id

    async def run(self) -> None:
        TRACE.append(("run", self.id))

    async def process_message(self, message) -> None:
        pass


class Wrapper(Agent, ActiveServiceWrapper):

    def wrap(self, service: ActiveService) -> None:
        TRACE.append(("wrap", self.id, service.id))


def hook(name: str, service_types: List[str], capabilities: List[str], **options) -> DeploymentHookDescription:
    return DeploymentHookDescription(name=name, version="1.0.0", description="A test hook",
                                     creation_fn=lambda: RecordingHook(name, **options),
                                     service_types=service_types, capabilities=capabilities)


def service(name: str, required: frozenset, cls: type = Agent) -> ActiveServiceDescription:
    return ActiveServiceDescription(name=name, version="1.0.0", description="A test agent",
                                    creation_fn=lambda msg, res, id, args: cls(id), required_capabilities=required)


@dataclass
class FakeEntryPoint:
    name: str
    target: Any

    @property
    def value(self) -> str:
        return f"tests.deployment:{self.name}"

    def load(self) -> Any:
        return self.target


CONTAINER = frozenset({"cyst.container"})


def installed(hooks: List[DeploymentHookDescription]):
    extra = {
        "cyst.deployment_hooks": [FakeEntryPoint(h.name, h) for h in hooks],
        "cyst.services": [FakeEntryPoint("test_agent", service("test_agent", CONTAINER)),
                          FakeEntryPoint("atk-agent", service("atk-agent", CONTAINER)),
                          FakeEntryPoint("test_plain", service("test_plain", frozenset())),
                          FakeEntryPoint("test_wrapper", service("test_wrapper", CONTAINER, Wrapper))],
    }

    def lookup(group: str):
        return list(entry_points(group=group)) + extra.get(group, [])
    return mock.patch("cyst.core.environment.plugins.entry_points", side_effect=lookup)


def agent(name: str, type: str = "test_agent", deployment_hook=None, wrapper=None) -> ActiveServiceConfig:
    return ActiveServiceConfig(type=type, name=name, owner="agent", access_level=AccessLevel.LIMITED,
                               deployment_hook=deployment_hook, wrapper=wrapper)


def node(*services: ActiveServiceConfig, id: str = "box") -> NodeConfig:
    return NodeConfig(active_services=list(services), passive_services=[], traffic_processors=[], shell="",
                      interfaces=[], id=id)


class DeploymentTestCase(unittest.TestCase):

    HOOKS = [hook("k8s", ["test_agent", "atk-*", "test_wrapper"], ["cyst.container", "cyst.kubernetes"]),
             hook("plain", ["test_plain"], ["cyst.container"])]

    def setUp(self) -> None:
        TRACE.clear()
        with installed(self.HOOKS):
            self._env = Environment.create()
        self.run_id = self._env.infrastructure.runtime_configuration.run_id

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def trace(self, kind: str) -> List[Tuple]:
        return [entry for entry in TRACE if entry[0] == kind]


class ConfiguredTest(DeploymentTestCase):

    def test_0000_a_named_hook_deploys_before_run(self):
        self._env.configure(node(agent("a", deployment_hook=DeploymentHookConfiguration("k8s", {"image": "x"}))))
        self._env.control.init()
        self._env.control.run()

        self.assertEqual(self.trace("deploy"), [("deploy", "k8s", self.run_id, "box.a", {"image": "x"})])
        self.assertLess(TRACE.index(self.trace("deploy")[0]), TRACE.index(("run", "box.a")))

    def test_0001_no_hook_for_a_service_requiring_nothing(self):
        self._env.configure(node(agent("p", type="test_plain")))
        self._env.control.init()
        self._env.control.run()

        self.assertEqual(self.trace("deploy"), [])
        self.assertIn(("run", "box.p"), TRACE)

    def test_0002_the_named_hook_is_checked(self):
        cases = [
            (agent("p", type="test_plain", deployment_hook=DeploymentHookConfiguration("plain")), "requires no"),
            (agent("a", deployment_hook=DeploymentHookConfiguration("plain")), "doesn't cover"),
            (agent("a", deployment_hook=DeploymentHookConfiguration("missing")), "not installed"),
            (agent("a"), "No deployment hook provides"),
        ]
        for config, reason in cases:
            with self.subTest(reason=reason):
                with installed(self.HOOKS):
                    env = Environment.create()
                try:
                    with self.assertRaisesRegex(DeploymentHookResolutionError, reason):
                        env.configure(node(config))
                    self.assertEqual(env.control.state, EnvironmentState.CREATED)
                finally:
                    env.control.cleanup(force=True)
        self.assertEqual(self.trace("deploy"), [])

    def test_0003_a_hook_lacking_a_capability_or_disabled(self):
        lacking = hook("docker", ["test_agent"], ["cyst.docker"])
        with installed([*self.HOOKS, lacking]):
            env = Environment.create()
        try:
            with self.assertRaisesRegex(DeploymentHookResolutionError, "doesn't provide what"):
                env.configure(node(agent("a", deployment_hook=DeploymentHookConfiguration("docker"))))
        finally:
            env.control.cleanup(force=True)

        with self.assertRaisesRegex(DeploymentHookResolutionError, "disabled"):
            self._env.configure(node(agent("a", deployment_hook=DeploymentHookConfiguration("k8s"))),
                                DeploymentHookRunConfig(disabled_hooks=["k8s"]))

    def test_0004_a_failed_deploy_raises_and_the_others_are_released(self):
        hooks = [hook("k8s", ["test_agent"], ["cyst.container"]),
                 hook("broken", ["test_agent"], ["cyst.container"], fail_deploy=True)]
        with installed(hooks):
            env = Environment.create()
        run_id = env.infrastructure.runtime_configuration.run_id

        with self.assertRaises(DeploymentHookError):
            env.configure(node(agent("a", deployment_hook=DeploymentHookConfiguration("k8s")),
                               agent("b", deployment_hook=DeploymentHookConfiguration("broken"))))
        self.assertEqual(env.control.state, EnvironmentState.CREATED)
        self.assertNotIn(("run", "box.a"), TRACE)

        env.control.cleanup(force=True)
        # Only the successful deployment is torn down, then every hook shuts down
        self.assertEqual(self.trace("teardown"), [("teardown", "k8s", run_id, "box.a")])
        self.assertEqual(sorted(self.trace("shutdown")), [("shutdown", "broken"), ("shutdown", "k8s")])

    def test_0005_services_can_share_a_hook_configuration(self):
        shared = DeploymentHookConfiguration("k8s", {"image": "shared"})
        self._env.configure(shared, node(agent("a", deployment_hook=shared.ref),
                                         agent("b", deployment_hook=shared.ref)))

        self.assertEqual(sorted(entry[3] for entry in self.trace("deploy")), ["box.a", "box.b"])
        self.assertTrue(all(entry[4] == {"image": "shared"} for entry in self.trace("deploy")))

    def test_0006_one_run_configuration_per_call(self):
        with self.assertRaisesRegex(ValueError, "at most one"):
            self._env.configure(node(), DeploymentHookRunConfig(), DeploymentHookRunConfig())

    def test_0007_a_wrapper_and_its_service_are_both_deployed_before_wrap(self):
        k8s = DeploymentHookConfiguration("k8s")
        self._env.configure(node(agent("a", deployment_hook=k8s,
                                       wrapper=agent("w", type="test_wrapper", deployment_hook=k8s))))
        self._env.control.init()
        self._env.control.run()

        self.assertEqual(sorted(entry[3] for entry in self.trace("deploy")), ["box.a", "box.w"])
        self.assertLess(max(TRACE.index(entry) for entry in self.trace("deploy")),
                        TRACE.index(("wrap", "box.w", "box.a")))
        self.assertLess(TRACE.index(("run", "box.w")), TRACE.index(("run", "box.a")))


class ConfigureOnceTest(DeploymentTestCase):

    def test_0000_a_wrapper_type_that_isnt_one_deploys_nothing(self):
        k8s = DeploymentHookConfiguration("k8s")
        with self.assertRaisesRegex(ConfigurationError, "ActiveServiceWrapper"):
            self._env.configure(node(agent("a", deployment_hook=k8s, wrapper=agent("w", deployment_hook=k8s))))

        self.assertEqual(self._env.control.state, EnvironmentState.CREATED)
        self.assertEqual(self.trace("deploy"), [])

    def test_0001_a_second_configure_is_refused(self):
        self._env.configure(node(agent("a", deployment_hook=DeploymentHookConfiguration("k8s"))))

        with self.assertRaisesRegex(RuntimeError, "only once"):
            self._env.configure(node(agent("b", deployment_hook=DeploymentHookConfiguration("k8s")), id="other"))

        # The first configuration stands, and nothing of the second was deployed
        self.assertEqual([entry[3] for entry in self.trace("deploy")], ["box.a"])
        self.assertIsNone(self._env.infrastructure.service_store.get_active_service("other.b"))

    def test_0002_also_after_a_failed_one(self):
        with self.assertRaises(ConfigurationError):
            self._env.configure(node(agent("a", deployment_hook=DeploymentHookConfiguration("missing"))))

        with self.assertRaisesRegex(RuntimeError, "only once"):
            self._env.configure(node(agent("a", deployment_hook=DeploymentHookConfiguration("k8s"))))


class SpawnedTest(DeploymentTestCase):

    def spawn(self, type: str = "atk-agent", *config) -> Tuple:
        self._env.configure(node(), *config)
        self._env.control.init()
        box = self._env.configuration.general.get_object_by_id("box", Node)
        self._env.configuration.service.create_active_service(type, "agent", "spawned", box)
        return self._env.control.run()

    def test_0000_a_created_service_is_deployed_before_run(self):
        outcome = self.spawn("atk-agent", DeploymentHookRunConfig(configurations=[
            DeploymentHookConfiguration("k8s", {"image": "y"})]))

        self.assertEqual(outcome[1], EnvironmentState.COMPLETED)
        self.assertEqual(self.trace("deploy"), [("deploy", "k8s", self.run_id, "box.spawned", {"image": "y"})])
        self.assertLess(TRACE.index(self.trace("deploy")[0]), TRACE.index(("run", "box.spawned")))

    def test_0001_a_failure_terminates_the_run(self):
        # No hook covers what the service requires
        outcome = self.spawn("atk-agent", DeploymentHookRunConfig(disabled_hooks=["k8s"]))

        self.assertEqual(outcome[1], EnvironmentState.TERMINATED)
        self.assertIsInstance(outcome[2].termination.exception, DeploymentHookResolutionError)
        self.assertNotIn(("run", "box.spawned"), TRACE)

    def test_0002_a_service_requiring_nothing_gets_no_hook(self):
        outcome = self.spawn("test_plain")

        self.assertEqual(outcome[1], EnvironmentState.COMPLETED)
        self.assertEqual(self.trace("deploy"), [])

    def test_0003_releases_tear_down_then_shut_down(self):
        self.spawn("atk-agent")
        self._env.control.cleanup()

        self.assertEqual(self.trace("teardown"), [("teardown", "k8s", self.run_id, "box.spawned")])
        self.assertLess(TRACE.index(self.trace("teardown")[0]), TRACE.index(("shutdown", "k8s")))
        # Released once
        self._env.control.cleanup()
        self.assertEqual(len(self.trace("teardown")), 1)

    def test_0005_a_created_pair_is_deployed_before_wrap(self):
        self._env.configure(node())
        self._env.control.init()
        configuration = self._env.configuration
        box = configuration.general.get_object_by_id("box", Node)
        service = configuration.service.create_active_service("atk-agent", "agent", "spawned", box)
        wrapper = configuration.service.create_active_service("test_wrapper", "agent", "wrapper", box)
        configuration.node.add_service(box, service, wrapper)
        configuration.service.wrap_active_service(wrapper, service)

        self.assertEqual(self._env.control.run()[1], EnvironmentState.COMPLETED)
        self.assertEqual(sorted(entry[3] for entry in self.trace("deploy")), ["box.spawned", "box.wrapper"])
        self.assertLess(max(TRACE.index(entry) for entry in self.trace("deploy")),
                        TRACE.index(("wrap", "box.wrapper", "box.spawned")))

    def test_0004_a_failed_teardown_is_logged_and_changes_nothing(self):
        with installed([hook("k8s", ["atk-*"], ["cyst.container"], fail_teardown=True)]):
            env = Environment.create()
        env.configure(node())
        env.control.init()
        box = env.configuration.general.get_object_by_id("box", Node)
        env.configuration.service.create_active_service("atk-agent", "agent", "spawned", box)
        env.control.run()

        with self.assertLogs("system", "ERROR") as logs:
            self.assertEqual(env.control.cleanup()[:2], (True, EnvironmentState.COMPLETED))
        self.assertIn("box.spawned", "\n".join(logs.output))
        self.assertIn(("shutdown", "k8s"), TRACE)
        env.control.commit()


class SelectionTest(unittest.TestCase):
    """The selection of a hook for a service created during the run, without an environment."""

    def resolve(self, hooks: List[DeploymentHookDescription], required=CONTAINER, service_type: str = "atk-agent",
                **run_config) -> Optional[Tuple[str, Any]]:
        return Deployments(hooks, LivePlugins()).resolve_spawned("box.a", service_type, required,
                                                  DeploymentHookRunConfig(**run_config))

    def test_0000_the_most_specific_hook(self):
        cases = [(["*-agent"], ["atk-agent"]),  # an exact type beats a pattern
                 (["*atk-*"], ["atk-*"])]        # equal literals, fewer wildcards
        for a, b in cases:
            with self.subTest(a=a, b=b):
                selected = self.resolve([hook("A", a, ["cyst.container"]), hook("B", b, ["cyst.container"])])
                self.assertEqual(selected[0], "B")

    def test_0001_a_disabled_hook_is_skipped(self):
        selected = self.resolve([hook("A", ["atk-agent"], ["cyst.container"]),
                                 hook("B", ["*-agent"], ["cyst.container"])], disabled_hooks=["A"])

        self.assertEqual(selected[0], "B")

    def test_0002_the_capability_preference_breaks_ties(self):
        hooks = [hook("A", ["atk-*"], ["cyst.container", "cyst.kubernetes"]),
                 hook("B", ["*gent"], ["cyst.container", "cyst.kubernetes", "vendor.gpu-pool"]),
                 hook("C", ["at*nt"], ["cyst.container", "cyst.docker"])]
        selected = self.resolve(hooks, capability_preference=["cyst.kubernetes", "vendor.gpu-pool"])

        self.assertEqual(selected[0], "B")

    def test_0003_a_remaining_tie_is_an_error(self):
        hooks = [hook("A", ["atk-*"], ["cyst.container"]), hook("B", ["*gent"], ["cyst.container"])]

        with self.assertRaisesRegex(DeploymentHookResolutionError, "equally suitable"):
            self.resolve(hooks)

    def test_0004_a_hook_must_provide_everything_required(self):
        hooks = [hook("A", ["*-agent"], ["cyst.container", "vendor.gpu"]), hook("B", ["atk-agent"], ["cyst.container"])]

        self.assertEqual(self.resolve(hooks, frozenset({"cyst.container", "vendor.gpu"}))[0], "A")
        with self.assertRaisesRegex(DeploymentHookResolutionError, "vendor.gpu"):
            self.resolve(hooks, frozenset({"cyst.container", "vendor.gpu"}), disabled_hooks=["A"])

    def test_0005_nothing_required_selects_nothing(self):
        self.assertIsNone(self.resolve([hook("A", ["atk-agent"], ["cyst.container"])], frozenset()))

    def test_0006_settings_from_the_run_configuration(self):
        hooks = [hook("k8s", ["*-agent"], ["cyst.container"])]
        general = DeploymentHookConfiguration("k8s", {"image": "general"})
        for_defense = DeploymentHookConfiguration("k8s", {"image": "defense"}, service_types=["def-agent"])
        for_agents = DeploymentHookConfiguration("k8s", {"image": "agents"}, service_types=["*-agent"])
        for_attack = DeploymentHookConfiguration("k8s", {"image": "attack"}, service_types=["atk-agent"])

        # The entry covering the type; without one, no settings
        self.assertEqual(self.resolve(hooks, configurations=[for_defense, general])[1], {"image": "general"})
        self.assertIsNone(self.resolve(hooks, configurations=[for_defense])[1])
        # Overlapping entries are an error only for the types they both cover
        self.assertEqual(self.resolve(hooks, service_type="def-agent", configurations=[for_agents, for_attack])[1],
                         {"image": "agents"})
        with self.assertRaisesRegex(DeploymentHookResolutionError, "2 configurations"):
            self.resolve(hooks, configurations=[for_agents, for_attack])

    def test_0007_one_instance_of_each_hook(self):
        created = []

        def create():
            created.append(1)
            return RecordingHook("k8s")
        description = DeploymentHookDescription("k8s", "1.0.0", "Counts its instances", create, ["*"],
                                                ["cyst.container"])
        deployments = Deployments([description], LivePlugins())
        deployments.resolve_spawned("box.a", "atk-agent", CONTAINER, DeploymentHookRunConfig())
        deployments.resolve_spawned("box.b", "atk-agent", CONTAINER, DeploymentHookRunConfig())

        self.assertEqual(len(created), 1)


class CheckTest(DeploymentTestCase):

    HOOKS = [hook("up", ["test_agent"], ["cyst.container"]),
             hook("down", ["test_agent"], ["cyst.container"], ready=False),
             hook("broken", ["test_agent"], ["cyst.container"], ready=ConnectionError("no route to the cluster"))]

    def test_0000_every_hook_is_checked(self):
        with self.assertLogs("system", "ERROR") as logs:
            results = self._env.plugins.check("cyst.deployment_hooks")

        self.assertEqual(results, {"cyst.deployment_hooks": {"up": True, "down": False, "broken": False}})
        self.assertIn("no route to the cluster", "\n".join(logs.output))

    def test_0001_only_checkable_plugins_are_in_the_result(self):
        # Of the installed plugins, only the hooks implement CheckablePlugin
        results = self._env.plugins.check()

        self.assertEqual(list(results), ["cyst.deployment_hooks"])
        self.assertEqual(self._env.plugins.check("cyst.models"), {})

    def test_0002_an_unknown_group_is_refused(self):
        with self.assertRaisesRegex(ValueError, "not a plugin group"):
            self._env.plugins.check("cyst.hooks")

    def test_0003_not_during_run_and_not_after_cleanup(self):
        errors = []

        async def check_during_run(s):
            try:
                self._env.plugins.check()
            except RuntimeError as e:
                errors.append(str(e))

        # A behavioral model, or anything in the run, can't check
        self._env.configure(node())
        self._env.control.init()
        with mock.patch.object(Agent, "run", check_during_run):
            box = self._env.configuration.general.get_object_by_id("box", Node)
            self._env.configuration.service.create_active_service("test_plain", "agent", "plain", box)
            self._env.control.run()
        self.assertEqual(len(errors), 1)
        self.assertIn("during run()", errors[0])

        self._env.control.cleanup()
        with self.assertRaisesRegex(RuntimeError, "cleaned up"):
            self._env.plugins.check()

    def test_0004_a_model_is_checked_if_it_implements_the_interface(self):
        class Model(CheckablePlugin):
            async def check(self) -> bool:
                return False

        # Bypassing private guards, like test_run_loop.py does
        self._env._behavioral_models["test_checked"] = Model()

        self.assertEqual(self._env.plugins.check("cyst.models"), {"cyst.models": {"test_checked": False}})

    def test_0005_the_loaded_plugins(self):
        hooks = {entry.description.name for entry in self._env.plugins.loaded.entries["cyst.deployment_hooks"]}

        self.assertTrue({"up", "down", "broken"} <= hooks)


class LoadingTest(unittest.TestCase):

    def report(self, description: DeploymentHookDescription):
        with installed([description]):
            report = EnvironmentPlugins.resolve()
        [entry] = [e for e in report.entries["cyst.deployment_hooks"] if e.description is description]
        return entry

    def test_0000_own_settings_must_be_a_well_formed_schema(self):
        good = hook("good", ["*"], ["cyst.container"])
        good.own_settings = {"type": "object", "properties": {"endpoint": {"type": "string"}}}
        # Declaring a property required breaks the hook's contract, but it is not cyst-core's to check
        required = hook("required", ["*"], ["cyst.container"])
        required.own_settings = {"type": "object", "required": ["endpoint"]}
        malformed = hook("malformed", ["*"], ["cyst.container"])
        malformed.own_settings = {"type": "no such type"}

        self.assertEqual(self.report(good).outcome, PluginOutcome.KEPT)
        self.assertEqual(self.report(required).outcome, PluginOutcome.KEPT)
        entry = self.report(malformed)
        self.assertEqual(entry.outcome, PluginOutcome.REFUSED)
        self.assertIn("JSON Schema", entry.reason)

    def test_0001_capabilities_are_opaque(self):
        odd = hook("odd", ["*"], ["cyst.container", "CYST.Bad", "cyst.not-a-platform-term"])

        self.assertEqual(self.report(odd).outcome, PluginOutcome.KEPT)


if __name__ == '__main__':
    unittest.main()
