"""
The run loop.

- simulated time advances only when no environment task is in progress, nothing is due, and no external operation in
  flight has reached its deadline; a task awaiting something foreign is in progress, so it holds the clock, a task
  awaiting an environment-owned future (a response, a delay, a resource result) is blocked and doesn't,
- everything due at a time happens before time moves past it, in no guaranteed order,
- an external operation's duration is a minimum completion time: the result is delivered no earlier than its deadline and
  no earlier than completion, and time doesn't move past the deadline while the operation is in flight,
- the run completes when nothing is in progress, scheduled, or in flight; tasks a service starts itself don't keep it
  alive,
- stops are signals: the run moves to the requested state without unnecessary delay; under a time limit, the clock
  doesn't move past the limit,
- a fault during the run makes the outcome TERMINATED, also when detected only at the end; a fault in the end phase
  doesn't change it; a pause doesn't sweep for unretrieved exceptions,
- the outcome is COMPLETED, LIMIT_EXCEEDED, TERMINATED or CANCELLED; details name the exceeded limit or carry the
  exception; a fault before a cancel or a limit dominates it,
- at the end, every active service gets the end signal once, what it sends in reaction isn't delivered, and whatever is
  left is cancelled,
- run() sets RUNNING at once; each service's run() is started once, also for services created mid-run; messages for a
  service are held until its run() has returned,
- a timeout for an active service is a message for it like any other: delivered to its process_message, awaited, held
  until its run() has returned, and a fault in it is a fault.

Most tests use a scripted service whose run() and process_message() are given as coroutines in its configuration. The
lifecycle calls, the limits, cleanup(), signal handlers and the runtime settings are tested at the end (LifecycleTest
and on), against the cyst-core interface the platform specifies (CCI).
"""
import asyncio
import os
import signal
import threading
import time
import unittest
from unittest import mock
from typing import Any, Callable, Dict, List, Optional, Tuple

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, RouterConfig, PassiveServiceConfig, ActiveServiceConfig, \
    InterfaceConfig, ConnectionConfig, AccessLevel
from cyst.api.environment.control import EnvironmentState, AuxiliaryInfo, TerminationDetail
from cyst.api.environment.environment import Environment
from cyst.api.environment.external import ResourceDriver, ResourceDescription
from cyst.api.environment.message import Message, Request, Response, Signal, Status, StatusOrigin, \
    StatusValue, ComponentState, Timeout
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.platform_specification import PlatformSpecification, PlatformType
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import ActiveService, ActiveServiceDescription, Service
from cyst.api.logic.action import ActionDescription, ActionType
from cyst.api.network.node import Node
from cyst.api.utils.duration import Duration, secs
from cyst.core.environment.external_resources import ExternalResourcesImpl
from cyst.core.environment.run_loop import SignalReceived

AGENT_IP = IPAddress("10.0.0.2")
OTHER_IP = IPAddress("10.0.0.3")
TARGET_IP = IPAddress("10.0.0.4")


# ----------------------------------------------------------------------------------------------------------------------
# A scripted service
# ----------------------------------------------------------------------------------------------------------------------
class Scripted(ActiveService):
    """
    An active service whose behaviour is given in its configuration: `run` and `message` are coroutine functions taking
    the service (and the message). It records what it receives and a trace of what happened.
    """

    def __init__(self, msg: EnvironmentMessaging, res: EnvironmentResources, id: str,
                 args: Optional[Dict[str, Any]]) -> None:
        args = args or {}
        self.msg = msg
        self.res = res
        self.id = id
        self.on_run = args.get("run")
        self.on_message = args.get("message")
        self.received: List[Message] = []
        self.trace: List[str] = []
        self.run_called = 0
        self.run_returned = False
        self.state_during_run: Optional[EnvironmentState] = None
        self.tasks: List[asyncio.Task] = []

    async def run(self) -> None:
        self.run_called += 1
        self.trace.append("run")
        if self.on_run:
            await self.on_run(self)
        self.run_returned = True
        self.trace.append("run returned")

    async def process_message(self, message: Message) -> None:
        self.received.append(message)
        self.trace.append(f"message {message.type.name}")
        if self.on_message:
            await self.on_message(self, message)

    # Helpers for the scripts
    def now(self) -> float:
        return self.res.clock.current_time()

    def send(self, request: Request) -> Request:
        self.msg.send_message(request)
        return request

    def send_echo(self, ip: IPAddress = TARGET_IP, service: str = "web") -> Request:
        return self.send(self.msg.create_request(ip, service, self.res.action_store.get("cyst:test:echo_success")))

    def end_signals(self) -> List[Signal]:
        return [m for m in self.received if isinstance(m, Signal) and m.effect_origin == "__environment" and
                m.state in (ComponentState.FINISHED, ComponentState.LIMIT_EXCEEDED, ComponentState.TERMINATED,
                            ComponentState.CANCELLED)]


# ----------------------------------------------------------------------------------------------------------------------
# A composite action, and an external resource whose operations take as long as the test wants
# ----------------------------------------------------------------------------------------------------------------------
class FlowModel:
    """A behavioral model with one composite action: two echoes in parallel, then a delay of 3."""

    def __init__(self, env: Environment) -> None:
        self._env = env
        self._msg = env.messaging
        self._res = env.resources
        self._cam = env._cam
        self.completed_at: Optional[float] = None
        self._res.action_store.add(ActionDescription(
            id="flow:parallel", type=ActionType.COMPOSITE,
            platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST")],
            description="Two echoes in parallel, then a delay", parameters=[]))

    async def action_flow(self, message: Request) -> Tuple[Duration, Response]:
        echo = self._res.action_store.get("cyst:test:echo_success")
        first = self._msg.create_request(TARGET_IP, "web", echo, original_request=message)
        second = self._msg.create_request(TARGET_IP, "web", echo, original_request=message)
        responses = await asyncio.gather(self._cam.call_action(first), self._cam.call_action(second))
        await self._cam.delay(secs(3))
        self.completed_at = self._res.clock.current_time()
        return secs(0), self._msg.create_response(message, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS),
                                            content=[r.status.value for r in responses])

    async def action_effect(self, message: Request, node: Node):
        raise NotImplementedError

    async def action_components(self, message):
        return []


class SlowDriver(ResourceDriver):
    """A resource whose operations take `SlowDriver.real_duration` seconds of real time, and fail if `fail` is set."""

    real_duration = 0.0
    fail = False

    async def open(self, url, options) -> None:
        pass

    async def close(self) -> None:
        pass

    async def send(self, data, options) -> None:
        await asyncio.sleep(SlowDriver.real_duration)

    async def fetch(self, options) -> Optional[str]:
        await asyncio.sleep(SlowDriver.real_duration)
        if SlowDriver.fail:
            raise ConnectionError("the IDS is gone")
        return "data"


# ----------------------------------------------------------------------------------------------------------------------
# The environment
# ----------------------------------------------------------------------------------------------------------------------
def scripted(name: str, node: str, **behaviour) -> ActiveServiceConfig:
    return ActiveServiceConfig(type="test_scripted", name=name, owner=name, access_level=AccessLevel.LIMITED,
                               configuration=behaviour, id=f"{node}.{name}")


def create_configuration(agent: Dict[str, Callable], other: Dict[str, Callable]) -> List:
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


class RunLoopTestCase(unittest.TestCase):

    platform: Optional[PlatformSpecification] = None

    def setUp(self) -> None:
        self._env: Optional[Environment] = None

    def tearDown(self) -> None:
        if self._env:
            self._env.control.cleanup(force=True)
            self._env.control.commit()

    def configure(self, agent: Optional[Dict[str, Callable]] = None, other: Optional[Dict[str, Callable]] = None,
                  flows: bool = False, init: bool = True, **runtime) -> Environment:
        """
        :param runtime: Settings of the runtime configuration, e.g., max_running_time.
        """
        env = Environment.create(self.platform) if self.platform else Environment.create()
        # Bypassing private guards, like test_traffic_processing.py and test_resources.py do.
        env._service_store.add_service(ActiveServiceDescription("test_scripted", "0.7.0", "A scripted service", Scripted, frozenset()))
        for name, value in runtime.items():
            setattr(env._runtime_configuration, name, value)
        env.configure(*create_configuration(agent or {}, other or {}))
        if flows:
            self.flow_model = env._behavioral_models["flow"] = FlowModel(env)
        # Bypassing private guards: the drivers are plugins
        ExternalResourcesImpl.cast_from(env.resources.external)._descriptions["slow"] = ResourceDescription(
            "slow", "1.0.0", "A slow resource", SlowDriver)
        if init:
            env.control.init()
        self._env = env
        return env

    def service(self, id: str) -> Scripted:
        return self._env.infrastructure.service_store.get_active_service(id)

    @property
    def agent(self) -> Scripted:
        return self.service("a.agent")

    @property
    def other(self) -> Scripted:
        return self.service("b.other")

    def now(self) -> float:
        return self._env.resources.clock.current_time()


# ----------------------------------------------------------------------------------------------------------------------
# Time
# ----------------------------------------------------------------------------------------------------------------------
class TimeTest(RunLoopTestCase):

    def test_0000_a_foreign_wait_in_run_holds_the_clock(self):
        fired: List[float] = []

        async def run(s: Scripted):
            s.res.clock.timeout(lambda m: (fired.append(s.now()), (True, secs(0)))[1], secs(1))
            before = s.now()
            await asyncio.sleep(0.05)   # foreign: not the environment's
            s.trace.append(f"{before} -> {s.now()}")

        self.configure(agent={"run": run})
        self._env.control.run()

        self.assertIn("0.0 -> 0.0", self.agent.trace)
        self.assertEqual(fired, [1.0])

    def test_0001_a_foreign_wait_in_process_message_holds_the_clock(self):
        # An agent thinking with its own LLM client: the world waits.
        fired: List[float] = []
        seen: List[Tuple[float, float]] = []

        async def run(s: Scripted):
            s.send_echo()
            s.res.clock.timeout(lambda m: (fired.append(s.now()), (True, secs(0)))[1], secs(5))

        async def message(s: Scripted, m: Message):
            if isinstance(m, Response):
                before = s.now()
                await asyncio.sleep(0.05)
                seen.append((before, s.now()))

        self.configure(agent={"run": run, "message": message})
        self._env.control.run()

        [(before, after)] = seen
        self.assertEqual(before, after)
        self.assertLess(after, 5.0)
        self.assertEqual(fired, [5.0])

    def test_0002_everything_due_at_a_time_happens_before_time_moves(self):
        fired: List[Tuple[str, float]] = []

        async def run(s: Scripted):
            clock = s.res.clock

            def at_one(m):
                fired.append(("at one", s.now()))
                # Scheduled for now: still before time moves on.
                clock.timeout(lambda m: fired.append(("zero delay", s.now())), secs(0))

            clock.timeout(at_one, secs(1))
            clock.timeout(lambda m: fired.append(("also at one", s.now())), secs(1))
            clock.timeout(lambda m: (fired.append(("at two", s.now())), (True, secs(0)))[1], secs(2))

        self.configure(agent={"run": run})
        self._env.control.run()

        self.assertEqual(fired[-1], ("at two", 2.0))
        self.assertEqual(sorted(fired[:-1]), [("also at one", 1.0), ("at one", 1.0), ("zero delay", 1.0)])

    def test_0003_a_composite_flow_awaiting_its_own_subtasks_advances_time(self):
        # The flow awaits a gather of two call_actions: blocked, not in progress, so the responses and the delay come.
        responses: List[Response] = []

        async def run(s: Scripted):
            s.send(s.msg.create_request(TARGET_IP, "web", s.res.action_store.get("flow:parallel")))

        async def message(s: Scripted, m: Message):
            if isinstance(m, Response):
                responses.append(m)

        self.configure(agent={"run": run, "message": message}, flows=True)
        _, state, _ = self._env.control.run()

        self.assertEqual(state, EnvironmentState.COMPLETED)
        [response] = responses
        self.assertEqual(response.content, [StatusValue.SUCCESS, StatusValue.SUCCESS])
        self.assertGreaterEqual(self.flow_model.completed_at, 3.0)

    def test_0004_a_fractional_timeout_fires_at_its_time(self):
        fired: List[float] = []

        async def run(s: Scripted):
            s.res.clock.timeout(lambda m: (fired.append(s.now()), (True, secs(0)))[1], secs(0.5))

        self.configure(agent={"run": run})
        self._env.control.run()

        self.assertEqual(fired, [0.5])


class ExternalResourceTimeTest(RunLoopTestCase):

    def tearDown(self) -> None:
        SlowDriver.real_duration = 0.0
        SlowDriver.fail = False
        super().tearDown()

    def test_0000_delivered_at_its_minimum_duration(self):
        delivered: List[float] = []

        async def run(s: Scripted):
            await s.res.external.fetch("slow://anything", duration=secs(3))
            delivered.append(s.now())

        self.configure(agent={"run": run})
        self._env.control.run()

        self.assertEqual(delivered, [3.0])

    def test_0001_time_stops_at_the_deadline_until_the_operation_completes(self):
        # The I/O takes longer in real time than its minimum duration; a later event must not pull time past the
        # deadline while it is in flight.
        SlowDriver.real_duration = 0.2
        delivered: List[float] = []

        async def run(s: Scripted):
            s.res.clock.timeout(lambda m: (True, secs(0)), secs(10))
            await s.res.external.fetch("slow://anything", duration=secs(1))
            delivered.append(s.now())

        self.configure(agent={"run": run})
        self._env.control.run()

        self.assertEqual(delivered, [1.0])

    def test_0002_a_failure_raises_to_the_caller_at_the_deadline(self):
        SlowDriver.fail = True
        caught: List[Tuple[float, str]] = []

        async def run(s: Scripted):
            try:
                await s.res.external.fetch("slow://anything", duration=secs(2))
            except ConnectionError as e:
                caught.append((s.now(), str(e)))

        self.configure(agent={"run": run})

        self.assertEqual(self._env.control.run()[1], EnvironmentState.COMPLETED)
        self.assertEqual(caught, [(2.0, "the IDS is gone")])

    def test_0003_only_during_a_run(self):
        self.configure()

        with self.assertRaisesRegex(RuntimeError, "only during a run"):
            asyncio.run(self._env.resources.external.fetch("slow://anything"))


# ----------------------------------------------------------------------------------------------------------------------
# Completion
# ----------------------------------------------------------------------------------------------------------------------
class CompletionTest(RunLoopTestCase):

    def test_0000_an_idle_run_finishes(self):
        self.configure()

        self.assertEqual(self._env.control.run()[:2], (True, EnvironmentState.COMPLETED))

    def test_0001_a_run_in_progress_keeps_the_run_alive(self):
        async def run(s: Scripted):
            await asyncio.sleep(0.1)

        self.configure(agent={"run": run})
        self._env.control.run()

        self.assertTrue(self.agent.run_returned)

    def test_0002_a_services_own_task_doesnt_keep_the_run_alive(self):
        async def forever():
            await asyncio.Event().wait()

        async def run(s: Scripted):
            s.tasks.append(asyncio.get_running_loop().create_task(forever()))

        self.configure(agent={"run": run})

        self.assertEqual(self._env.control.run()[:2], (True, EnvironmentState.COMPLETED))


# ----------------------------------------------------------------------------------------------------------------------
# Stops
# ----------------------------------------------------------------------------------------------------------------------
class StopTest(RunLoopTestCase):

    def test_0000_the_clock_doesnt_move_past_the_time_limit(self):
        fired: List[float] = []

        async def run(s: Scripted):
            s.res.clock.timeout(lambda m: (fired.append(s.now()), (True, secs(0)))[1], secs(10))
            s.res.clock.timeout(lambda m: (fired.append(s.now()), (True, secs(0)))[1], secs(100))

        self.configure(agent={"run": run}, max_running_time=10)
        _, state, _ = self._env.control.run()

        self.assertNotEqual(state, EnvironmentState.PAUSED)
        self.assertEqual(self.now(), 10.0)
        # The instant at the limit is played in full.
        self.assertEqual(fired, [10.0])

    def test_0001_pause_and_resume(self):
        async def run(s: Scripted):
            s.send_echo()

        async def message(s: Scripted, m: Message):
            if isinstance(m, Response) and len([r for r in s.received if isinstance(r, Response)]) == 1:
                self._env.control.pause()
                s.send_echo()

        self.configure(agent={"run": run, "message": message})

        self.assertEqual(self._env.control.run()[:2], (True, EnvironmentState.PAUSED))
        self.assertEqual(self._env.control.run()[:2], (True, EnvironmentState.COMPLETED))
        self.assertEqual(len([m for m in self.agent.received if isinstance(m, Response)]), 2)

    def test_0002_cancel_from_a_service(self):
        async def run(s: Scripted):
            self._env.control.cancel()

        self.configure(agent={"run": run})

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.CANCELLED, AuxiliaryInfo()))
        [signal] = self.agent.end_signals()
        self.assertEqual(signal.state, ComponentState.CANCELLED)

    def test_0003_cancel_from_another_thread(self):
        # The run waits on an agent thinking; another thread asks it to stop.
        async def run(s: Scripted):
            await asyncio.sleep(1.0)

        self.configure(agent={"run": run})
        threading.Timer(0.1, self._env.control.cancel).start()
        started = time.time()

        self.assertEqual(self._env.control.run()[:2], (True, EnvironmentState.CANCELLED))
        self.assertLess(time.time() - started, 1.0)

    def test_0004_cancel_outside_a_run_is_refused(self):
        self.configure()

        self.assertEqual(self._env.control.cancel(), (False, EnvironmentState.INIT, AuxiliaryInfo()))
        self.assertEqual(self._env.control.run()[:2], (True, EnvironmentState.COMPLETED))


class FaultTest(RunLoopTestCase):

    def test_0000_a_fault_in_run(self):
        async def run(s: Scripted):
            raise RuntimeError("boom in run")

        self.configure(agent={"run": run})

        self.assertEqual(self._env.control.run()[:2], (True, EnvironmentState.TERMINATED))
        [signal] = self.other.end_signals()
        self.assertIn("boom in run", signal.effect_description)

    def test_0001_a_fault_in_process_message(self):
        async def run(s: Scripted):
            s.send_echo()

        async def message(s: Scripted, m: Message):
            if isinstance(m, Response):
                raise RuntimeError("boom in process_message")

        self.configure(agent={"run": run, "message": message})

        self.assertEqual(self._env.control.run()[:2], (True, EnvironmentState.TERMINATED))

    def test_0002_an_unretrieved_fault_in_a_services_own_task_is_found_at_the_end(self):
        # The service keeps a reference, so nothing reports the exception during the run; the end sweep does, and the
        # fault dominates the natural end.
        async def fail():
            raise RuntimeError("boom in own task")

        async def run(s: Scripted):
            s.tasks.append(asyncio.get_running_loop().create_task(fail()))

        self.configure(agent={"run": run})

        self.assertEqual(self._env.control.run()[:2], (True, EnvironmentState.TERMINATED))

    def test_0003_a_fault_the_service_handles_is_not_a_fault(self):
        async def fail():
            raise RuntimeError("handled")

        async def run(s: Scripted):
            task = asyncio.get_running_loop().create_task(fail())
            try:
                await task
            except RuntimeError:
                s.trace.append("handled")

        self.configure(agent={"run": run})

        self.assertEqual(self._env.control.run()[:2], (True, EnvironmentState.COMPLETED))
        self.assertIn("handled", self.agent.trace)

    def test_0004_a_fault_in_the_end_phase_doesnt_change_the_outcome(self):
        async def message(s: Scripted, m: Message):
            if isinstance(m, Signal):
                raise RuntimeError("boom in the end phase")

        self.configure(agent={"message": message})

        self.assertEqual(self._env.control.run()[:2], (True, EnvironmentState.COMPLETED))

    def test_0005_a_pause_doesnt_sweep(self):
        # The own task fails before the pause; after resuming, the service retrieves and handles it: no fault.
        async def fail():
            raise RuntimeError("handled after resume")

        async def run(s: Scripted):
            s.tasks.append(asyncio.get_running_loop().create_task(fail()))
            s.send_echo()

        async def message(s: Scripted, m: Message):
            if isinstance(m, Response):
                if not s.trace.count("paused"):
                    s.trace.append("paused")
                    self._env.control.pause()
                    s.send_echo()
                else:
                    try:
                        await s.tasks[0]
                    except RuntimeError:
                        s.trace.append("handled")

        self.configure(agent={"run": run, "message": message})

        self.assertEqual(self._env.control.run()[:2], (True, EnvironmentState.PAUSED))
        self.assertEqual(self._env.control.run()[:2], (True, EnvironmentState.COMPLETED))
        self.assertIn("handled", self.agent.trace)


# ----------------------------------------------------------------------------------------------------------------------
# The end of a run
# ----------------------------------------------------------------------------------------------------------------------
class EndTest(RunLoopTestCase):

    def test_0000_every_service_gets_the_end_signal_once(self):
        self.configure()
        self._env.control.run()

        for service in (self.agent, self.other):
            with self.subTest(service=service.id):
                [signal] = service.end_signals()
                self.assertEqual(signal.state, ComponentState.FINISHED)

    def test_0001_what_a_reaction_sends_is_not_delivered(self):
        async def message(s: Scripted, m: Message):
            if isinstance(m, Signal):
                s.send_echo(OTHER_IP, "other")

        self.configure(agent={"message": message})
        self._env.control.run()

        self.assertEqual([m for m in self.other.received if isinstance(m, Request)], [])

    def test_0002_what_is_left_is_cancelled(self):
        async def forever():
            await asyncio.Event().wait()

        async def run(s: Scripted):
            s.tasks.append(asyncio.get_running_loop().create_task(forever()))

        self.configure(agent={"run": run})
        self._env.control.run()

        self.assertTrue(self.agent.tasks[0].cancelled())

    def test_0003_run_after_the_end_is_refused(self):
        self.configure()
        self._env.control.run()

        self.assertEqual(self._env.control.run()[:2], (False, EnvironmentState.COMPLETED))
        self.assertEqual(len(self.agent.end_signals()), 1)

    def test_0004_the_virtual_duration_is_stored(self):
        async def run(s: Scripted):
            s.res.clock.timeout(lambda m: (True, secs(0)), secs(7))

        self.configure(agent={"run": run})
        self._env.control.run()
        self._env.control.cleanup(force=True)
        self._env.control.commit()

        self.assertEqual(self._env.infrastructure.statistics.end_time_virtual, 7.0)
        self._env.control.cleanup(force=True)
        self._env = None


# ----------------------------------------------------------------------------------------------------------------------
# States and services' run()
# ----------------------------------------------------------------------------------------------------------------------
class ServiceRunTest(RunLoopTestCase):

    def test_0000_running_from_the_start(self):
        async def run(s: Scripted):
            s.state_during_run = self._env.control.state

        self.configure(agent={"run": run})
        self._env.control.run()

        self.assertEqual(self.agent.state_during_run, EnvironmentState.RUNNING)

    def test_0001_run_is_called_once(self):
        async def run(s: Scripted):
            s.send_echo()

        async def message(s: Scripted, m: Message):
            if isinstance(m, Response):
                self._env.control.pause()

        self.configure(agent={"run": run, "message": message})
        self._env.control.run()
        self._env.control.run()

        self.assertEqual(self.agent.run_called, 1)

    def test_0002_messages_are_held_until_run_returns(self):
        async def slow_run(s: Scripted):
            await asyncio.sleep(0.1)

        async def run(s: Scripted):
            s.send_echo(OTHER_IP, "other")

        self.configure(agent={"run": run}, other={"run": slow_run})
        self._env.control.run()

        trace = self.other.trace
        self.assertIn("message REQUEST", trace)
        self.assertLess(trace.index("run returned"), trace.index("message REQUEST"))

    def test_0003_a_service_created_mid_run_is_started(self):
        async def late_run(s: Scripted):
            s.trace.append("late run")

        def create(m):
            configuration = self._env.configuration
            node = configuration.general.get_object_by_id("b", Node)
            service = configuration.service.create_active_service("test_scripted", "late", "late", node,
                                                                  configuration={"run": late_run}, id="b.late")
            configuration.node.add_service(node, service)

        async def run(s: Scripted):
            s.res.clock.timeout(create, secs(1))

        self.configure(agent={"run": run})
        self._env.control.run()

        late = self.service("b.late")
        self.assertEqual(late.run_called, 1)
        self.assertIn("late run", late.trace)

    def test_0004_a_fault_in_run_holds_its_messages_for_good(self):
        async def failing_run(s: Scripted):
            raise RuntimeError("boom in run")

        async def run(s: Scripted):
            s.send_echo(OTHER_IP, "other")

        self.configure(agent={"run": run}, other={"run": failing_run})

        self.assertEqual(self._env.control.run()[:2], (True, EnvironmentState.TERMINATED))
        self.assertEqual([m for m in self.other.received if isinstance(m, Request)], [])


# ----------------------------------------------------------------------------------------------------------------------
# Real time
# ----------------------------------------------------------------------------------------------------------------------
class RealTimeTest(RunLoopTestCase):

    platform = PlatformSpecification(PlatformType.REAL_TIME, "CYST")

    def test_0000_a_foreign_wait_doesnt_hold_real_time(self):
        # Time runs by itself: a timeout due while an agent thinks fires while it thinks.
        events: List[str] = []

        async def run(s: Scripted):
            s.send_echo()

        async def message(s: Scripted, m: Message):
            if isinstance(m, Response):
                events.append("thinking")
                s.res.clock.timeout(lambda m: (events.append("timeout"), (True, secs(0)))[1], secs(0.1))
                await asyncio.sleep(0.4)
                events.append("thought")

        self.configure(agent={"run": run, "message": message})
        self._env.control.run()

        self.assertEqual(events, ["thinking", "timeout", "thought"])


# ----------------------------------------------------------------------------------------------------------------------
# Timeouts for active services
# ----------------------------------------------------------------------------------------------------------------------
class ServiceTimeoutTest(RunLoopTestCase):

    def test_0000_delivered_to_process_message(self):
        async def run(s: Scripted):
            s.res.clock.timeout(s, secs(2), "a parameter")

        async def message(s: Scripted, m: Message):
            if isinstance(m, Timeout):
                await asyncio.sleep(0.01)
                s.trace.append(f"timeout {m.parameter} at {s.now()}")

        self.configure(agent={"run": run, "message": message})
        self._env.control.run()

        self.assertIn("timeout a parameter at 2.0", self.agent.trace)

    def test_0001_held_until_run_returns(self):
        async def run(s: Scripted):
            s.res.clock.timeout(s, secs(0))
            await asyncio.sleep(0.05)

        self.configure(agent={"run": run})
        self._env.control.run()

        trace = self.agent.trace
        self.assertLess(trace.index("run returned"), trace.index("message TIMEOUT"))

    def test_0002_a_fault_in_it_is_a_fault(self):
        async def run(s: Scripted):
            s.res.clock.timeout(s, secs(1))

        async def message(s: Scripted, m: Message):
            if isinstance(m, Timeout):
                raise RuntimeError("boom in a timeout")

        self.configure(agent={"run": run, "message": message})

        self.assertEqual(self._env.control.run()[:2], (True, EnvironmentState.TERMINATED))


# ----------------------------------------------------------------------------------------------------------------------
# The lifecycle calls (CCI)
# ----------------------------------------------------------------------------------------------------------------------
def chain(limit_sends: Optional[int] = None):
    """A script: send an echo, and another one after each successful response, up to limit_sends sends."""
    async def run(s: Scripted):
        s.send_echo()
        s.trace.append("sent")

    async def message(s: Scripted, m: Message):
        if isinstance(m, Response):
            if m.status.value == StatusValue.SUCCESS:
                if limit_sends is None or s.trace.count("sent") < limit_sends:
                    s.send_echo()
                    s.trace.append("sent")
            else:
                s.trace.append(f"refused {m.status.detail.name}")

    return {"run": run, "message": message}


def successes(service: Scripted) -> int:
    return len([m for m in service.received if isinstance(m, Response) and m.status.value == StatusValue.SUCCESS])


class LifecycleTest(RunLoopTestCase):

    def test_0000_init_again_succeeds(self):
        self.configure(init=False)

        self.assertEqual(self._env.control.init(), (True, EnvironmentState.INIT, AuxiliaryInfo()))
        self.assertEqual(self._env.control.init(), (True, EnvironmentState.INIT, AuxiliaryInfo()))

    def test_0001_calls_before_init_are_refused(self):
        self.configure(init=False)

        for call in (self._env.control.run, self._env.control.pause, self._env.control.cancel):
            with self.subTest(call=call.__name__):
                self.assertEqual(call(), (False, EnvironmentState.CREATED, AuxiliaryInfo()))

    def test_0002_a_natural_end_has_no_details(self):
        self.configure()

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.COMPLETED, AuxiliaryInfo()))

    def test_0003_calls_after_the_end_are_refused(self):
        self.configure()
        self._env.control.run()

        for call in (self._env.control.run, self._env.control.pause, self._env.control.cancel,
                     self._env.control.init):
            with self.subTest(call=call.__name__):
                self.assertEqual(call(), (False, EnvironmentState.COMPLETED, AuxiliaryInfo()))

    def test_0004_commit_outside_a_terminal_state_raises(self):
        errors = []

        async def run(s: Scripted):
            try:
                self._env.control.commit()
            except RuntimeError as e:
                errors.append(e)

        self.configure(agent={"run": run})

        with self.assertRaises(RuntimeError):
            self._env.control.commit()
        self._env.control.run()
        self.assertEqual(len(errors), 1)

    def test_0005_cancel_while_paused_ends_the_run_at_once(self):
        async def run(s: Scripted):
            self._env.control.pause()

        self.configure(agent={"run": run})

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.PAUSED, AuxiliaryInfo()))
        self.assertEqual(self._env.control.cancel(), (True, EnvironmentState.CANCELLED, AuxiliaryInfo()))
        self.assertEqual(self._env.control.state, EnvironmentState.CANCELLED)
        [signal] = self.agent.end_signals()
        self.assertEqual(signal.state, ComponentState.CANCELLED)
        self.assertEqual(signal.effect_parameters, {})

    def test_0006_a_fault_carries_its_exception(self):
        boom = RuntimeError("boom in run")

        async def run(s: Scripted):
            raise boom

        self.configure(agent={"run": run})

        self.assertEqual(self._env.control.run(),
                         (True, EnvironmentState.TERMINATED, AuxiliaryInfo(TerminationDetail(exception=boom))))
        [signal] = self.other.end_signals()
        self.assertEqual(signal.state, ComponentState.TERMINATED)
        self.assertEqual(signal.effect_parameters, {"exception": boom})

    def test_0007_a_fault_before_a_cancel_dominates_it(self):
        # The own task fails, unretrieved, before the cancellation: it is found at the end, and decides the outcome.
        boom = RuntimeError("boom before the cancel")

        async def fail():
            raise boom

        async def run(s: Scripted):
            s.tasks.append(asyncio.get_running_loop().create_task(fail()))
            await asyncio.sleep(0.01)
            self._env.control.cancel()

        self.configure(agent={"run": run})

        self.assertEqual(self._env.control.run(),
                         (True, EnvironmentState.TERMINATED, AuxiliaryInfo(TerminationDetail(exception=boom))))

    def test_0008_a_fault_after_the_stop_changes_nothing(self):
        async def run(s: Scripted):
            self._env.control.cancel()
            raise RuntimeError("boom after the cancel")

        self.configure(agent={"run": run})

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.CANCELLED, AuxiliaryInfo()))

    def test_0009_a_fault_before_a_pause_dominates_a_cancel_while_paused(self):
        # The own task fails, unretrieved, before the pause. A pause doesn't sweep; the cancel ends the run and does.
        boom = RuntimeError("boom before the pause")

        async def fail():
            raise boom

        async def run(s: Scripted):
            s.tasks.append(asyncio.get_running_loop().create_task(fail()))
            await asyncio.sleep(0.01)
            self._env.control.pause()

        self.configure(agent={"run": run})

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.PAUSED, AuxiliaryInfo()))
        self.assertEqual(self._env.control.cancel(),
                         (True, EnvironmentState.TERMINATED, AuxiliaryInfo(TerminationDetail(exception=boom))))
        [signal] = self.agent.end_signals()
        self.assertEqual(signal.state, ComponentState.TERMINATED)
        self.assertEqual(signal.effect_parameters, {"exception": boom})


class LimitTest(RunLoopTestCase):

    def test_0000_the_time_limit_is_named(self):
        async def run(s: Scripted):
            s.res.clock.timeout(lambda m: None, secs(100))

        self.configure(agent={"run": run}, max_running_time=10)

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.LIMIT_EXCEEDED,
                                                   AuxiliaryInfo(TerminationDetail(limit="max_running_time"))))
        [signal] = self.agent.end_signals()
        self.assertEqual((signal.state, signal.effect_parameters),
                         (ComponentState.LIMIT_EXCEEDED, {"limit": "max_running_time"}))

    def test_0001_the_action_limit_allows_exactly_its_actions(self):
        self.configure(agent=chain(), max_action_count=3)

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.LIMIT_EXCEEDED,
                                                   AuxiliaryInfo(TerminationDetail(limit="max_action_count"))))
        self.assertEqual(successes(self.agent), 3)

    def test_0002_the_action_limit_counts_all_actors(self):
        # Two actions each: below the limit for each, above it together.
        self.configure(agent=chain(2), other=chain(2), max_action_count=3)

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.LIMIT_EXCEEDED,
                                                   AuxiliaryInfo(TerminationDetail(limit="max_action_count"))))

    def test_0003_a_composite_action_counts_once(self):
        async def run(s: Scripted):
            s.send(s.msg.create_request(TARGET_IP, "web", s.res.action_store.get("flow:parallel")))

        self.configure(agent={"run": run}, flows=True, max_action_count=1)

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.COMPLETED, AuxiliaryInfo()))

    def test_0004_an_actor_exceeding_its_limit_can_end_the_run(self):
        self.configure(agent=chain(), max_action_count_per_actor=2, per_actor_limit_exceeded_ends_run=True)

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.LIMIT_EXCEEDED,
                                                   AuxiliaryInfo(TerminationDetail(limit="max_action_count_per_actor"))))
        self.assertEqual(successes(self.agent), 2)

    def test_0005_an_actor_exceeding_its_limit_stops_while_the_run_goes_on(self):
        self.configure(agent=chain(), other=chain(1), max_action_count_per_actor=2)

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.COMPLETED, AuxiliaryInfo()))
        self.assertEqual((successes(self.agent), successes(self.other)), (2, 1))
        [signal] = [m for m in self.agent.received if isinstance(m, Signal) and m.effect_origin == "a.agent"]
        self.assertEqual((signal.state, signal.effect_parameters),
                         (ComponentState.LIMIT_EXCEEDED, {"limit": "max_action_count_per_actor"}))
        self.assertIn("refused ACTION_LIMIT_EXCEEDED", self.agent.trace)

    def test_0006_the_real_time_limit(self):
        async def run(s: Scripted):
            await asyncio.sleep(5.0)   # foreign: the run waits for it

        self.configure(agent={"run": run}, max_real_time=0.2)
        started = time.time()

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.LIMIT_EXCEEDED,
                                                   AuxiliaryInfo(TerminationDetail(limit="max_real_time"))))
        self.assertLess(time.time() - started, 2.0)


class CleanupTest(RunLoopTestCase):

    def test_0000_cleanup_outside_a_terminal_state_is_refused(self):
        self.configure()

        self.assertEqual(self._env.control.cleanup(), (False, EnvironmentState.INIT, AuxiliaryInfo()))
        self.assertEqual(self._env.control.state, EnvironmentState.INIT)

    def test_0001_a_forced_cleanup_cancels_without_the_end_signal(self):
        self.configure()

        self.assertEqual(self._env.control.cleanup(force=True), (True, EnvironmentState.CANCELLED, AuxiliaryInfo()))
        self.assertEqual(self._env.control.run(), (False, EnvironmentState.CANCELLED, AuxiliaryInfo()))
        self.assertEqual(self._env.control.init(), (False, EnvironmentState.CANCELLED, AuxiliaryInfo()))
        self.assertEqual(self.agent.end_signals(), [])

    def test_0002_cleanup_after_the_end_keeps_the_state(self):
        self.configure()
        self._env.control.run()

        self.assertEqual(self._env.control.cleanup(), (True, EnvironmentState.COMPLETED, AuxiliaryInfo()))
        self.assertEqual(self._env.control.cleanup(), (True, EnvironmentState.COMPLETED, AuxiliaryInfo()))

    def test_0003_a_forced_cleanup_of_an_unconfigured_environment(self):
        env = Environment.create()

        self.assertEqual(env.control.cleanup(force=True), (True, EnvironmentState.CANCELLED, AuxiliaryInfo()))

    def test_0004_a_forced_cleanup_stops_a_run_in_progress(self):
        # The cleanup comes from another thread while run() is surely in progress
        async def run(s: Scripted):
            threading.Timer(0.05, lambda: self._env.control.cleanup(force=True)).start()
            await asyncio.sleep(1.0)

        self.configure(agent={"run": run})

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.CANCELLED, AuxiliaryInfo()))
        self.assertEqual(self.other.end_signals(), [])

    def test_0005_the_release_happens_once_and_is_bounded(self):
        import cyst.core.environment.environment_control as control
        calls = []

        async def release(env):
            calls.append(env)
            await asyncio.sleep(10.0)

        self.configure(cleanup_timeout=0.2)
        with mock.patch.object(control, "_release_resources", release):
            started = time.time()
            self.assertEqual(self._env.control.cleanup(force=True)[0], True)
            self.assertLess(time.time() - started, 1.0)
            self._env.control.cleanup()
            self._env.control.cleanup(force=True)
        self.assertEqual(len(calls), 1)


class SettingsTest(unittest.TestCase):

    def create(self, variables: Dict[str, str], run_id: str = "") -> Environment:
        with mock.patch.dict(os.environ, variables):
            env = Environment.create(run_id=run_id)
        self.addCleanup(env.control.cleanup, True)
        return env

    def test_0000_the_run_id_of_create_wins(self):
        env = self.create({"CYST_RUN_ID": "from-env"}, run_id="explicit-id")

        self.assertEqual(env.infrastructure.runtime_configuration.run_id, "explicit-id")

    def test_0001_the_run_id_from_the_environment_or_generated(self):
        self.assertEqual(self.create({"CYST_RUN_ID": "from-env"}).infrastructure.runtime_configuration.run_id,
                         "from-env")
        with mock.patch.dict(os.environ):
            os.environ.pop("CYST_RUN_ID", None)
            generated = self.create({}).infrastructure.runtime_configuration.run_id
        self.assertTrue(generated)

    def test_0002_the_new_settings_are_read(self):
        rc = self.create({"CYST_CLEANUP_TIMEOUT": "30.0", "CYST_MAX_REAL_TIME": "2.5",
                          "CYST_MAX_ACTION_COUNT_PER_ACTOR": "5", "CYST_PER_ACTOR_LIMIT_EXCEEDED_ENDS_RUN": "true",
                          "CYST_INSTALL_SIGNAL_HANDLERS": "false"}).infrastructure.runtime_configuration

        self.assertEqual((rc.cleanup_timeout, rc.max_real_time, rc.max_action_count_per_actor,
                          rc.per_actor_limit_exceeded_ends_run, rc.install_signal_handlers),
                         (30.0, 2.5, 5, True, False))

    def test_0003_an_invalid_cleanup_timeout_is_rejected(self):
        for value in ("0", "-1", "inf", "nan", "soon"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    with mock.patch.dict(os.environ, {"CYST_CLEANUP_TIMEOUT": value}):
                        Environment.create()


class SignalTest(RunLoopTestCase):

    def setUp(self) -> None:
        super().setUp()
        handlers = {signum: signal.getsignal(signum) for signum in (signal.SIGINT, signal.SIGTERM)}
        self.addCleanup(lambda: [signal.signal(signum, handler) for signum, handler in handlers.items()])

    def test_0000_by_default_no_handlers_are_installed(self):
        before = {signum: signal.getsignal(signum) for signum in (signal.SIGINT, signal.SIGTERM)}
        self.configure()

        self.assertEqual({signum: signal.getsignal(signum) for signum in (signal.SIGINT, signal.SIGTERM)}, before)

    def test_0001_a_signal_caught_by_the_environment_terminates_the_run(self):
        async def run(s: Scripted):
            signal.raise_signal(signal.SIGINT)

        with mock.patch.dict(os.environ, {"CYST_INSTALL_SIGNAL_HANDLERS": "true"}):
            self.configure(agent={"run": run})

        ok, state, info = self._env.control.run()
        self.assertEqual((ok, state), (True, EnvironmentState.TERMINATED))
        self.assertIsInstance(info.termination.exception, SignalReceived)
        self.assertEqual(info.termination.exception.signum, signal.SIGINT)


# ----------------------------------------------------------------------------------------------------------------------
# The private asyncio attribute the run loop relies on
# ----------------------------------------------------------------------------------------------------------------------
class AsyncioGuardTest(unittest.TestCase):

    def test_0000_a_task_exposes_what_it_awaits(self):
        # The run loop decides whether a task is blocked by what it awaits, Task._fut_waiter. If this fails, asyncio
        # changed and the run loop has to find another way.
        loop = asyncio.new_event_loop()
        try:
            future = loop.create_future()

            async def wait():
                await future

            task = loop.create_task(wait())
            loop.run_until_complete(asyncio.sleep(0))
            self.assertIs(task._fut_waiter, future)

            # Awaiting a gather: the task waits on the gathering future, which knows its children.
            async def wait_gather():
                await asyncio.gather(wait(), wait())

            outer = loop.create_task(wait_gather())
            loop.run_until_complete(asyncio.sleep(0))
            self.assertIsInstance(outer._fut_waiter, asyncio.Future)
            self.assertEqual(len(outer._fut_waiter._children), 2)

            future.set_result(None)
            loop.run_until_complete(asyncio.gather(task, outer))
        finally:
            loop.close()

    def test_0001_a_task_exposes_an_exception_nobody_retrieved(self):
        # The end-of-run sweep finds unretrieved exceptions through Task._log_traceback.
        loop = asyncio.new_event_loop()
        try:
            async def fail():
                raise RuntimeError("boom")

            task = loop.create_task(fail())
            loop.run_until_complete(asyncio.sleep(0))
            self.assertTrue(task._log_traceback)

            task.exception()
            self.assertFalse(task._log_traceback)

            # A cancelled task has no exception to retrieve.
            cancelled = loop.create_task(asyncio.sleep(1))
            loop.run_until_complete(asyncio.sleep(0))
            cancelled.cancel()
            loop.run_until_complete(asyncio.sleep(0))
            self.assertTrue(cancelled.cancelled())
            self.assertFalse(cancelled._log_traceback)
        finally:
            loop.close()


if __name__ == '__main__':
    unittest.main()
