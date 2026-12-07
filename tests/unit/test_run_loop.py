"""
The run loop.

- simulated time advances only when no environment task is in progress, nothing is due, and no external operation in
  flight has reached its deadline; a task awaiting something foreign is in progress, so it holds the clock, a task
  awaiting an environment-owned future (a response, a delay, a resource result) is blocked and doesn't,
- everything due at a time happens before time moves past it, in no guaranteed order,
- an external operation's timeout is a minimum completion time: the result is delivered no earlier than its deadline and
  no earlier than completion, and time doesn't move past the deadline while the operation is in flight,
- the run completes when nothing is in progress, scheduled, or in flight; tasks a service starts itself don't keep it
  alive,
- stops are signals: the run moves to the requested state without unnecessary delay; under a time limit, the clock
  doesn't move past the limit,
- a fault during the run makes the outcome TERMINATED, also when detected only at the end; a fault in the end phase
  doesn't change it; a pause doesn't sweep for unretrieved exceptions,
- at the end, every active service gets the end signal once, what it sends in reaction isn't delivered, and whatever is
  left is cancelled,
- run() sets RUNNING at once; each service's run() is started once, also for services created mid-run; messages for a
  service are held until its run() has returned,
- a timeout for an active service is a message for it like any other: delivered to its process_message, awaited, held
  until its run() has returned, and a fault in it is a fault.

The current lifecycle API is used (FINISHED, TERMINATED, terminate()). Most tests use a scripted service whose run() and
process_message() are given as coroutines in its configuration.
"""
import asyncio
import threading
import time
import unittest
from typing import Any, Callable, Dict, List, Optional, Tuple

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, RouterConfig, PassiveServiceConfig, ActiveServiceConfig, \
    InterfaceConfig, ConnectionConfig, AccessLevel
from cyst.api.environment.control import EnvironmentState
from cyst.api.environment.environment import Environment
from cyst.api.environment.external import ResourceImpl, ResourcePersistence
from cyst.api.environment.message import Message, MessageType, Request, Response, Signal, Status, StatusOrigin, \
    StatusValue, ComponentState, Timeout
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.platform_specification import PlatformSpecification, PlatformType
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import ActiveService, ActiveServiceDescription, Service
from cyst.api.logic.action import ActionDescription, ActionType
from cyst.api.network.node import Node
from cyst.api.utils.duration import Duration, secs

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

    async def process_message(self, message: Message) -> Tuple[bool, Duration]:
        self.received.append(message)
        self.trace.append(f"message {message.type.name}")
        if self.on_message:
            await self.on_message(self, message)
        return True, secs(0)

    # Helpers for the scripts
    def now(self) -> float:
        return self.res.clock.current_time()

    def send(self, request: Request) -> Request:
        self.msg.send_message(request)
        return request

    def send_echo(self, ip: IPAddress = TARGET_IP, service: str = "web") -> Request:
        return self.send(self.msg.create_request(ip, service, self.res.action_store.get("cyst:test:echo_success")))

    def end_signals(self) -> List[Signal]:
        return [m for m in self.received if isinstance(m, Signal) and
                m.state in (ComponentState.FINISHED, ComponentState.TERMINATED)]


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

    def action_components(self, message):
        return []


class SlowResource(ResourceImpl):
    """A resource whose operations take `SlowResource.real_duration` seconds of real time."""

    real_duration = 0.0

    @property
    def path(self) -> str:
        return "slow://anything"

    @property
    def persistence(self) -> ResourcePersistence:
        return ResourcePersistence.TRANSIENT

    def init(self, path, params=None, persistence=None) -> bool:
        return True

    def open(self) -> None:
        pass

    def close(self) -> None:
        pass

    async def send(self, data: str, params=None) -> int:
        await asyncio.sleep(SlowResource.real_duration)
        return len(data)

    async def receive(self, params=None) -> Optional[str]:
        await asyncio.sleep(SlowResource.real_duration)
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
            self._env.control.commit()
            self._env.cleanup()

    def configure(self, agent: Optional[Dict[str, Callable]] = None, other: Optional[Dict[str, Callable]] = None,
                  max_running_time: float = 0.0, flows: bool = False) -> Environment:
        env = Environment.create(self.platform) if self.platform else Environment.create()
        # Bypassing private guards, like test_traffic_processing.py and test_resources.py do.
        env._service_store.add_service(ActiveServiceDescription("test_scripted", "A scripted service", Scripted))
        env._runtime_configuration.max_running_time = max_running_time
        env.configure(*create_configuration(agent or {}, other or {}))
        if flows:
            self.flow_model = env._behavioral_models["flow"] = FlowModel(env)
        env.resources.external.register_resource("slow", SlowResource)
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
                clock.timeout(lambda m: (fired.append(("zero delay", s.now())), (True, secs(0)))[1], secs(0))
                return True, secs(0)

            clock.timeout(at_one, secs(1))
            clock.timeout(lambda m: (fired.append(("also at one", s.now())), (True, secs(0)))[1], secs(1))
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
        _, state = self._env.control.run()

        self.assertEqual(state, EnvironmentState.FINISHED)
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
        SlowResource.real_duration = 0.0
        super().tearDown()

    def test_0000_delivered_at_its_minimum_duration(self):
        delivered: List[float] = []

        async def run(s: Scripted):
            await s.res.external.fetch_async("slow://anything", timeout=secs(3))
            delivered.append(s.now())

        self.configure(agent={"run": run})
        self._env.control.run()

        self.assertEqual(delivered, [3.0])

    def test_0001_time_stops_at_the_deadline_until_the_operation_completes(self):
        # The I/O takes longer in real time than its minimum duration; a later event must not pull time past the
        # deadline while it is in flight.
        SlowResource.real_duration = 0.2
        delivered: List[float] = []

        async def run(s: Scripted):
            s.res.clock.timeout(lambda m: (True, secs(0)), secs(10))
            await s.res.external.fetch_async("slow://anything", timeout=secs(1))
            delivered.append(s.now())

        self.configure(agent={"run": run})
        self._env.control.run()

        self.assertEqual(delivered, [1.0])

    def test_0002_a_finished_operation_waits_for_its_deadline(self):
        # Completed long before its deadline, after which nothing else is scheduled: delivered at the deadline, not
        # earlier and not never.
        delivered: List[float] = []

        def callback_run(s: Scripted):
            async def run(s: Scripted):
                s.res.external.fetch("slow://anything", timeout=secs(2), callback_service=s)
            return run

        async def message(s: Scripted, m: Message):
            if m.type == MessageType.RESOURCE:
                delivered.append(s.now())

        self.configure(agent={"run": callback_run(None), "message": message})
        self._env.control.run()

        self.assertEqual(delivered, [2.0])


# ----------------------------------------------------------------------------------------------------------------------
# Completion
# ----------------------------------------------------------------------------------------------------------------------
class CompletionTest(RunLoopTestCase):

    def test_0000_an_idle_run_finishes(self):
        self.configure()

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.FINISHED))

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

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.FINISHED))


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
        _, state = self._env.control.run()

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

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.PAUSED))
        self.assertEqual(self._env.control.run(), (True, EnvironmentState.FINISHED))
        self.assertEqual(len([m for m in self.agent.received if isinstance(m, Response)]), 2)

    def test_0002_terminate_from_a_service(self):
        async def run(s: Scripted):
            self._env.control.terminate()

        self.configure(agent={"run": run})

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.TERMINATED))

    def test_0003_terminate_from_another_thread(self):
        # The run waits on an agent thinking; another thread asks it to stop.
        async def run(s: Scripted):
            await asyncio.sleep(1.0)

        self.configure(agent={"run": run})
        threading.Timer(0.1, self._env.control.terminate).start()
        started = time.time()

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.TERMINATED))
        self.assertLess(time.time() - started, 1.0)

    def test_0004_terminate_outside_a_run_is_refused(self):
        self.configure()

        self.assertEqual(self._env.control.terminate(), (False, EnvironmentState.INIT))
        self.assertEqual(self._env.control.run(), (True, EnvironmentState.FINISHED))


class FaultTest(RunLoopTestCase):

    def test_0000_a_fault_in_run(self):
        async def run(s: Scripted):
            raise RuntimeError("boom in run")

        self.configure(agent={"run": run})

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.TERMINATED))
        [signal] = self.other.end_signals()
        self.assertIn("boom in run", signal.effect_description)

    def test_0001_a_fault_in_process_message(self):
        async def run(s: Scripted):
            s.send_echo()

        async def message(s: Scripted, m: Message):
            if isinstance(m, Response):
                raise RuntimeError("boom in process_message")

        self.configure(agent={"run": run, "message": message})

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.TERMINATED))

    def test_0002_an_unretrieved_fault_in_a_services_own_task_is_found_at_the_end(self):
        # The service keeps a reference, so nothing reports the exception during the run; the end sweep does, and the
        # fault dominates the natural end.
        async def fail():
            raise RuntimeError("boom in own task")

        async def run(s: Scripted):
            s.tasks.append(asyncio.get_running_loop().create_task(fail()))

        self.configure(agent={"run": run})

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.TERMINATED))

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

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.FINISHED))
        self.assertIn("handled", self.agent.trace)

    def test_0004_a_fault_in_the_end_phase_doesnt_change_the_outcome(self):
        async def message(s: Scripted, m: Message):
            if isinstance(m, Signal):
                raise RuntimeError("boom in the end phase")

        self.configure(agent={"message": message})

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.FINISHED))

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

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.PAUSED))
        self.assertEqual(self._env.control.run(), (True, EnvironmentState.FINISHED))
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

        self.assertEqual(self._env.control.run(), (False, EnvironmentState.FINISHED))
        self.assertEqual(len(self.agent.end_signals()), 1)

    def test_0004_the_virtual_duration_is_stored(self):
        async def run(s: Scripted):
            s.res.clock.timeout(lambda m: (True, secs(0)), secs(7))

        self.configure(agent={"run": run})
        self._env.control.run()
        self._env.control.commit()

        self.assertEqual(self._env.infrastructure.statistics.end_time_virtual, 7.0)
        self._env.cleanup()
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
            return True, secs(0)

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

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.TERMINATED))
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

        self.assertEqual(self._env.control.run(), (True, EnvironmentState.TERMINATED))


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
