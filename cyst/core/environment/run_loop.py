"""
The mechanics of the run loop: stops, and the tracking of the tasks on the environment's event loop.
"""
import asyncio
import weakref

from dataclasses import dataclass
from enum import Enum, auto
from typing import Callable, Iterable, List, Optional, Set, Tuple


class StopKind(Enum):
    """
    Why a run stops.

    Possible values:
        :PAUSE: A pause was requested; the run can be resumed.
        :FINISH: Nothing is left to do.
        :LIMIT: An execution limit was exceeded.
        :CANCEL: A cancellation was requested.
        :FAULT: An exception in the run's own execution, or an OS signal caught by the environment's own handler.
    """
    PAUSE = auto()
    FINISH = auto()
    LIMIT = auto()
    CANCEL = auto()
    FAULT = auto()


@dataclass
class Stop:
    kind: StopKind
    reason: str = ""
    exception: Optional[BaseException] = None
    limit: Optional[str] = None

    @property
    def terminal(self) -> bool:
        return self.kind != StopKind.PAUSE


class SignalReceived(Exception):
    """An OS signal caught by the environment's own handler, which ends the run as TERMINATED."""

    def __init__(self, signum: int) -> None:
        super().__init__(f"Received the signal {signum}.")
        self.signum = signum


class Tasks:
    """
    Tracks the tasks on the environment's event loop.

    - Every task created on the loop is seen through a task factory: its completion is activity, and an exception nobody
      retrieved can be found at the end of a run (the sweep).
    - Environment tasks are the ones the environment spawns (services' run() and process_message(), models, composite
      flows, resource callbacks). An environment task is in progress unless it is blocked: waiting on a future the
      environment owns, or on tasks and gathers that are all blocked. Whatever else it awaits is foreign, so it is in
      progress.
    - Activity (a task created or finished, an owned future created or resolved, work queued, a stop) wakes the run loop
      when it waits for its tasks.

    asyncio has no public way to ask what a task is waiting for, or whether anybody retrieved its exception. So this
    class reads private attributes of CPython's asyncio: Task._fut_waiter, the gather future's _children, and
    Task._log_traceback. AsyncioGuardTest in test_run_loop.py checks that they still
    behave as used here.
    """

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop
        self._environment_tasks: Set[asyncio.Task] = set()
        # Futures the environment owns (e.g., a composite action's call_action(), an external resource operation)
        self._owned: weakref.WeakSet[asyncio.Future] = weakref.WeakSet()
        # Tasks that finished with an exception, and whether that was before the run's terminal stop
        self._failed: List[Tuple[asyncio.Task, bool]] = []
        # Set when a terminal stop is recorded: a task failing from then on failed after the stop
        self.stopped = False
        # Activity is counted, so that a waiter can tell whether anything happened since it last looked, even if it
        # happened before it started waiting.
        self._activity = asyncio.Event()
        self._generation = 0
        loop.set_task_factory(self._create_task)

    # Creation
    def _create_task(self, loop: asyncio.AbstractEventLoop, coro, context=None) -> asyncio.Task:
        # The loop calls this for every create_task(), whoever calls it: the environment, a service's own tasks, asyncio
        # internals. The callback added here is the task's first one, so it runs before anybody awaiting the task wakes.
        task = asyncio.Task(coro, loop=loop, context=context)
        task.add_done_callback(self._task_done)
        self.activity()
        return task

    def _task_done(self, task: asyncio.Task) -> None:
        self._environment_tasks.discard(task)
        # _log_traceback is True when a task finished with an exception nobody has retrieved yet (False for a cancelled
        # task). It can't be asked through task.exception(), because that retrieves the exception, which is what the
        # sweep needs to find out about later.
        if task._log_traceback:
            self._failed.append((task, not self.stopped))
        self.activity()

    def spawn(self, coro, on_done: Optional[Callable[[asyncio.Task], None]] = None,
              eager: bool = False) -> asyncio.Task:
        """
        Spawns an environment task: the run doesn't advance time while it is in progress. An eager task runs at once, up
        to its first wait, if the event loop is running.
        """
        if eager:
            # Not through the loop's task factory, which can't start a task eagerly; so the same bookkeeping here
            task = asyncio.Task(coro, loop=self._loop, eager_start=True)
            task.add_done_callback(self._task_done)
            self.activity()
        else:
            task = self._loop.create_task(coro)
        self._environment_tasks.add(task)
        if on_done:
            task.add_done_callback(on_done)
        return task

    def future(self) -> asyncio.Future:
        """A future the environment owns: a task awaiting it is blocked."""
        future = self._loop.create_future()
        self._owned.add(future)
        future.add_done_callback(lambda _: self.activity())
        self.activity()
        return future

    def activity(self) -> None:
        self._generation += 1
        self._activity.set()

    @property
    def generation(self) -> int:
        """A count of activity so far, for wait_for_activity(since=...)."""
        return self._generation

    # State
    def in_progress(self, tasks: Optional[Iterable[asyncio.Task]] = None) -> bool:
        """Whether any of the tasks (all the environment tasks by default) is in progress."""
        candidates = self._environment_tasks if tasks is None else tasks
        return any(self._task_in_progress(task) for task in list(candidates))

    def _task_in_progress(self, task: asyncio.Task) -> bool:
        if task.done():
            # Done, but its done callbacks (e.g., sending a model's response) haven't run yet: tracked tasks leave the
            # set in the first of them.
            return task in self._environment_tasks
        return not self._task_blocked(task, set())

    def _task_blocked(self, task: asyncio.Task, seen: Set[int]) -> bool:
        # A suspended task records the future it awaits in _fut_waiter, through any number of coroutines awaiting
        # each other: `await a()` inside `await b()` inside the task ends at one future. The attribute is None when the
        # task is ready to run, or is about to be woken by an asyncio.sleep(0); either way, it is in progress.
        #
        # `seen` stops the walk on a cycle of tasks awaiting each other. Such tasks can't progress on their own, so the
        # cycle counts as blocked.
        if id(task) in seen:
            return True
        seen.add(id(task))
        waiter = task._fut_waiter
        if waiter is None:
            return False
        return self._waiting_blocked(waiter, seen)

    def _waiting_blocked(self, future: asyncio.Future, seen: Set[int]) -> bool:
        # Whether awaiting the future blocks a task. The future is one of:
        if future.done():
            # - done, and the awaiting task is going to be woken: in progress;
            return False
        if future in self._owned:
            # - owned by the environment, which resolves it when the run gets to it: blocked;
            return True
        if isinstance(future, asyncio.Task):
            # - another task (a task is a future): blocked if that task is;
            return self._task_blocked(future, seen)
        # - the future of asyncio.gather(): blocked if all its children that are still running are blocked. With all
        #   children done, the gather is about to resolve: in progress. Gather has no public API for its children;
        #   _children is the private attribute of its future;
        children = getattr(future, "_children", None)
        if children is not None:
            pending = [child for child in children if not child.done()]
            return bool(pending) and all(self._waiting_blocked(child, seen) for child in pending)
        # - anything else is foreign (asyncio.sleep(), I/O, a future of somebody else's): in progress.
        return False

    async def wait_for_activity(self, since: int, timeout: float = 0.05) -> None:
        """
        Waits until something happens after the given generation, or the timeout passes (a safety net for activity
        nobody reported). Returns at once if something already happened since then.
        """
        # The event can't just be cleared and awaited: it may have been set by activity this caller has already seen, or
        # by activity it hasn't, and only the generation tells which. Nothing can happen between the check and the
        # clear, as there is no await between them.
        if self._generation != since:
            return
        self._activity.clear()
        try:
            await asyncio.wait_for(self._activity.wait(), timeout)
        except asyncio.TimeoutError:
            pass

    async def settle(self, tasks: Iterable[asyncio.Task]) -> None:
        """Waits until each of the tasks has finished or is blocked."""
        tasks = list(tasks)
        while True:
            since = self._generation
            if not self.in_progress(tasks):
                return
            await self.wait_for_activity(since)

    def failed_before_stop(self, task: asyncio.Future) -> Optional[bool]:
        """Whether the task failed before the run's terminal stop, if it is a failed task not swept yet."""
        for failed, before_stop in self._failed:
            if failed is task:
                return before_stop
        return None

    # The sweep
    def sweep(self) -> Tuple[List[BaseException], List[BaseException]]:
        """
        Retrieves the exceptions of tasks that finished with one nobody retrieved: those from before the terminal stop,
        and those from after it.
        """
        # Without the sweep, asyncio would report such an exception only when the task is garbage collected, through
        # the loop's exception handler: possibly never, or after the run's outcome was decided. Since the task finished,
        # somebody may have retrieved the exception (_log_traceback is False then). Retrieving it here also keeps
        # asyncio from reporting it again on garbage collection.
        before, after = [], []
        for task, before_stop in self._failed:
            if task._log_traceback:
                exception = task.exception()
                (before if before_stop else after).append(exception)
        self._failed.clear()
        return before, after
