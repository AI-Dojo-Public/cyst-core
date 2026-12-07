import asyncio
import logging

from typing import Callable, Coroutine, Dict
from uuid import uuid4

from cyst.api.environment.data_model import ActionModel
from cyst.api.environment.stores import DataStore
from cyst.api.environment.message import Request, Message, Timeout
from cyst.api.environment.configuration import GeneralConfiguration
from cyst.api.host.service import ActiveService
from cyst.api.logic.behavioral_model import BehavioralModel
from cyst.api.logic.composite_action import CompositeActionManager

from cyst.api.utils.duration import Duration, secs

from cyst.core.environment.environment import EnvironmentMessagingImpl, EnvironmentResources
from cyst.core.environment.run_loop import Tasks
from cyst.core.logic.action import ActionImpl, ActionType


class CompositeActionManagerImpl(CompositeActionManager):
    """
    Runs composite actions. Each composite flow is an environment task; a flow waiting for a response (call_action) or a
    delay awaits a future the environment owns, so it is blocked and lets time advance.
    """

    def __init__(self, tasks: Tasks, spawn: Callable[[Coroutine], asyncio.Task],
                 behavioral_models: Dict[str, BehavioralModel],
                 messaging: EnvironmentMessagingImpl, resources: EnvironmentResources, general: GeneralConfiguration,
                 data_store: DataStore, active_actions: Dict[str, ActionModel]):
        self._tasks = tasks
        self._spawn = spawn
        self._futures = {}
        self._incoming_queue = set()
        self._outgoing_queue = set()
        self._composite_queue = set()
        self._coroutines = {}
        self._models = behavioral_models
        self._msg = messaging
        self._res = resources
        self._general = general
        self._messages = set()
        self._log = logging.getLogger("system")
        self._data_store = data_store
        self._active_actions = active_actions

    def execute_request(self, request: Request, delay: Duration) -> None:
        self._composite_queue.add(request)
        self._coroutines[request.id] = self._models[request.action.namespace].action_flow(request)
        self._tasks.activity()

    async def call_action(self, request: Request, delay: Duration = secs(0)) -> None:
        future = self._tasks.future()
        self._futures[request.id] = future

        if ActionImpl.cast_from(request.action).type == ActionType.COMPOSITE:
            self._composite_queue.add(request)
            self._coroutines[request.id] = self._models[request.action.namespace].action_flow(request)
        else:
            self._outgoing_queue.add(request)

        await future
        return future.result()

    async def delay(self, delay: Duration = secs(0)) -> None:
        future = self._tasks.future()
        future_id = uuid4()
        self._futures[future_id] = future

        self._res.clock.timeout(self._process_timeout, delay, future_id)

        await future
        return future.result()

    def _process_timeout(self, message: Message):
        if isinstance(message, Timeout):
            self._futures.pop(message.parameter).set_result(message.start_time + message.duration.to_float())
        # Timeout is processed instantly
        return True, secs(0)

    def is_composite(self, id: int) -> bool:
        return id in self._messages

    def incoming_message(self, message: Message) -> None:
        self._incoming_queue.add(message)
        self._tasks.activity()

    def has_work(self) -> bool:
        return bool(self._composite_queue or self._outgoing_queue or self._incoming_queue)

    async def send_request(self, request: Request):
        self._log.debug(f"[start] Composite action: sending message with id {request.id}")
        self._messages.add(request.id)
        self._msg.send_message(request)
        self._log.debug(f"[ end ] Composite action: sending message with id {request.id}")

    async def process_composite(self, request) -> None:
        self._log.debug(f"[start] Composite action: processing request from composite queue: {request}")

        delay, response = await self._coroutines.pop(request.id)

        # If the complex message was the top-level one, return the result to a service
        if request.id in self._futures:
            self._futures.pop(request.id).set_result(response)
        else:
            caller_id = request.platform_specific["caller_id"]
            service = self._general.get_object_by_id(caller_id, ActiveService)
            await service.process_message(response)
            if response.id in self._active_actions:
                active_action = self._active_actions[response.id]
                active_action.set_response(response)
                self._data_store.add_action(active_action)
                del self._active_actions[response.id]

        self._log.debug(f"[ end ] Composite action: processing request from composite queue. Got this response: {response}")

    async def process(self) -> None:
        """Processes the work due now: starts composite flows, sends their requests, resolves their responses."""
        while self._composite_queue:
            self._spawn(self.process_composite(self._composite_queue.pop()))

        while self._outgoing_queue:
            request = self._outgoing_queue.pop()
            self._log.debug(f"[start] Composite action: processing request from outgoing queue: {request}")
            # Sent through the environment's messaging, which isn't bound to a service: the request carries its sender
            # from the original request.
            await self.send_request(request)
            self._log.debug(f"[ end ] Composite action: processing request from outgoing queue: {request}")

        while self._incoming_queue:
            response = self._incoming_queue.pop()
            self._log.debug(f"[start] Composite queue: processing response from incoming queue: {response}")
            self._futures.pop(response.id).set_result(response)
            self._log.debug(f"[ end ] Composite queue: processing response from incoming queue: {response}")
