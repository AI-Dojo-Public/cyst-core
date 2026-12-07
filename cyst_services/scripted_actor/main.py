import inspect
import logging

from abc import ABC, abstractmethod
from typing import List, Tuple, Optional, Dict, Any, Union, Callable, Awaitable

from cyst.api.logic.action import Action
from cyst.api.logic.access import Authorization, AuthenticationToken
from cyst.api.environment.environment import EnvironmentMessaging
from cyst.api.environment.message import Request, Response, MessageType, Message
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.network.session import Session
from cyst.api.host.service import ActiveService, ActiveServiceDescription, Service
from cyst.api.utils.duration import Duration, secs


class ScriptedActorControl(ABC):
    @property
    @abstractmethod
    def sessions(self) -> Dict[str, Session]:
        pass

    @abstractmethod
    def execute_action(self, target: str, service: str, action: Action, session: Session | str | None = None,
                       auth: Optional[Union[Authorization, AuthenticationToken]] = None,
                       metadata: Optional[Dict[Union[str, type], Any]] = None) -> Request:
        """
        Sends a request with the given action. The values in `metadata` are set in the request's metadata before it is
        sent, keyed by extension name or schema type. This is how a scenario labels the requests of its actor, e.g.,
        with hidden ground truth. Returns the sent request.
        """
        pass

    @abstractmethod
    def get_last_message_type(self) -> Optional[MessageType]:
        pass

    @abstractmethod
    def get_last_request(self) -> Optional[Request]:
        pass

    @abstractmethod
    def get_last_response(self) -> Optional[Response]:
        pass

    @abstractmethod
    def set_run_callback(self, fn: Callable[[EnvironmentMessaging, EnvironmentResources], Awaitable[None]]):
        pass

    @abstractmethod
    def set_request_callback(self, fn: Callable[[EnvironmentMessaging, EnvironmentResources, Message], Tuple[bool, Duration]]):
        pass

    @abstractmethod
    def set_response_callback(self, fn: Callable[[EnvironmentMessaging, EnvironmentResources, Message], Tuple[bool, Duration]]):
        pass

    @abstractmethod
    def set_message_callback(self, message_type: MessageType, fn: Callable[[EnvironmentMessaging, EnvironmentResources, Message], Tuple[bool, Duration]]):
        pass


class ScriptedActor(ActiveService, ScriptedActorControl):
    def __init__(self, env: EnvironmentMessaging = None, res: EnvironmentResources = None, id: str = "", args: Optional[Dict[str, Any]] = None) -> None:
        self._id = id
        self._messaging = env
        self._resources = res
        self._responses = []
        self._requests = []
        self._run_callback = None
        self._response_callback = None
        self._request_callback = None
        self._last_message_type = None
        self._log = logging.getLogger("services.scripted_actor")
        self._callbacks = {}
        self._sessions = args.get("__sessions", {}) if args else {}

    # This Actor only runs given actions. No own initiative
    async def run(self):
        self._log.info("Launched a scripted Actor")
        if self._run_callback:
            await self._run_callback(self._messaging, self._resources)

    @property
    def sessions(self) -> Dict[str, Session]:
        return self._sessions

    def execute_action(self, target: str, service: str, action: Action, session: Session | str | None = None,
                       auth: Optional[Union[Authorization, AuthenticationToken]] = None,
                       metadata: Optional[Dict[Union[str, type], Any]] = None) -> Request:

        if isinstance(session, str):
            s = self._sessions.get(session, None)
            if not s:
                self._log.error(f"Attempted to use a session with id '{session}'. Service does not have it.")
                session = None
            else:
                session = s

        request = self._messaging.create_request(target, service, action, session=session, auth=auth)
        if metadata:
            for extension, value in metadata.items():
                request.metadata.set(extension, value)
        self._messaging.send_message(request)
        return request

    async def process_message(self, message: Message) -> Tuple[bool, Duration]:
        self._last_message_type = message.type

        type_map = {
            MessageType.REQUEST: "request",
            MessageType.RESPONSE: "response",
            MessageType.RESOURCE: "resource",
            MessageType.SIGNAL: "signal"
        }

        message_type = type_map[message.type]

        self._log.debug(f"Got a new {message_type} {message.id} : {str(message)}")

        if message.type == MessageType.REQUEST:
            self._requests.append(message)
        elif message.type == MessageType.RESPONSE:
            self._responses.append(message)

        if message.type in self._callbacks:
            return self._callbacks[message.type](self._messaging, self._resources, message)

        return True, secs(1)

    def get_last_message_type(self) -> Optional[MessageType]:
        return self._last_message_type

    def get_last_request(self, count: int = 1) -> Optional[Union[Request, List[Request]]]:
        if not self._requests:
            return None
        if count == 1:
            return self._requests[-1]
        return self._requests[:-count-1:-1]

    def get_last_response(self, count: int = 1) -> Optional[Union[Response, List[Response]]]:
        if not self._responses:
            return None
        if count == 1:
            return self._responses[-1]
        return self._responses[:-count-1:-1]

    def set_request_callback(self, fn: Callable[[EnvironmentMessaging, EnvironmentResources, Message], Tuple[bool, Duration]]):
        self._callbacks[MessageType.REQUEST] = fn

    def set_response_callback(self, fn: Callable[[EnvironmentMessaging, EnvironmentResources, Message], Tuple[bool, Duration]]):
        self._callbacks[MessageType.RESPONSE] = fn

    def set_message_callback(self, message_type: MessageType, fn: Callable[[EnvironmentMessaging, EnvironmentResources, Message], Tuple[bool, Duration]]):
        self._callbacks[message_type] = fn

    def set_run_callback(self, fn: Callable[[EnvironmentMessaging, EnvironmentResources], Awaitable[Any]]):
        self._run_callback = fn

    @staticmethod
    def cast_from(o: Service) -> 'ScriptedActor':
        if o.active_service:
            # Had to do it step by step to shut up the validator
            service = o.active_service
            if isinstance(service, ScriptedActor):
                return service
            else:
                raise ValueError("Malformed underlying object passed with the Session interface")
        else:
            raise ValueError("Not an active service passed")


def create_actor(msg: EnvironmentMessaging, res: EnvironmentResources, id:str, args: Optional[Dict[str, Any]]) -> ActiveService:
    actor = ScriptedActor(msg, res, id, args)
    return actor


service_description = ActiveServiceDescription(
    "scripted_actor",
    "An actor that only performs given actions. No logic whatsoever.",
    create_actor
)
