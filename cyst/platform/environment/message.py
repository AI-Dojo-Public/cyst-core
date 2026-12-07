from copy import deepcopy
from typing import Any, List, Optional, Union, Type, Dict, Callable, Tuple
from netaddr import *

from cyst.api.environment.message import MessageType, Message, Request, Response, Status, Timeout, T, Resource, Signal, ComponentState
from cyst.api.host.service import ActiveService
from cyst.api.logic.access import Authorization, AuthenticationToken, AuthenticationTarget
from cyst.api.logic.action import Action
from cyst.api.logic.metadata import Metadata
from cyst.api.network.session import Session
from cyst.api.utils.counter import Counter
from cyst.api.utils.duration import Duration

from cyst.platform.environment.transit import Addressing, Transit, DEFAULT_TTL


# TODO No repeated encapsulation of content yet
class Content:
    def __init__(self, encrypted_for=None, tokens=None, data=None):
        self._encrypted_for = encrypted_for
        self._tokens = tokens
        self._data = data


class MessageImpl(Message):
    def __init__(self, type: MessageType, src_ip: IPAddress = None, dst_ip: IPAddress = None,
                 dst_service: str = "", session: Session = None,
                 auth: Optional[Union[Authorization, AuthenticationToken, AuthenticationTarget]] = None, force_id: int = -1,
                 *, metadata: Metadata) -> None:

        super(MessageImpl, self).__init__()

        # Messages are globally indexed so that they can be ordered and are unique
        if force_id == -1:
            # Timeout is retaining its own counter, because it messes up the IDs if it is used extensively.
            self._id = Counter().get("timeout" if type == MessageType.TIMEOUT else "message")
        else:
            self._id = force_id

        self._type = type
        # The addressing as the sender gave it. The platform fills in the source when the message is sent.
        self._intent = Addressing(src_ip, "", dst_ip, dst_service)
        self._session = session
        self._auth = auth

        # The message's travel, once it travels (see transit.py)
        self._transit: Optional[Transit] = None

        # Metadata are created by the core (PlatformInterface.create_metadata) and never replaced
        self._metadata = metadata
        self._platform_specific: Dict[str, Any] = {}

    @property
    def id(self) -> int:
        return self._id

    @property
    def type(self) -> MessageType:
        return self._type

    @property
    def transit(self) -> Optional[Transit]:
        return self._transit

    def set_transit(self, transit: Transit) -> None:
        self._transit = transit

    # ------------------------------------------------------------------------------------------------------------------
    # Addressing: what the message carries at the point of its path it has reached, once it travels; before that, what
    # its sender gave. Setting it changes it at that point (e.g., a rewrite by a traffic processor).
    @property
    def _addressing(self) -> Addressing:
        return self._transit.addressing if self._transit else self._intent

    @property
    def intent(self) -> Addressing:
        """The addressing as the sender gave it."""
        return self._intent

    def fill_src_ip(self, value: IPAddress) -> None:
        """Sets the source address of the sender, when the message is sent."""
        self._intent.src_ip = value
        self.set_src_ip(value)

    def set_addressing(self, addressing: Addressing) -> None:
        """Replaces the addressing, as the sender gave it and where the message is."""
        self._intent = Addressing(addressing.src_ip, addressing.src_service, addressing.dst_ip, addressing.dst_service)
        if self._transit:
            self._transit.set_src_ip(addressing.src_ip)
            self._transit.addressing.src_service = addressing.src_service
            self._transit.addressing.dst_ip = addressing.dst_ip
            self._transit.addressing.dst_service = addressing.dst_service

    @property
    def src_ip(self) -> Optional[IPAddress]:
        return self._addressing.src_ip

    def set_src_ip(self, value: IPAddress) -> None:
        if self._transit:
            self._transit.set_src_ip(value)
        else:
            self._intent.src_ip = value

    @property
    def dst_ip(self) -> Optional[IPAddress]:
        return self._addressing.dst_ip

    def set_dst_ip(self, value: IPAddress) -> None:
        self._addressing.dst_ip = value

    @property
    def src_service(self) -> str:
        return self._addressing.src_service

    @src_service.setter
    def src_service(self, value: str) -> None:
        self._addressing.src_service = value

    @property
    def dst_service(self):
        return self._addressing.dst_service

    @dst_service.setter
    def dst_service(self, value: str) -> None:
        self._addressing.dst_service = value

    # ------------------------------------------------------------------------------------------------------------------
    # Can't really type it other then using string literal, because of dependency issues
    @property
    def session(self) -> Session:
        return self._session

    @session.setter
    def session(self, value: Session) -> None:
        self._session = value

    @property
    def auth(self) -> Optional[Union[Authorization, AuthenticationToken, AuthenticationTarget]]:
        return self._auth

    @auth.setter
    def auth(self, value: Union[Authorization, AuthenticationToken, AuthenticationTarget]) -> None:
        self._auth = value

    def __str__(self) -> str:
        result = "Message: [ID: {}, Type: {}, Origin: {}, Source: {}, Target: {}, Session: {}, Authorization: {}]"\
                 .format(self.id, self.type.name, self._transit.origin if self._transit else None, self.src_ip,
                         self.dst_ip, self.session, self.auth)
        return result

    def __lt__(self, other) -> bool:
        if self.type.value != other.type.value:
            return self.type.value < other.type.value
        else:
            return self.id < other.id

    @property
    def ttl(self):
        return self._transit.ttl if self._transit else DEFAULT_TTL

    @property
    def metadata(self) -> Metadata:
        return self._metadata

    @property
    def platform_specific(self) -> Dict[str, Any]:
        return self._platform_specific

    @staticmethod
    def cast_from(o: Message) -> 'MessageImpl':
        if isinstance(o, MessageImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Message interface")

    def cast_to(self, type: Type[T]) -> T:
        if isinstance(self, type):
            return self #MYPY: if this works, then probably ignore
        else:
            raise ValueError("Casting to a wrong derived type")


class RequestImpl(MessageImpl, Request):
    def __init__(self, dst_ip: Union[str, IPAddress], dst_service: str = "", action: Action = None,
                 session: Session = None, auth: Optional[Union[Authorization, AuthenticationToken, AuthenticationTarget]] = None,
                 original_request: Optional[Request] = None, *, metadata: Metadata):

        if type(dst_ip) is str:
            dst_ip = IPAddress(dst_ip)

        # A request created from another one, e.g., a step of a composite action, is sent on behalf of the original
        # request's sender: it takes its session, authentication, source service and sender, unless given. Where it is
        # sent from follows from the sender, when it is sent.
        _session = session
        if not _session and original_request:
            _session = original_request.session

        _auth = auth
        if not _auth and original_request:
            _auth = original_request.auth

        super(RequestImpl, self).__init__(MessageType.REQUEST, None, dst_ip, dst_service,
                                          session=_session, auth=_auth, metadata=metadata)

        if original_request:
            self.src_service = original_request.src_service
            self.platform_specific["caller_id"] = original_request.platform_specific["caller_id"]

        self._action = action

    @property
    def action(self) -> Action:
        return self._action

    @action.setter
    def action(self, value):
        self._action = value

    def __str__(self) -> str:
        origin = self._transit.origin if self._transit else None
        result = "Request: [ID: {}, Type: {}, Origin: {}, Source: {}, Target: {}, Destination service: {}, Source service: {}, Action: {}, Session: {}, Authorization: {}]"\
                   .format(self.id, self.type.name, origin.ip if origin else None, self.src_ip, self.dst_ip, self.dst_service, self.src_service, self.action.id,
                           self.session, self.auth)
        return result

    @staticmethod
    def cast_from(o: Request) -> 'RequestImpl':
        if isinstance(o, RequestImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Request interface")


class ResponseImpl(MessageImpl, Response):
    def __init__(self, request: MessageImpl, status: Status = None,
                 content: Any = None, session: Session = None,
                 auth: Optional[Union[Authorization, AuthenticationToken, AuthenticationTarget]] = None,
                 original_response: Optional[Response] = None, *, metadata: Metadata) -> None:

        # A response goes from where its request is addressed to where it came from, by the request's own addressing
        # at the point it has reached, under any layers of sessions.
        answered = request.transit.inner if request.transit else request.intent
        super(ResponseImpl, self).__init__(MessageType.RESPONSE, answered.dst_ip, answered.src_ip,
                                           session=session, auth=auth, force_id=request.id, metadata=metadata)

        self._status = status
        self._content = content
        if isinstance(request, Request):
            self._action = request.action
        else:
            raise RuntimeError("Attempting to create a response from non-request Message")
        # Response switches the source and destination services
        self._intent.src_service = answered.dst_service
        self._intent.dst_service = answered.src_service

        # The response travels from where its request is. A request that never traveled, e.g., a composite action
        # resolved by the composite action manager, gives its response no travel either.
        if request.transit:
            self._transit = Transit.for_response(self._intent, request.transit, request.intent)

        # Its own copy of the platform-specific information, not the request's
        self._platform_specific = dict(request.platform_specific)

    def __str__(self) -> str:
        origin = self._transit.origin if self._transit else None
        result = "Response: [ID: {}, Type: {}, Origin: {}, Source: {}, Target: {}, Status: {}, Content: {}, Session: {}, Authorization: {}]"\
                   .format(self.id, self.type.name, origin.ip if origin else None, self.src_ip, self.dst_ip, self._status, self._content, self.session, self.auth)
        return result

    @property
    def action(self) -> Action:
        return self._action

    @property
    def status(self):
        return self._status

    def set_status(self, status: Status, content: Any = None) -> None:
        self._status = status
        self._content = content

    @property
    def content(self):
        return self._content

    @staticmethod
    def cast_from(o: Response) -> 'ResponseImpl':
        if isinstance(o, ResponseImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Response interface")

    def __deepcopy__(self, memodict):
        cls = self.__class__
        result = cls.__new__(cls)
        memodict[id(self)] = result
        for k, v in self.__dict__.items():
            if k == "_content":
                setattr(result, "_content", str(v))
            else:
                setattr(result, k, deepcopy(v, memodict))
        return result

class TimeoutImpl(MessageImpl, Timeout):

    def __init__(self, callback: Union[ActiveService, Callable[[Message], Tuple[bool, Duration]]], start_time: float,
                 duration: Duration, parameter: Optional[Any],
                 *, metadata: Metadata):
        super(TimeoutImpl, self).__init__(MessageType.TIMEOUT, metadata=metadata)

        self._start_time = start_time
        self._duration = duration
        self._parameter = parameter
        self._callback = callback

    @property
    def start_time(self) -> float:
        return self._start_time

    @property
    def duration(self) -> Duration:
        return self._duration

    @property
    def parameter(self) -> Any:
        return self._parameter

    @property
    def service(self) -> Optional[ActiveService]:
        """The active service the timeout is for, if it isn't for a callable."""
        return self._callback if isinstance(self._callback, ActiveService) else None

    @property
    def callback(self) -> Optional[Callable[[Message], Tuple[bool, Duration]]]:
        """The callable the timeout is for, if it isn't for an active service."""
        return None if isinstance(self._callback, ActiveService) else self._callback


    def __str__(self) -> str:
        return "Timeout: [Start: {}, Duration: {}, Parameter: {}]".format(self._start_time, self._duration, self._parameter)

    @staticmethod
    def cast_from(o: Timeout) -> 'TimeoutImpl':
        if isinstance(o, TimeoutImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Request interface")


class ResourceMessageImpl(MessageImpl, Resource):

    def __init__(self, path: str, status: Status, service: str, data: Optional[str], *, metadata: Metadata):
        super(ResourceMessageImpl, self).__init__(type=MessageType.RESOURCE, dst_service=service, metadata=metadata)

        self._path = path
        self._status = status
        self._data = data

    @property
    def path(self) -> str:
        return self._path

    @property
    def status(self) -> Status:
        return self._status

    @property
    def data(self) -> Optional[str]:
        return self._data


class SignalImpl(Signal):
    def __init__(self, signal_origin: str, state: ComponentState, effect_origin: str, effect_message: Optional[int],
                 effect_description: str, effect_parameters: Optional[Dict[str, Any]], *, metadata: Metadata):
        self._signal_origin = signal_origin
        self._state = state
        self._effect_origin = effect_origin
        self._effect_message = effect_message if effect_message else -1
        self._effect_description = effect_description
        self._effect_parameters = effect_parameters if effect_parameters else {}
        self._id = Counter().get("message")
        self._local_ip = IPAddress("127.0.0.1")
        self._metadata = metadata

    @property
    def signal_origin(self) -> str:
        return self._signal_origin

    @property
    def state(self) -> ComponentState:
        return self._state

    @property
    def effect_origin(self) -> str:
        return self._effect_origin

    @property
    def effect_message(self) -> Optional[int]:
        return self._effect_message

    @property
    def effect_description(self) -> str:
        return self._effect_description

    @property
    def effect_parameters(self) -> Dict[str, Any]:
        return self._effect_parameters

    @property
    def id(self) -> int:
        return self._id

    @property
    def type(self) -> MessageType:
        return MessageType.SIGNAL

    @property
    def src_ip(self) -> Optional[IPAddress]:
        return self._local_ip

    @property
    def dst_ip(self) -> Optional[IPAddress]:
        return self._local_ip

    @property
    def src_service(self) -> Optional[str]:
        return ""

    @property
    def dst_service(self) -> str:
        return ""

    @property
    def session(self) -> Optional[Session]:
        return None

    @property
    def auth(self) -> Optional[Union[Authorization, AuthenticationToken, AuthenticationTarget]]:
        return None

    @property
    def ttl(self) -> int:
        return 0

    @property
    def metadata(self) -> Metadata:
        return self._metadata

    @property
    def platform_specific(self) -> Dict[str, Any]:
        return {}

    def cast_to(self, type: Type[T]) -> T:
        raise ValueError("Cannot cast a signal to a message of a different type")
