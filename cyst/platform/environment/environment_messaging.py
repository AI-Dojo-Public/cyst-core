from __future__ import annotations

from netaddr import IPAddress
from typing import TYPE_CHECKING, Optional, Any, Union, Dict, List

from cyst.api.environment.message import Request, Response, Status, Message, ComponentState, Signal
from cyst.api.environment.platform_interface import PlatformMessaging
from cyst.api.logic.action import Action
from cyst.api.network.session import Session, SessionKind
from cyst.api.utils.duration import Duration, secs

from cyst.platform.environment import travel
from cyst.platform.environment.traffic import ProcessedMessageImpl
from cyst.platform.environment.message import RequestImpl, ResponseImpl, MessageImpl, MessageType, SignalImpl

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform


class EnvironmentMessagingImpl(PlatformMessaging):
    def __init__(self, platform: CYSTPlatform):
        self._platform = platform

    def send_message(self, message: Message, delay: Duration = secs(0)) -> None:
        # A timeout doesn't travel, it only waits in the queue
        travel.send_message(self._platform, message if message.type == MessageType.TIMEOUT
                            else MessageImpl.cast_from(message), delay)

    def create_request(self, dst_ip: Union[str, IPAddress], dst_service: str = "", action: Optional[Action] = None,
                       session: Optional[Session] = None,
                       presented_tokens: Optional[List[str]] = None,
                       original_request: Optional[Request] = None) -> Request:
        metadata = self._platform._platform_interface.create_metadata(original_request, MessageType.REQUEST)
        return RequestImpl(dst_ip, dst_service, action, session, presented_tokens, original_request, metadata=metadata)

    def create_response(self, request: Request, status: Status, content: Optional[Any] = None,
                        session: Optional[Session] = None,
                        issued_tokens: Optional[List[str]] = None,
                        original_response: Optional[Response] = None):
        # A traffic processor replies to the request it processes with its view of it, which has no session: the reply
        # goes back in the request's
        if isinstance(request, ProcessedMessageImpl):
            request = request.record
            session = session or request.session
        if isinstance(request, RequestImpl):
            metadata = self._platform._platform_interface.create_metadata(request, MessageType.RESPONSE)
            response = ResponseImpl(request, status, content, session, issued_tokens, original_response,
                                    metadata=metadata)
            # A traffic processor replies to the request it is processing (see environment/traffic.py). The reply is
            # noticed when it is created, because it departs only after its metadata are set.
            if request.transit and request.transit.processing:
                request.transit.replied = True
            return response
        else:
            raise ValueError("Malformed request passed to create a response from")

    def create_signal(self, signal_origin: str, state: ComponentState, effect_origin: str,
                      effect_message: Optional[int] = None, effect_description: str = "",
                      effect_parameters: Optional[Dict[str, Any]] = None) -> Signal:
        return SignalImpl(signal_origin, state, effect_origin, effect_message, effect_description, effect_parameters)

    def open_session(self, request: Request, reverse_direction: bool = False,
                     kind: SessionKind = SessionKind.PROXY) -> Session:
        return _open_session(self._platform, request, reverse_direction, kind)

    def close_session(self, session: Session) -> None:
        # The core checks that the caller is at an end of the session
        self._platform.configuration.network.close_session(session)


# ----------------------------------------------------------------------------------------------------------------------
# Free function implementations of the above class. It is being done this way to shut up the type checking and to
# overcome python's limitation on having a class implemented in multiple files.
def _open_session(self: CYSTPlatform, message: Message, reverse_direction: bool, kind: SessionKind) -> Session:
    return self._network_configuration.create_session_from_message(message, reverse_direction, kind)
