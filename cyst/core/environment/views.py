"""
Views of messages: what services, behavioral models and metadata providers get of a request or a response. A view is
an object of its own, forwarding what the party may see of the record the core and the platform keep (MessageRecord);
the record's envelope isn't among it. Timeouts and signals have nothing to hide, so they are given as they are.
"""
from typing import Any, List, Optional, Type, Union

from netaddr import IPAddress

from cyst.api.environment.message import Message, MessageType, ModelRequest, Request, Response, Status, T
from cyst.api.environment.platform_interface import MessageRecord
from cyst.api.logic.action import Action
from cyst.api.logic.metadata import Metadata
from cyst.api.network.session import Session


class _NetworkView:
    """What every view of a request or a response shows."""

    def __init__(self, record: MessageRecord):
        self._record = record

    @property
    def id(self) -> int:
        return self._record.id

    @property
    def type(self) -> MessageType:
        return self._record.type

    @property
    def src_ip(self) -> Optional[IPAddress]:
        return self._record.src_ip

    @property
    def src_service(self) -> str:
        return self._record.src_service

    @property
    def dst_ip(self) -> IPAddress:
        return self._record.dst_ip

    @property
    def dst_service(self) -> str:
        return self._record.dst_service

    @property
    def session(self) -> Optional[Session]:
        return self._record.session

    @property
    def metadata(self) -> Metadata:
        return self._record.metadata

    @property
    def action(self) -> Action:
        return self._record.action

    def cast_to(self, type: Type[T]) -> T:
        if isinstance(self, type):
            return self
        raise ValueError(f"A {self.type.name.lower()} can't be cast to {type.__name__}.")

    def __str__(self) -> str:
        return str(self._record)


class RequestView(_NetworkView, Request):

    @property
    def presented_tokens(self) -> List[str]:
        return self._record.presented_tokens


class ModelRequestView(RequestView, ModelRequest):

    @property
    def origin_ip(self) -> IPAddress:
        return self._record.origin_ip

    @property
    def origin_service(self) -> str:
        return self._record.origin_service


class ResponseView(_NetworkView, Response):

    @property
    def status(self) -> Status:
        return self._record.status

    @property
    def content(self) -> Optional[Any]:
        return self._record.content

    @property
    def issued_tokens(self) -> List[str]:
        return self._record.issued_tokens


def view_of(message: Union[MessageRecord, Message], model: bool = False) -> Message:
    """
    The view of a message for a party: a service's (or a provider's), or with `model`, a behavioral model's, which
    shows a request's true origin. A view of another party is remade from its record; timeouts and signals are given
    as they are.
    """
    if isinstance(message, _NetworkView):
        if not model or isinstance(message, ModelRequestView) or message.type != MessageType.REQUEST:
            return message
        message = message._record
    if not isinstance(message, MessageRecord):
        return message
    if message.type == MessageType.REQUEST:
        return ModelRequestView(message) if model else RequestView(message)
    return ResponseView(message)


def record_of(message: Union[MessageRecord, Message]) -> MessageRecord:
    """The record behind a view a party handed in; a record is returned as it is."""
    if isinstance(message, _NetworkView):
        return message._record
    if isinstance(message, MessageRecord):
        return message
    raise ValueError(f"Not a request or a response the environment knows: {type(message).__name__}.")


def unwrapped(message: Any) -> Any:
    """The record behind a view the core made; anything else as it is, e.g., a traffic processor's view, which the
    platform made and unwraps itself."""
    return message._record if isinstance(message, _NetworkView) else message
