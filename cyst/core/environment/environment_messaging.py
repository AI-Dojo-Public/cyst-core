from __future__ import annotations

from netaddr import IPAddress
from typing import TYPE_CHECKING, Optional, Any, Union, Dict, List, Tuple

from cyst.core.environment.action_records import action_from_request
from cyst.core.environment.content import value_of
from cyst.api.environment.message import Request, Response, Status, Message, MessageType, StatusValue, StatusOrigin, \
    StatusDetail, ComponentState, Signal
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.platform_interface import MessageRecord, PlatformMetadata, Sender
from cyst.api.logic.action import Action, ActionType
from cyst.api.host.service import Service
from cyst.api.network.node import Node
from cyst.api.network.session import Session, SessionKind
from cyst.api.utils.duration import Duration, secs

from cyst.core.environment.run_loop import Stop, StopKind
from cyst.core.environment.views import record_of, unwrapped, view_of
from cyst.core.logic.action import ActionImpl
from cyst.core.logic.metadata import ProviderMetadata

if TYPE_CHECKING:
    from cyst.core.environment.environment import _Environment


class EnvironmentMessagingImpl(EnvironmentMessaging):
    def __init__(self, env: _Environment):
        self._env = env

    # The parties work in views; the platform in records. Views go out, records come in.
    def send_message(self, message: Message, delay: Duration = secs(0)) -> None:
        network = message.type in (MessageType.REQUEST, MessageType.RESPONSE)
        _send_message(self._env, record_of(message) if network else message, delay)

    def create_request(self, dst_ip: Union[str, IPAddress], dst_service: str = "", action: Optional[Action] = None,
                       session: Optional[Session] = None,
                       presented_tokens: Optional[List[str]] = None,
                       original_request: Optional[Request] = None) -> Request:
        original = record_of(original_request) if original_request else None
        request = self._env.platform.messaging.create_request(dst_ip, dst_service, action, session, presented_tokens,
                                                              original)
        if original:
            # Sent as from the original request's sender; a service sending it sends it as itself (ServiceMessaging)
            request.envelope.sender = original.envelope.sender
        return view_of(request)

    def create_response(self, request: Request, status: Status, content: Optional[Any] = None,
                        session: Optional[Session] = None,
                        issued_tokens: Optional[List[str]] = None,
                        original_response: Optional[Response] = None):
        # A request is a view the core made, or a traffic processor's, which the platform unwraps
        return view_of(self._env.platform.messaging.create_response(
            unwrapped(request), status, value_of(content), session, issued_tokens,
            record_of(original_response) if original_response else None))

    def create_signal(self, signal_origin: str, state: ComponentState, effect_origin: str,
                      effect_message: Optional[int] = None, effect_description: str = "",
                      effect_parameters: Optional[Dict[str, Any]] = None) -> Signal:
        return self._env.platform.messaging.create_signal(signal_origin, state, effect_origin, effect_message,
                                                          effect_description, effect_parameters)

    def open_session(self, request: Request, reverse_direction: bool = False,
                     kind: SessionKind = SessionKind.PROXY) -> Session:
        return self._env.platform.messaging.open_session(record_of(request), reverse_direction, kind)

    def close_session(self, session: Session) -> None:
        # Not bound to a service, so not limited to the session's ends: see ServiceMessaging.close_session
        self._env.platform.messaging.close_session(session)


class ServiceMessaging(EnvironmentMessaging):
    """
    The messaging of one active service, bound to the service's ID when the service is created. A request the service
    sends is sent as from the service, whatever it carries: also one created from another request, which can't make
    the service act as that request's sender. The service can close only sessions it is at either end of.

    The environment's own messaging, which composite flows and behavioral models use, isn't bound to anyone: their
    requests carry their sender from the request they were created from.
    """

    def __init__(self, messaging: EnvironmentMessagingImpl, sender: Sender):
        self._messaging = messaging
        self._sender = sender

    def send_message(self, message: Message, delay: Duration = secs(0)) -> None:
        if message.type == MessageType.REQUEST:
            record_of(message).envelope.sender = self._sender
        self._messaging.send_message(message, delay)

    def create_request(self, dst_ip: Union[str, IPAddress], dst_service: str = "", action: Optional[Action] = None,
                       session: Optional[Session] = None,
                       presented_tokens: Optional[List[str]] = None,
                       original_request: Optional[Request] = None) -> Request:
        return self._messaging.create_request(dst_ip, dst_service, action, session, presented_tokens, original_request)

    def create_response(self, request: Request, status: Status, content: Optional[Any] = None,
                        session: Optional[Session] = None,
                        issued_tokens: Optional[List[str]] = None,
                        original_response: Optional[Response] = None):
        return self._messaging.create_response(request, status, content, session, issued_tokens, original_response)

    def create_signal(self, signal_origin: str, state: ComponentState, effect_origin: str,
                      effect_message: Optional[int] = None, effect_description: str = "",
                      effect_parameters: Optional[Dict[str, Any]] = None) -> Signal:
        return self._messaging.create_signal(signal_origin, state, effect_origin, effect_message, effect_description,
                                             effect_parameters)

    def open_session(self, request: Request, reverse_direction: bool = False,
                     kind: SessionKind = SessionKind.PROXY) -> Session:
        return self._messaging.open_session(request, reverse_direction, kind)

    def close_session(self, session: Session) -> None:
        # The service must be at either end of the session: on its node, as the session's service
        node = self._messaging._env._general_configuration.get_object_by_id(self._sender.node_id, Node)
        if not any(ip in node.ips and service == self._sender.service_name
                   for ip, service in (session.start, session.end)):
            raise RuntimeError(f"Only a service at either end of a session can close it, which "
                               f"{self._sender.service_id} isn't.")
        self._messaging.close_session(session)


# ----------------------------------------------------------------------------------------------------------------------
def sender_of(message: Union[Message, MessageRecord]) -> Optional[Sender]:
    """The service that sent a request, or that a response goes back to; None for messages no service sent."""
    return record_of(message).envelope.sender


def extract_metadata_action(action: Action, action_list: List[Action]):
    if not action.components:
        action_list.append(action)
    else:
        for c in action.components:
            extract_metadata_action(c, action_list)


def _admit_action(self: _Environment, request: Message) -> bool:
    """
    Counts a top-level action towards the action limits. A request that would exceed a limit is refused: exactly as
    many actions as a limit allows take effect.

    :return: Whether the request may be sent.
    """
    rc = self._runtime_configuration
    sender = sender_of(request)
    actor = sender.service_id

    # An actor that exceeded its own limit, while the run goes on, gets its requests refused
    if actor in self._actors_out:
        _refuse_for_actor(self, request, sender)
        return False

    count = self._action_counts.get(actor, 0)
    if 0 < rc.max_action_count_per_actor <= count:
        if rc.per_actor_limit_exceeded_ends_run:
            self._record_stop(Stop(StopKind.LIMIT, f"The actor '{actor}' exceeded its limit of "
                                                   f"{rc.max_action_count_per_actor} actions.",
                                   limit="max_action_count_per_actor"))
        else:
            # Only if the limit was lowered after the actor reached it; otherwise, the actor is out already.
            _actor_out(self, sender, "max_action_count_per_actor")
            _refuse_for_actor(self, request, sender)
        return False

    if 0 < rc.max_action_count <= self._action_total:
        self._record_stop(Stop(StopKind.LIMIT, f"The actors exceeded their limit of {rc.max_action_count} actions.",
                               limit="max_action_count"))
        return False

    count += 1
    self._action_counts[actor] = count
    self._action_total += 1

    # An actor that reached its limit, while the run goes on, is told so at once
    if count == rc.max_action_count_per_actor and not rc.per_actor_limit_exceeded_ends_run:
        _actor_out(self, sender, "max_action_count_per_actor")
    return True


def _actor_service(self: _Environment, sender: Sender) -> Tuple[Optional[Service], Optional[Node]]:
    node = self._general_configuration.get_object_by_id(sender.node_id, Node)
    return node.services.get(sender.service_name), node


def _actor_out(self: _Environment, sender: Sender, limit: str) -> None:
    """The actor exceeded its own limit, while the run goes on: it gets a signal, and its later requests are refused."""
    if sender.service_id in self._actors_out:
        return
    self._actors_out.add(sender.service_id)
    signal = self.messaging.create_signal(signal_origin="__environment", state=ComponentState.LIMIT_EXCEEDED,
                                          effect_origin=sender.service_id,
                                          effect_description=f"The actor reached its limit {limit}.",
                                          effect_parameters={"limit": limit})
    self._data_store.add_signal(signal)
    service, node = _actor_service(self, sender)
    if service:
        self.execute_task(signal, service, node)


def _refuse_for_actor(self: _Environment, request: Message, sender: Sender) -> None:
    """A request of an actor that exceeded its own limit fails, without being sent."""
    # The response carries the request's envelope, and so goes back to its sender
    response = record_of(self.messaging.create_response(request, Status(StatusOrigin.SYSTEM, StatusValue.FAILURE,
                                                                        StatusDetail.ACTION_LIMIT_EXCEEDED),
                                                        "The actor exceeded its limit on actions.",
                                                        session=request.session))
    self._active_actions[request.id] = action_from_request(request)
    service, node = _actor_service(self, sender)
    if service:
        self.execute_task(response, service, node)


async def _depart(self: _Environment, message: MessageRecord, delay: Duration) -> None:
    """The departure of a message of a direct action: its components, its metadata, then the platform."""
    # The behavioral model adds the components of a direct action. Actions without a model, such as direct agent-agent
    # actions, have none.
    if message.action.namespace in self._behavioral_models:
        message.action.components.extend(
            await self._behavioral_models[message.action.namespace].action_components(view_of(message, model=True)))

    # Enrich the message with metadata. The rule of thumb is that actions with components get the metadata from them.
    # Otherwise, their metadata provider is queried. Providers set values in the metadata the message already carries,
    # so that nothing written before sending, e.g., by an agent, gets lost.
    action_queue = []
    extract_metadata_action(message.action, action_queue)

    # Providers are called only if they set an extension enabled in the run, and they can set only the extensions they
    # declare. Values set by several writers are combined by the extension's merge function.
    metadata = PlatformMetadata.cast_from(message.metadata)
    for action in action_queue:
        for namespace, provider in self._live.of("cyst.metadata_providers").items():
            provides = self._live.description("cyst.metadata_providers", namespace).provides
            if action.id.startswith(namespace) and self._metadata_extensions.any_enabled(provides):
                view = ProviderMetadata(metadata, self._metadata_extensions, namespace, provides)
                await provider.set_metadata(action, view_of(message), view)

    # Send it to the platform. From now on, only the platform and traffic processors change the metadata.
    metadata.seal()
    self._platform.messaging.send_message(message, delay)


def _send_message(self: _Environment, message: Union[MessageRecord, Message], delay: Duration = secs(0)) -> None:
    # A request carries its sender: stamped by the sending service's messaging (ServiceMessaging), or taken over from
    # the request it was created from.

    if message.type == MessageType.REQUEST or message.type == MessageType.RESPONSE:
        self._data_store.add_message(message)
    elif message.type == MessageType.SIGNAL:
        self._data_store.add_signal(message)

    if message.type == MessageType.REQUEST or message.type == MessageType.RESPONSE:

        # ------------------------------------------------------------------------------------------------------------------
        # Processing depends on action type
        # ------------------------------------------------------------------------------------------------------------------
        action_type = ActionImpl.cast_from(message.action).type

        # ------------------------------------------------------------------------------------------------------------------
        # Composite actions
        if action_type == ActionType.COMPOSITE:
            # Request are sent to composite action manager to process
            # Responses are processed outside the messaging interface and within the main loop
            if message.type == MessageType.REQUEST:
                # Top-level composite actions count towards the action limits
                if not _admit_action(self, message):
                    return
                self._cam.execute_request(message, delay)

                action_record = action_from_request(message)
                # Composite messages do not have an assigned IP, because they are (in theory) executed locally. So, we
                # select one "random" IP from nodes IP list and use it as a source IP.
                node: Node = self._general_configuration.get_object_by_id(sender_of(message).node_id, Node)
                if node.ips:
                    action_record.src_ip = str(node.ips[0])
                self._active_actions[message.id] = action_record
            else:
                # Send it to the platform, sealed.
                PlatformMetadata.cast_from(message.metadata).seal()
                self._platform.messaging.send_message(message, delay)

        # ------------------------------------------------------------------------------------------------------------------
        # Direct actions
        elif action_type == ActionType.DIRECT:
            # Only non-composite-related messages count towards the action limits
            if message.type == MessageType.REQUEST and not self._cam.is_composite(message.id):
                if not _admit_action(self, message):
                    return
                self._active_actions[message.id] = action_from_request(message)

            # The model's components and the metadata providers are awaited, so the message departs in a task of the
            # environment. The task holds the clock, so the message departs at the time it was sent, unless a provider
            # awaits an operation with a duration. It starts at once: if nothing in it waits, the message departs before
            # send_message() returns, as it always did.
            self._spawn(_depart(self, message, delay), eager=True)

        # ------------------------------------------------------------------------------------------------------------------
        # Component actions
        # Component actions should never travel through the systems as top-level actions of a message
        else:
            if message.type == MessageType.RESPONSE:
                raise RuntimeError("Component action ended in a response. This indicates error in logic somewhere in the pipeline before.")
            else:
                r = self.messaging.create_response(message, status=Status(StatusOrigin.SYSTEM, StatusValue.ERROR),
                                                   content="Component action in response. This should not happen.",
                                                   session=message.session)
                self.messaging.send_message(r)
                return

    # Pause on request is called regardless of action type
    if message.type is MessageType.REQUEST and sender_of(message).service_id in self._pause_on_request:
        self._record_stop(Stop(StopKind.PAUSE, f"Paused on a request from {sender_of(message).service_id}."))

    # Something was sent: the run loop may have work.
    self._tasks.activity()
