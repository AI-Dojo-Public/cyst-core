from __future__ import annotations

import asyncio
import sys

from heapq import heappush
from netaddr import IPAddress
from typing import TYPE_CHECKING, Optional, Any, Union, Dict, List

from cyst.api.environment.data_model import ActionModel
from cyst.api.environment.message import Request, Response, Status, Message, MessageType, StatusValue, StatusOrigin, \
    ComponentState, Signal
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.platform_interface import PlatformMetadata
from cyst.api.logic.access import Authorization, AuthenticationTarget, AuthenticationToken
from cyst.api.logic.action import Action, ActionType
from cyst.api.network.node import Node
from cyst.api.network.session import Session, SessionKind
from cyst.api.utils.duration import Duration, secs

from cyst.core.environment.run_loop import Stop, StopKind
from cyst.core.logic.action import ActionImpl
from cyst.core.logic.metadata import ProviderMetadata

if TYPE_CHECKING:
    from cyst.core.environment.environment import _Environment


class EnvironmentMessagingImpl(EnvironmentMessaging):
    def __init__(self, env: _Environment):
        self._env = env

    def send_message(self, message: Message, delay: Duration = secs(0)) -> None:
        _send_message(self._env, message, delay)

    def create_request(self, dst_ip: Union[str, IPAddress], dst_service: str = "", action: Optional[Action] = None,
                       session: Optional[Session] = None,
                       auth: Optional[Union[Authorization, AuthenticationToken]] = None,
                       original_request: Optional[Request] = None) -> Request:
        request = self._env.platform.messaging.create_request(dst_ip, dst_service, action, session, auth,
                                                              original_request)
        if original_request:
            # Sent as from the original request's sender; a service sending it sends it as itself (ServiceMessaging)
            request.platform_specific["caller_id"] = original_request.platform_specific["caller_id"]
        return request

    def create_response(self, request: Request, status: Status, content: Optional[Any] = None,
                        session: Optional[Session] = None,
                        auth: Optional[Union[Authorization, AuthenticationTarget]] = None,
                        original_response: Optional[Response] = None):
        return self._env.platform.messaging.create_response(request, status, content, session, auth, original_response)

    def create_signal(self, signal_origin: str, state: ComponentState, effect_origin: str,
                      effect_message: Optional[int] = None, effect_description: str = "",
                      effect_parameters: Optional[Dict[str, Any]] = None) -> Signal:
        return self._env.platform.messaging.create_signal(signal_origin, state, effect_origin, effect_message,
                                                          effect_description, effect_parameters)

    def open_session(self, request: Request, reverse_direction: bool = False,
                     kind: SessionKind = SessionKind.PROXY) -> Session:
        return self._env.platform.messaging.open_session(request, reverse_direction, kind)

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

    def __init__(self, messaging: EnvironmentMessagingImpl, service_id: str):
        self._messaging = messaging
        self._service_id = service_id

    def send_message(self, message: Message, delay: Duration = secs(0)) -> None:
        if isinstance(message, Request):
            message.platform_specific["caller_id"] = self._service_id
        self._messaging.send_message(message, delay)

    def create_request(self, dst_ip: Union[str, IPAddress], dst_service: str = "", action: Optional[Action] = None,
                       session: Optional[Session] = None,
                       auth: Optional[Union[Authorization, AuthenticationToken]] = None,
                       original_request: Optional[Request] = None) -> Request:
        return self._messaging.create_request(dst_ip, dst_service, action, session, auth, original_request)

    def create_response(self, request: Request, status: Status, content: Optional[Any] = None,
                        session: Optional[Session] = None,
                        auth: Optional[Union[Authorization, AuthenticationTarget]] = None,
                        original_response: Optional[Response] = None):
        return self._messaging.create_response(request, status, content, session, auth, original_response)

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
        node_id, service_name = self._service_id.split(".")
        node = self._messaging._env._general_configuration.get_object_by_id(node_id, Node)
        if not any(ip in node.ips and service == service_name for ip, service in (session.start, session.end)):
            raise RuntimeError(f"Only a service at either end of a session can close it, which {self._service_id} "
                               f"isn't.")
        self._messaging.close_session(session)


# ----------------------------------------------------------------------------------------------------------------------
def extract_metadata_action(action: Action, action_list: List[Action]):
    if not action.components:
        action_list.append(action)
    else:
        for c in action.components:
            extract_metadata_action(c, action_list)


def _send_message(self: _Environment, message: Message, delay: Duration = secs(0)) -> None:
    # A request carries its sender: stamped by the sending service's messaging (ServiceMessaging), or taken over from
    # the request it was created from.

    if message.type == MessageType.REQUEST or message.type == MessageType.RESPONSE:
        self._data_store.add_message(message)
    elif message.type == MessageType.SIGNAL:
        self._data_store.add_signal(message)

    # I would much rather check by the MessageType, but then the type inspection would not work down the line :-/
    if isinstance(message, Request) or isinstance(message, Response):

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
                self._cam.execute_request(message, delay)
                # Top-level composite actions counts towards the action limit
                caller_id = message.platform_specific["caller_id"]
                action_count = self._action_counts.get(caller_id, 0) + 1
                self._action_counts[caller_id] = action_count

                if action_count > self._highest_action_count:
                    self._highest_action_count = action_count
                    self._highest_action_actor = caller_id

                action_record = ActionModel.from_request(self.infrastructure.statistics.run_id, message)
                # Composite messages do not have an assigned IP, because they are (in theory) executed locally. So, we
                # select one "random" IP from nodes IP list and use it as a source IP.
                node_id, _ = caller_id.split(".")
                node: Node = self._general_configuration.get_object_by_id(node_id, Node)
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
            # Only non-composite-related messages count towards the action limit
            if message.type == MessageType.REQUEST and not self._cam.is_composite(message.id):
                caller_id = message.platform_specific["caller_id"]
                action_count = self._action_counts.get(caller_id, 0) + 1
                self._action_counts[caller_id] = action_count

                if action_count > self._highest_action_count:
                    self._highest_action_count = action_count
                    self._highest_action_actor = caller_id

                self._active_actions[message.id] = ActionModel.from_request(self.infrastructure.statistics.run_id,
                                                                            message)

            # --------------------------------------------------------------------------------------------------------------
            # Call the behavioral model to add components to direct actions
            # We ignore actions without behavioral models, such as direct agent-agent actions.
            if message.action.namespace in self._behavioral_models:
                message.action.components.extend(self._behavioral_models[message.action.namespace].action_components(message))

            # --------------------------------------------------------------------------------------------------------------
            # Enrich the message with metadata. The rule of thumb is that actions with components get the metadata from
            # them. Otherwise, their metadata provider is queried. Providers set values in the metadata the message
            # already carries, so that nothing written before sending, e.g., by an agent, gets lost.
            action_queue = []
            extract_metadata_action(message.action, action_queue)

            # Providers are called only if they set an extension enabled in the run, and they can set only the
            # extensions they declare. Values set by several writers are combined by the extension's merge function.
            metadata = PlatformMetadata.cast_from(message.metadata)
            for action in action_queue:
                for namespace, registered in self._metadata_providers.items():
                    if action.id.startswith(namespace) and self._metadata_extensions.any_enabled(registered.provides):
                        view = ProviderMetadata(metadata, self._metadata_extensions, namespace, registered.provides)
                        registered.provider.set_metadata(action, message, view)

            # --------------------------------------------------------------------------------------------------------------
            # Send it to the platform. From now on, only the platform and traffic processors change the metadata.
            metadata.seal()
            self._platform.messaging.send_message(message, delay)

        # ------------------------------------------------------------------------------------------------------------------
        # Component actions
        # Component actions should never travel through the systems as top-level actions of a message
        else:
            if message.type == MessageType.RESPONSE:
                raise RuntimeError("Component action ended in a response. This indicates error in logic somewhere in the pipeline before.")
            else:
                r = self.messaging.create_response(message.cast_to(Request), status=Status(StatusOrigin.SYSTEM, StatusValue.ERROR),
                                                   content="Component action in response. This should not happen.",
                                                   session=message.session, auth=message.auth)
                self.messaging.send_message(r)
                return

    # Pause on request is called regardless of action type
    if message.type is MessageType.REQUEST and message.platform_specific["caller_id"] in self._pause_on_request:
        self._record_stop(Stop(StopKind.PAUSE, f"Paused on a request from {message.platform_specific['caller_id']}."))

    # Something was sent: the run loop may have work.
    self._tasks.activity()
