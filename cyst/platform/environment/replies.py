from __future__ import annotations

from typing import TYPE_CHECKING, Optional, Union

from cyst.api.environment.message import MessageType, Status, StatusOrigin, StatusValue, StatusDetail
from cyst.api.logic.access import Authorization, AuthenticationTarget
from cyst.api.utils.duration import Duration, secs

from cyst.platform.environment.message import MessageImpl, ResponseImpl
from cyst.platform.network.node import NodeImpl

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform

# How long the sender of a dropped message waits for its response. A placeholder, like the other timings of the
# platform.
DROP_TIMEOUT = secs(1)

# The answers the platform gives instead of a message's target. Two ways, by whether there is traffic:
# - reply: a response from where the request is, back the way it came. Nodes on the way see it.
# - fail_at_sender: a failure the sender's own side produces, with nothing arriving from outside: the request couldn't
#   be sent, or no response came for it (drop). No traffic; the response is addressed as if from the request's target
#   only to match the request.


def reply(platform: CYSTPlatform, request: MessageImpl, status: Status, content: str, delay: Duration,
          auth: Optional[Union[Authorization, AuthenticationTarget]] = None) -> None:
    """A response to a request, from where the request is, back the way it came."""
    response = platform._environment_messaging.create_response(request, status, content, session=request.session,
                                                               auth=auth)
    platform._environment_messaging.send_message(response, delay)


def fail_at_sender(platform: CYSTPlatform, message: MessageImpl, status: Status, content: Optional[str],
                   delay: Duration) -> None:
    """
    A failure produced at the sender of a request, without traffic, delivered to the sender directly. It is addressed
    as if from the target the sender addressed. For a request, a new response; for a response, the response itself,
    with the status changed.
    """
    requester = message.transit.requester
    if not requester:
        return

    node = platform._network.get_node_by_id(requester.node_id)
    service = node.services.get(requester.service_id) if node else None
    if not service:
        return

    if message.type == MessageType.REQUEST:
        response = ResponseImpl.cast_from(platform.messaging.create_response(message, status, content))
        request_intent = message.intent
    else:
        response = ResponseImpl.cast_from(message)
        response.set_status(status)
        request_intent = message.transit.request_intent

    response.set_addressing(request_intent.swapped())

    platform._platform_interface.execute_task(response, service, node, delay)


def drop(platform: CYSTPlatform, node: NodeImpl, message: MessageImpl, why: str, delay: Duration,
         detail: StatusDetail = StatusDetail.RESPONSE_NOT_RECEIVED) -> None:
    """
    The message is lost at the node. The sender of the request gets NETWORK/FAILURE after a timeout: for a dropped
    request, a response; for a dropped response, the response with its status changed.

    :param why: Why the message was dropped, for the log.
    :param detail: Why the message was dropped, for the sender: by default, it just didn't arrive.
    """
    platform._message_log.debug(f"Dropping a {message.type.name.lower()} ({why}) on a node {node.id}. {message}")
    fail_at_sender(platform, message, Status(StatusOrigin.NETWORK, StatusValue.FAILURE, detail), None,
                   delay + DROP_TIMEOUT)
