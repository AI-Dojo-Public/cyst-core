from abc import ABC, abstractmethod
from deprecated.sphinx import versionchanged, versionadded
from netaddr import IPAddress
from typing import Any, Optional, Union, Dict, List

from cyst.api.environment.message import Message, Request, Response, Status, Signal, ComponentState
from cyst.api.logic.action import Action
from cyst.api.network.session import Session, SessionKind
from cyst.api.utils.duration import Duration, secs


class EnvironmentMessaging(ABC):
    """
    This interface enables creating and sending of messages within simulation.
    """

    @versionchanged(version="0.7.0", reason="The delay is a Duration.")
    @abstractmethod
    def send_message(self, message: Message, delay: Duration = secs(0)) -> None:
        """
        Sends a message into the simulation for processing. The system will attempt to route the message to its
        destination. If there is a problem with delivery, an indication of it will be received in form of another
        message. This call always succeeds.

        :param message: The message to be sent.
        :type message: Message

        :param delay: A delay, in the platform's time, between calling of this function and the actual dispatching of
            the message into the simulated infrastructure.
        :type delay: Duration

        :return: None
        """

    @abstractmethod
    @versionchanged(version="0.6.0", reason="Added original request parameter to enable request copying")
    @versionchanged(version="0.7.0", reason="The presented authentication tokens replace auth.")
    def create_request(self, dst_ip: Union[str, IPAddress], dst_service: str = "", action: Optional[Action] = None,
                       session: Optional[Session] = None,
                       presented_tokens: Optional[List[str]] = None,
                       original_request: Optional[Request] = None) -> Request:
        """
        Creates a message of type REQUEST. This function is a domain of active services.

        :param dst_ip: A destination IP address. If provided in the string form, it will attempt to convert it
            internally into the IPAddress.
        :type dst_ip: Union[str, IPAddress]

        :param dst_service: The name of the service this message should be routed to.
        :type dst_service: str

        :param action: An action that should be performed at the destination. Even though this function technically
            enables action-less message, it is an implementation detail and such message would be dropped at the first
            hop. TODO: Check it.
        :type action: Action

        :param session: An optional session to use for a routing of this message.
        :type session: Session

        :param presented_tokens: The authentication tokens the request presents, by their content, e.g., a session
            cookie a login issued, or one found on a compromised node.
        :type presented_tokens: Optional[List[str]]

        :param original_request: If provided, values from the original request are used to fill blanks in the new
            request. This is seldom needed in agent's code and is more useful when creating behavioral models.
        :type original_request: Request

        :return: A Request to be sent.
        """

    @abstractmethod
    @versionchanged(version="0.6.0", reason="Added original response parameter to enable response copying")
    @versionchanged(version="0.7.0", reason="The issued authentication tokens replace auth. The content must be a "
                                             "value.")
    def create_response(self, request: Request, status: Status, content: Optional[Any] = None,
                        session: Optional[Session] = None, issued_tokens: Optional[List[str]] = None,
                        original_response: Optional[Response] = None) -> Response:
        """
        Creates a message of type RESPONSE. This response is always created from a request.

        :param request: The request to which this response is created.
        :type request: Request

        :param status: A status code of the response.
        :type status: Status

        :param content: A message body: a value, a snapshot of what the destination answers. Built-in types, enums,
            IP addresses and networks, versions, durations, frozen dataclasses, e.g., the descriptions of nodes and data
            (see :class:`cyst.api.network.node.NodeDescription`), and tuples, lists, sets and dicts of them; and
            sessions, which are handles to hold. Never the environment's objects, e.g., a node or an identity: a
            description of them instead. Containers are copied, so the sender's own stay its.
        :type content: Optional[Any]

        :raises ValueError: If the content isn't a value.

        :param session: Either the original session that is inherited from the request, or a new session that is created
            as a part of request processing. If the request arrived through a session, a session must be present with
            the response. Otherwise, the message would not be correctly routed.
        :type session: Session

        :param issued_tokens: The authentication tokens the destination issues, e.g., on a login (see
            :func:`cyst.api.environment.configuration.ContextConfiguration.get_token`). Not the tokens the request
            presented, which aren't sent back.
        :type issued_tokens: Optional[List[str]]

        :param original_response: If provided, values from the original response are used to fill blanks in the new
            request. This is seldom needed in agent's code and is more useful when creating behavioral models.
        :type original_response: Response

        :return: A response to be sent.
        """

    @abstractmethod
    @versionadded(version="0.6.0")
    def create_signal(self, signal_origin: str, state: ComponentState, effect_origin: str,
                      effect_message: Optional[int] = None, effect_description: str = "",
                      effect_parameters: Optional[Dict[str, Any]] = None) -> Signal:
        """
        Creates a message of type SIGNAL.

        :param signal_origin: An identification of a source of the signal. Usually an ID of your component.
        :type signal_origin: str

        :param state: A new state that the component entered.
        :type state: ComponentState

        :param effect_origin: An identification of a source of the state change that prompted the signal emission.
        :type effect_origin: str

        :param effect_message: An ID of a message that caused the state change.
        :type effect_message: Optional[int]

        :param effect_description: A description of an effect used mainly for later analysis.
        :type effect_description: str

        :param effect_parameters: Additional information related to the state change.
        :type effect_parameters: Optional[Dict[str, Any]]
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def close_session(self, session: Session) -> None:
        """
        Closes a session, and with it every session running inside it. Only a service at either end of the session can
        close it, as the user of a shell can exit it, or the server can drop the connection.

        :param session: The session to close.
        :type session: Session

        :raises RuntimeError: If the calling service isn't at either end of the session.

        :return: None
        """

    @versionchanged(version="0.7.0", reason="Added the kind parameter.")
    @abstractmethod
    def open_session(self, request: Request, reverse_direction: bool = False,
                     kind: SessionKind = SessionKind.PROXY) -> Session:
        """
        Opens a session to the source of the request. If the request already contains a session, it will append the
        session, unless the current node is an endpoint of that session. In that case, the same session is returned.

        :param request: The request from which the session is established.
        :type request: Request
        :param reverse_direction: Whether the direction of the shell is reversed or not.
        :type reverse_direction: bool
        :param kind: What kind of tunnel the session is: whether its end forwards messages as itself (a proxy), or
            routes them on (a VPN).
        :type kind: SessionKind

        :return: A session to the request source.
        """
