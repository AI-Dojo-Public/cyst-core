from dataclasses import dataclass
from typing import Any, Tuple, Dict, Callable, List

from netaddr import IPAddress

from cyst.api.environment.configuration import EnvironmentConfiguration
from cyst.api.environment.infrastructure import EnvironmentInfrastructure
from cyst.api.environment.message import Request, Response, Status, StatusOrigin, StatusValue, StatusDetail, Message
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.platform_specification import PlatformSpecification, PlatformType
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.logic.action import ActionDescription, ActionParameterType, ActionParameter, ActionType, Action
from cyst.api.logic.behavioral_model import BehavioralModel, BehavioralModelDescription
from cyst.api.logic.context import ContextState
from cyst.api.logic.composite_action import CompositeActionManager
from cyst.api.network.node import Node
from cyst.api.utils.duration import Duration, msecs


@dataclass
class AuthenticationTracker:
    src_ip: str
    src_service: str
    dst_ip: str
    dst_service: str
    identity: str
    step: int
    time: int
    attempts: int


class METAModel(BehavioralModel):
    def __init__(self, configuration: EnvironmentConfiguration, resources: EnvironmentResources,
                 messaging: EnvironmentMessaging,
                 infrastructure: EnvironmentInfrastructure,
                 composite_action_manager: CompositeActionManager) -> None:

        self._configuration = configuration
        self._action_store = resources.action_store
        self._exploit_store = resources.exploit_store
        self._messaging = messaging
        self._authentications: Dict[Tuple[str, str, str, str, str], AuthenticationTracker] = {}
        self._infrastructure = infrastructure
        self._cam = composite_action_manager

        self._action_store.add(ActionDescription(id="meta:inspect:node",
                                                 type=ActionType.DIRECT,
                                                 platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"), PlatformSpecification(PlatformType.REAL_TIME, "CYST")],
                                                 description="Discovery of hosts in a network. Equivalent to ping scanning.",
                                                 parameters=[]))

        any_value = configuration.action.create_action_parameter_domain_any()
        self._action_store.add(ActionDescription(id="meta:authenticate",
                                                 type=ActionType.DIRECT,
                                                 platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"), PlatformSpecification(PlatformType.REAL_TIME, "CYST")],
                                                 description="Authentication against a service, with the name of an "
                                                             "identity and a proof for each factor of its access "
                                                             "scheme, e.g., a password. A scheme issuing tokens "
                                                             "answers with a token, e.g., a session cookie.",
                                                 parameters=[ActionParameter(ActionParameterType.IDENTITY, "identity",
                                                                             any_value),
                                                             ActionParameter(ActionParameterType.PROOF, "proofs",
                                                                             any_value)]))

    async def action_flow(self, message: Request) -> Tuple[Duration, Response]:
        raise RuntimeError("META behavioral model does not support composite actions.")

    async def action_components(self, message: Message) -> List[Action]:
        # META actions are component-less
        return []

    async def action_effect(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        if not message.action:
            raise ValueError("Action not provided")

        action_name = "_".join(message.action.fragments)
        fn: Callable[[Request, Node], Tuple[Duration, Response]] = getattr(self, "process_" + action_name, self.process_default)
        return fn(message, node)

    def process_default(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        print("Could not evaluate message. Tag in `meta` namespace unknown. " + str(message))
        return msecs(0), self._messaging.create_response(message, status=Status(StatusOrigin.SYSTEM, StatusValue.ERROR), session=message.session)

    def process_inspect_node(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        error = ""
        if message.src_ip != IPAddress("127.0.0.1"):  # Local IP has a free pass
            if not message.session:
                error = "Session not provided"
            elif message.session.end[0] not in [x.ip for x in node.interfaces]:
                error = "Session does not end in required node"

        if error:
            return msecs(0), self._messaging.create_response(message, Status(StatusOrigin.NETWORK, StatusValue.FAILURE), error, session=message.session)

        return msecs(40), self._messaging.create_response(message, Status(StatusOrigin.NODE, StatusValue.SUCCESS),
                                                          node, session=message.session)

    def process_authenticate(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        # An actor gives the name of an identity and proofs, one for each factor of an access scheme of the service,
        # e.g., a password read from a configuration file. With fewer proofs than a scheme's factors, the login is
        # pending and answered with a challenge for the next factor; the actor continues it with the next proofs,
        # carrying the pending token, or through the session the pending login is bound at.
        identity = self._parameter(message, "identity")
        proofs = self._parameter(message, "proofs") or []
        if isinstance(proofs, str):
            proofs = [proofs]

        contexts = self._configuration.context
        pending = next((c for c in contexts.get_contexts(message) if c.state == ContextState.PENDING), None)
        if pending is not None:
            context = contexts.advance(pending, list(proofs))
        else:
            if not identity:
                return self._not_provided(message, "No identity or proofs provided")
            service = node.services.get(message.dst_service)
            if service is None:
                return self._not_provided(message, "Service does not exist on this node")
            # A login whose scheme issues tokens, e.g., a web login: the context is referenced by an issued token
            context = contexts.establish(service, identity, list(proofs))

        if context is None or context.state == ContextState.ENDED:
            return msecs(20), self._messaging.create_response(message, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                                              StatusDetail.AUTHENTICATION_NOT_APPLICABLE),
                                                              "Authentication failed", session=message.session)

        token = contexts.get_token(context)
        tokens = [token] if token else []
        if context.state == ContextState.PENDING:
            return msecs(20), self._messaging.create_response(message, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                                              StatusDetail.AUTHENTICATION_NEXT),
                                                              contexts.get_challenge(context), session=message.session,
                                                              tokens=tokens)
        return msecs(20), self._messaging.create_response(message, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS),
                                                          "Authorized", session=message.session, tokens=tokens)

    def _not_provided(self, message: Request, text: str) -> Tuple[Duration, Response]:
        return msecs(20), self._messaging.create_response(message, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                                          StatusDetail.AUTHENTICATION_NOT_PROVIDED),
                                                          text, session=message.session)

    @staticmethod
    def _parameter(message: Request, name: str) -> Any:
        parameter = message.action.parameters.get(name, None)
        if parameter is None:
            return None
        if not isinstance(parameter, ActionParameter):
            raise RuntimeError("Wrong object type supplied as action parameter. Type: " + str(type(parameter)))
        return parameter.value

def create_meta_model(configuration: EnvironmentConfiguration, resources: EnvironmentResources,
                      messaging: EnvironmentMessaging,
                      infrastructure: EnvironmentInfrastructure,
                      composite_action_manager: CompositeActionManager) -> BehavioralModel:
    model = METAModel(configuration, resources, messaging, infrastructure, composite_action_manager)
    return model


behavioral_model_description = BehavioralModelDescription(
    namespace="meta",
    version="0.7.0",
    description="Interpreter for auxiliary actions needed to supplement",
    creation_fn=create_meta_model,
    platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"), PlatformSpecification(PlatformType.REAL_TIME, "CYST")]
)