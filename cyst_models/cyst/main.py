from typing import Any, Tuple, Callable, Union, List, Optional

from cyst.api.environment.configuration import EnvironmentConfiguration
from cyst.api.environment.infrastructure import EnvironmentInfrastructure
from cyst.api.environment.message import Request, Response, Status, StatusOrigin, StatusValue, StatusDetail
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.platform_specification import PlatformSpecification, PlatformType
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.logic.action import ActionDescription, ActionParameterType, ActionParameter, Action, ActionType
from cyst.api.logic.behavioral_model import BehavioralModel, BehavioralModelDescription
from cyst.api.logic.composite_action import CompositeActionManager
from cyst.api.host.service import Service
from cyst.api.logic.context import Context, ContextState
from cyst.api.logic.data import Data, DataAccess
from cyst.api.network.node import Node
from cyst.api.utils.duration import Duration, msecs


class CYSTModel(BehavioralModel):
    def __init__(self, configuration: EnvironmentConfiguration, resources: EnvironmentResources,
                 messaging: EnvironmentMessaging, infrastructure: EnvironmentInfrastructure,
                 composite_action_manager: CompositeActionManager) -> None:

        self._configuration = configuration
        self._action_store = resources.action_store
        self._exploit_store = resources.exploit_store
        self._messaging = messaging
        self._infrastructure = infrastructure
        self._cam = composite_action_manager

        self._action_store.add(ActionDescription(id="cyst:test:echo_success",
                                                 type=ActionType.DIRECT,
                                                 platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"), PlatformSpecification(PlatformType.REAL_TIME, "CYST")],
                                                 description="A testing message that returns a SERVICE|SUCCESS",
                                                 parameters=[ActionParameter(ActionParameterType.NONE, "punch_strength",
                                                                             configuration.action.create_action_parameter_domain_options("weak", ["weak", "super strong"]))]))

        self._action_store.add(ActionDescription(id="cyst:test:echo_failure",
                                                 type=ActionType.DIRECT,
                                                 platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"), PlatformSpecification(PlatformType.REAL_TIME, "CYST")],
                                                 description="A testing message that returns a SERVICE|FAILURE",
                                                 parameters=[]))

        self._action_store.add(ActionDescription(id="cyst:test:echo_error",
                                                 type=ActionType.DIRECT,
                                                 platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"), PlatformSpecification(PlatformType.REAL_TIME, "CYST")],
                                                 description="A testing message that returns a SERVICE|ERROR",
                                                 parameters=[]))

        any_value = configuration.action.create_action_parameter_domain_any()
        self._action_store.add(ActionDescription(id="cyst:network:create_session",
                                                 type=ActionType.DIRECT,
                                                 platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"), PlatformSpecification(PlatformType.REAL_TIME, "CYST")],
                                                 description="Create a session to a destination service. With the name "
                                                             "of an identity and a proof for each factor of an access "
                                                             "scheme of the service, it is a login: the authenticated "
                                                             "identity's context is bound at the session's end.",
                                                 parameters=[ActionParameter(ActionParameterType.IDENTITY, "identity",
                                                                             any_value),
                                                             ActionParameter(ActionParameterType.PROOF, "proofs",
                                                                             any_value)]))

        self._action_store.add(ActionDescription(id="cyst:host:get_services",
                                                 type=ActionType.DIRECT,
                                                 platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"), PlatformSpecification(PlatformType.REAL_TIME, "CYST")],
                                                 description="Get list of services on target node",
                                                 parameters=[]))

        self._action_store.add(ActionDescription(id="cyst:host:get_remote_services",
                                                 type=ActionType.DIRECT,
                                                 platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"), PlatformSpecification(PlatformType.REAL_TIME, "CYST")],
                                                 description="Get list of services on target node",
                                                 parameters=[]))

        self._action_store.add(ActionDescription(id="cyst:host:get_local_services",
                                                 type=ActionType.DIRECT,
                                                 platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"), PlatformSpecification(PlatformType.REAL_TIME, "CYST")],
                                                 description="Get list of services on target node",
                                                 parameters=[]))

        # Data, as the destination service sees it: the node's mounts and its own. Through a session ending on the node,
        # e.g., in a shell, with any service; otherwise only with services that serve data
        # (ServiceParameter.ENABLE_DATA). Access is checked under the context the request is performed under, or
        # anonymously.
        data_actions = [
            ("list", "List data under a path prefix, like ls -l: the paths and the data's metadata, never its content.",
             [ActionParameter(ActionParameterType.IDENTIFIER, "path", any_value)]),
            ("read", "Read data at a path, with the read right. Gives its content and sets its access time.",
             [ActionParameter(ActionParameterType.IDENTIFIER, "path", any_value)]),
            ("write", "Write data at a path, with the write right, or create it anywhere on a writable mount, owned by "
                      "the identity the request is performed under. Content is a string standing for the bytes, e.g., "
                      "a hash, and size their count.",
             [ActionParameter(ActionParameterType.IDENTIFIER, "path", any_value),
              ActionParameter(ActionParameterType.DATA, "content", any_value),
              ActionParameter(ActionParameterType.NONE, "size", any_value)]),
            ("delete", "Delete data at a path, with the write right.",
             [ActionParameter(ActionParameterType.IDENTIFIER, "path", any_value)]),
        ]
        for name, description, parameters in data_actions:
            self._action_store.add(ActionDescription(id="cyst:data:" + name,
                                                     type=ActionType.DIRECT,
                                                     platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"), PlatformSpecification(PlatformType.REAL_TIME, "CYST")],
                                                     description=description,
                                                     parameters=parameters))

        self._action_store.add(ActionDescription(id="cyst:compound:session_after_exploit",
                                                 type=ActionType.DIRECT,
                                                 platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"), PlatformSpecification(PlatformType.REAL_TIME, "CYST")],
                                                 description="Create a session after a successful application of an exploit",
                                                 parameters=[]))

        self._action_store.add(ActionDescription(id="cyst:active_service:open_session",
                                                 type=ActionType.DIRECT,
                                                 platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"), PlatformSpecification(PlatformType.REAL_TIME, "CYST")],
                                                 description="Open a session to an existing active service acting as forward/reverse shell.",
                                                 parameters=[]))

        self._action_store.add(ActionDescription(id="cyst:active_service:action_1",
                                                 type=ActionType.DIRECT,
                                                 platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"), PlatformSpecification(PlatformType.REAL_TIME, "CYST")],
                                                 description="A placeholder action for active services instead of dedicated behavioral model.",
                                                 parameters=[]))

    async def action_flow(self, message: Request) -> Tuple[Duration, Response]:
        raise RuntimeError("CYST namespace does not support composite actions")

    async def action_effect(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        if not message.action:
            raise ValueError("Action not provided")

        action_name = "_".join(message.action.fragments)
        fn: Callable[[Request, Node], Tuple[Duration, Response]] = getattr(self, "process_" + action_name, self.process_default)
        return fn(message, node)

    async def action_components(self, message: Union[Request, Response]) -> List[Action]:
        # CYST actions are component-less
        return []

    # ------------------------------------------------------------------------------------------------------------------
    # CYST:TEST
    def process_default(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        print("Could not evaluate message. Tag in `cyst` namespace unknown. " + str(message))
        return msecs(0), self._messaging.create_response(message, status=Status(StatusOrigin.SYSTEM, StatusValue.ERROR), session=message.session)

    def process_test_echo_success(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        return msecs(20), self._messaging.create_response(message, status=Status(StatusOrigin.SERVICE, StatusValue.SUCCESS),
                                                  session=message.session)

    def process_test_echo_failure(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        return msecs(20), self._messaging.create_response(message, status=Status(StatusOrigin.SERVICE, StatusValue.FAILURE),
                                                          session=message.session)

    def process_test_echo_error(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        return msecs(20), self._messaging.create_response(message, status=Status(StatusOrigin.SERVICE, StatusValue.ERROR),
                                                          session=message.session)

    # ------------------------------------------------------------------------------------------------------------------
    # CYST:NETWORK
    def process_network_create_session(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        identity = self._parameter(message, "identity")
        proofs = self._parameter(message, "proofs")
        session = self._configuration.network.create_session_from_message(message)
        if not identity and not proofs:
            return msecs(40), self._messaging.create_response(message, status=Status(StatusOrigin.SERVICE, StatusValue.SUCCESS),
                                                              session=session)

        # A login: the session gives what the authenticated identity has, or there is no session at all. With fewer
        # proofs than the scheme's factors, the session carries the pending login, answered with a challenge, which
        # meta:authenticate through the session continues.
        if isinstance(proofs, str):
            proofs = [proofs]
        new_session = session is not None and session is not message.session
        context = self._configuration.context.establish(session, identity, list(proofs or [])) \
            if new_session and identity else None
        if context is None:
            if new_session:
                self._configuration.network.close_session(session)
            return msecs(40), self._messaging.create_response(message, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                                              StatusDetail.AUTHENTICATION_NOT_APPLICABLE),
                                                              "Authentication failed", session=message.session)
        if context.state == ContextState.PENDING:
            return msecs(40), self._messaging.create_response(message, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                                              StatusDetail.AUTHENTICATION_NEXT),
                                                              self._configuration.context.get_challenge(context),
                                                              session=session)
        return msecs(40), self._messaging.create_response(message, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS),
                                                          session=session)

    @staticmethod
    def _parameter(message: Request, name: str) -> Any:
        parameter = message.action.parameters.get(name, None)
        return parameter.value if parameter is not None else None

    # ------------------------------------------------------------------------------------------------------------------
    # CYST:HOST
    def process_host_get_services(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        services = []
        for service in node.services.values():
            if service.passive_service:
                services.append((service.name, service.passive_service.version))
        return msecs(40), self._messaging.create_response(message, status=Status(StatusOrigin.SERVICE, StatusValue.SUCCESS),
                                                          session=message.session, content=services)

    def process_host_get_remote_services(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        services = []
        for service in node.services.values():
            if service.passive_service and not service.passive_service.local:
                services.append((service.name, service.passive_service.version))
        return msecs(40), self._messaging.create_response(message, status=Status(StatusOrigin.SERVICE, StatusValue.SUCCESS),
                                                          session=message.session, content=services)

    def process_host_get_local_services(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        services = []
        for service in node.services.values():
            if service.passive_service and service.passive_service.local:
                services.append((service.name, service.passive_service.version))
        return msecs(40), self._messaging.create_response(message, status=Status(StatusOrigin.SERVICE, StatusValue.SUCCESS),
                                                          session=message.session, content=services)

    # ------------------------------------------------------------------------------------------------------------------
    # CYST:DATA
    def _respond(self, message: Request, origin: StatusOrigin, value: StatusValue,
                 detail: StatusDetail = StatusDetail.UNKNOWN, content: Any = None) -> Tuple[Duration, Response]:
        return msecs(40), self._messaging.create_response(message, Status(origin, value, detail), content,
                                                          session=message.session)

    def _data_request(self, message: Request, node: Node) -> Tuple[Optional[Service], Optional[Context], Optional[str],
                                                                   Optional[Tuple[Duration, Response]]]:
        """The service whose data the request is for, the context to check access under, and the path, or the response
        refusing the request."""
        service = node.services.get(message.dst_service)
        if service is None or service.passive_service is None:
            return None, None, None, self._respond(message, StatusOrigin.NODE, StatusValue.ERROR,
                                                   StatusDetail.SERVICE_NOT_EXISTING,
                                                   f"No service {message.dst_service} that serves data")
        through_session = message.session is not None and message.session.end[0] in node.ips
        if not through_session and not service.passive_service.enable_data:
            return None, None, None, self._respond(message, StatusOrigin.NODE, StatusValue.ERROR,
                                                   StatusDetail.SESSION_NOT_PROVIDED,
                                                   f"The service {service.name} doesn't serve data without a session")
        path = self._parameter(message, "path")
        if not path:
            return None, None, None, self._respond(message, StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                   StatusDetail.ACTION_PARAMETER_NOT_PROVIDED, "No path")
        # The context the request is performed under, or else of a token it carries; none for an anonymous request
        contexts = self._configuration.context.get_contexts(message)
        return service, contexts[0] if contexts else None, path, None

    def _allowed(self, data: Data, context: Optional[Context], access: DataAccess, node: Node) -> bool:
        return self._configuration.data.check_access(data, context, access,
                                                     None if context else self._configuration.identity.get_scope(node))

    def _not_existing(self, message: Request, path: str) -> Tuple[Duration, Response]:
        return self._respond(message, StatusOrigin.SERVICE, StatusValue.FAILURE, StatusDetail.DATA_NOT_EXISTING,
                             f"{path}: No such file or directory")

    def _denied(self, message: Request, path: str) -> Tuple[Duration, Response]:
        return self._respond(message, StatusOrigin.SERVICE, StatusValue.FAILURE, StatusDetail.DATA_ACCESS_DENIED,
                             f"{path}: Permission denied")

    def process_data_list(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        service, context, path, refused = self._data_request(message, node)
        if refused:
            return refused
        return self._respond(message, StatusOrigin.SERVICE, StatusValue.SUCCESS,
                             content=self._configuration.data.list(node, path, service))

    def process_data_read(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        service, context, path, refused = self._data_request(message, node)
        if refused:
            return refused
        data = self._configuration.data.resolve(node, path, service)
        if data is None:
            return self._not_existing(message, path)
        if not self._allowed(data, context, DataAccess.READ, node):
            return self._denied(message, path)
        return self._respond(message, StatusOrigin.SERVICE, StatusValue.SUCCESS,
                             content=self._configuration.data.read(node, path, service))

    def process_data_write(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        service, context, path, refused = self._data_request(message, node)
        if refused:
            return refused
        content, size = self._parameter(message, "content"), self._parameter(message, "size")
        if content is None or size is None:
            return self._respond(message, StatusOrigin.SERVICE, StatusValue.FAILURE,
                                 StatusDetail.ACTION_PARAMETER_NOT_PROVIDED, "No content or size")
        data_interface = self._configuration.data
        data = data_interface.resolve(node, path, service)
        try:
            if data is not None:
                if not self._allowed(data, context, DataAccess.WRITE, node):
                    return self._denied(message, path)
                data_interface.write(node, path, content, size, service)
            elif context is None or context.state != ContextState.ACTIVE:
                # New data needs an owner: an anonymous request can't create any.
                return self._denied(message, path)
            else:
                data_interface.create(node, path, context.identity, content, size, service)
        except PermissionError:
            return self._denied(message, path)
        except FileNotFoundError:
            return self._not_existing(message, path)
        return self._respond(message, StatusOrigin.SERVICE, StatusValue.SUCCESS)

    def process_data_delete(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        service, context, path, refused = self._data_request(message, node)
        if refused:
            return refused
        data_interface = self._configuration.data
        data = data_interface.resolve(node, path, service)
        if data is None:
            return self._not_existing(message, path)
        if not self._allowed(data, context, DataAccess.WRITE, node):
            return self._denied(message, path)
        try:
            data_interface.delete(node, path, service)
        except PermissionError:
            return self._denied(message, path)
        return self._respond(message, StatusOrigin.SERVICE, StatusValue.SUCCESS)

    # ------------------------------------------------------------------------------------------------------------------
    # CYST:COMPOUND
    def process_compound_session_after_exploit(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        # TODO: Add check if exploit category and locality is ok
        # Check if the service is running on the target
        error = ""
        if not message.dst_service:
            error = "Service for session creation not specified"
        # and that an exploit is provided
        elif not message.action.exploit:
            error = "Exploit not specified to ensure session creation"
        # and it actually works
        elif not self._exploit_store.evaluate_exploit(message.action.exploit, message, node):
            error = f"Service {message.dst_service} not exploitable using the exploit {message.action.exploit.id}"

        if error:
            return msecs(20), self._messaging.create_response(message, Status(StatusOrigin.NODE, StatusValue.ERROR), error,
                                                              session=message.session)

        session = self._configuration.network.create_session_from_message(message)
        # The exploit takes the service over: the new session gives what the service runs as
        service = node.services.get(message.dst_service)
        if session is not None and session is not message.session and service is not None:
            self._configuration.context.inherit(session, service)
        return msecs(100), self._messaging.create_response(message, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS),
                                                           session=session)

    # ------------------------------------------------------------------------------------------------------------------
    # CYST:ACTIVE_SERVICE
    def process_active_service_action_1(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        # These actions cannot be called on passive services
        return msecs(60), self._messaging.create_response(message, Status(StatusOrigin.SYSTEM, StatusValue.ERROR),
                                                          "Cannot call active service placeholder actions on passive services.",
                                                          session=message.session)

    def process_active_service_action_2(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        # These actions cannot be called on passive services
        return msecs(60), self._messaging.create_response(message, Status(StatusOrigin.SYSTEM, StatusValue.ERROR),
                                                          "Cannot call active service placeholder actions on passive services.",
                                                          session=message.session)

    def process_active_service_action_3(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        # These actions cannot be called on passive services
        return msecs(60), self._messaging.create_response(message, Status(StatusOrigin.SYSTEM, StatusValue.ERROR),
                                                          "Cannot call active service placeholder actions on passive services.",
                                                          session=message.session)

    def process_active_service_open_session(self, message: Request, node: Node):
        # These actions cannot be called on passive services
        return msecs(40), self._messaging.create_response(message, Status(StatusOrigin.SYSTEM, StatusValue.ERROR),
                                                          "Cannot open session with service that's not an active shell service",
                                                          session=message.session)


def create_cyst_model(configuration: EnvironmentConfiguration, resources: EnvironmentResources,
                      messaging: EnvironmentMessaging,
                      infrastructure: EnvironmentInfrastructure,
                      composite_action_manager: CompositeActionManager) -> BehavioralModel:
    model = CYSTModel(configuration, resources, messaging, infrastructure, composite_action_manager)
    return model


behavioral_model_description = BehavioralModelDescription(
    namespace="cyst",
    version="0.7.0",
    description="Behavioral model that is equivalent to CYST actionable API",
    creation_fn=create_cyst_model,
    platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"), PlatformSpecification(PlatformType.REAL_TIME, "CYST")]
)
