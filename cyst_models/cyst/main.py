from typing import Any, Tuple, Callable, Union, List, Optional

from netaddr import IPAddress

from cyst.api.environment.configuration import EnvironmentConfiguration
from cyst.api.environment.errors import InvalidKeyError
from cyst.api.environment.infrastructure import EnvironmentInfrastructure
from cyst.api.environment.message import Request, Response, Status, StatusOrigin, StatusValue, StatusDetail
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.platform_specification import PlatformSpecification, PlatformType
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.logic.action import ActionDescription, ActionParameterType, ActionParameter, Action, ActionType
from cyst.api.logic.behavioral_model import BehavioralModel, BehavioralModelDescription
from cyst.api.logic.composite_action import CompositeActionManager
from cyst.api.host.service import Service
from cyst.api.logic.context import Context, ContextKind, ContextState
from cyst.api.logic.sealing import Sealed
from cyst.api.network.node import Node
from cyst.api.utils.description import describe_data, describe_node
from cyst.api.utils.duration import Duration, mins, msecs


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

        self._action_store.add(ActionDescription(id="cyst:identity:authenticate",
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

        self._action_store.add(ActionDescription(id="cyst:identity:assume",
                                                 type=ActionType.DIRECT,
                                                 platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"), PlatformSpecification(PlatformType.REAL_TIME, "CYST")],
                                                 description="Assume another identity through a session ending on "
                                                             "the node, as su or sudo do, if a grant of the node's "
                                                             "scope allows it: with the other identity's proof, the "
                                                             "own one, or none, as the grant says. Exiting it returns "
                                                             "to the identity before.",
                                                 parameters=[ActionParameter(ActionParameterType.IDENTITY, "identity",
                                                                             any_value),
                                                             ActionParameter(ActionParameterType.PROOF, "proofs",
                                                                             any_value)]))

        self._action_store.add(ActionDescription(id="cyst:host:inspect",
                                                 type=ActionType.DIRECT,
                                                 platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"), PlatformSpecification(PlatformType.REAL_TIME, "CYST")],
                                                 description="Inspect the node: a description of its "
                                                             "interfaces and passive services. Locally, or through "
                                                             "a session ending on the node.",
                                                 parameters=[]))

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
        # (ServiceParameter.ENABLE_DATA). Access is checked under the request's first context: the one it is performed
        # under, or else of a token it carries, or else anonymous.
        data_actions = [
            ("list", "List data under a path prefix, like ls -l: the paths and the data's metadata, never its content.",
             [ActionParameter(ActionParameterType.IDENTIFIER, "path", any_value)]),
            ("read", "Read data at a path, with the read right. Gives its content and sets its access time. Sealed "
                     "data open with the key, if given, or if the identity the request is performed under holds it; "
                     "otherwise they give a sealed value. Data storing credentials give their entries.",
             [ActionParameter(ActionParameterType.IDENTIFIER, "path", any_value),
              ActionParameter(ActionParameterType.DATA, "key", any_value)]),
            ("write", "Write data at a path, with the write right, or create it anywhere on a writable mount, owned by "
                      "the identity the request is performed under. Content is a string standing for the bytes, e.g., "
                      "a hash, or what a read gave, and size their count. With a key, the content is sealed with it.",
             [ActionParameter(ActionParameterType.IDENTIFIER, "path", any_value),
              ActionParameter(ActionParameterType.DATA, "content", any_value),
              ActionParameter(ActionParameterType.NONE, "size", any_value),
              ActionParameter(ActionParameterType.DATA, "key", any_value)]),
            ("encrypt", "Seal data at a path in place with a key, with the write right, as ransomware does.",
             [ActionParameter(ActionParameterType.IDENTIFIER, "path", any_value),
              ActionParameter(ActionParameterType.DATA, "key", any_value)]),
            ("decrypt", "Open sealed data at a path in place, with the write right, with the key, or if the identity "
                        "the request is performed under holds it.",
             [ActionParameter(ActionParameterType.IDENTIFIER, "path", any_value),
              ActionParameter(ActionParameterType.DATA, "key", any_value)]),
            ("crack", "Crack the hashes in data at a path, with the read right, typically offline on one's own node: "
                      "gives what a read gives, with the hashes that yield replaced by the passwords. The data don't "
                      "change. Takes a fixed time.",
             [ActionParameter(ActionParameterType.IDENTIFIER, "path", any_value)]),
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
        # cyst:identity:authenticate through the session continues.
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

    def _proofs(self, message: Request) -> List[Union[str, Sealed]]:
        proofs = self._parameter(message, "proofs") or []
        return [proofs] if isinstance(proofs, (str, Sealed)) else list(proofs)

    # ------------------------------------------------------------------------------------------------------------------
    # CYST:IDENTITY
    def process_identity_authenticate(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        # An actor gives the name of an identity and proofs, one for each factor of an access scheme of the service,
        # e.g., a password read from a configuration file. With fewer proofs than a scheme's factors, the login is
        # pending and answered with a challenge for the next factor; the actor continues it with the next proofs,
        # carrying the pending token, or through the session the pending login is bound at.
        identity = self._parameter(message, "identity")
        proofs = self._proofs(message)

        contexts = self._configuration.context
        pending = next((c for c in contexts.get_contexts(message) if c.state == ContextState.PENDING), None)
        if pending is not None:
            context = contexts.advance(pending, proofs)
        else:
            if not identity:
                return self._login_failed(message, StatusDetail.AUTHENTICATION_NOT_PROVIDED,
                                          "No identity or proofs provided")
            service = node.services.get(message.dst_service)
            if service is None:
                return self._login_failed(message, StatusDetail.AUTHENTICATION_NOT_PROVIDED,
                                          "Service does not exist on this node")
            # A login whose scheme issues tokens, e.g., a web login: the context is referenced by an issued token
            context = contexts.establish(service, identity, proofs)

        if context is None or context.state == ContextState.ENDED:
            return self._login_failed(message, StatusDetail.AUTHENTICATION_NOT_APPLICABLE, "Authentication failed")

        token = contexts.get_token(context)
        tokens = [token] if token else []
        if context.state == ContextState.PENDING:
            return msecs(20), self._messaging.create_response(message, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                                              StatusDetail.AUTHENTICATION_NEXT),
                                                              contexts.get_challenge(context), session=message.session,
                                                              issued_tokens=tokens)
        return msecs(20), self._messaging.create_response(message, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS),
                                                          "Authorized", session=message.session, issued_tokens=tokens)

    def process_identity_assume(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        # Under the context at the end of the session the request came through, e.g., a shell: the assumed identity
        # replaces it there, and ending it returns to the one before, as exiting su does
        identity = self._parameter(message, "identity")
        if not identity:
            return self._login_failed(message, StatusDetail.AUTHENTICATION_NOT_PROVIDED, "No identity provided")
        context = self._configuration.context.get_contexts(message)[0]
        through_session = message.session is not None and message.session.end[0] in node.ips
        if not through_session or context.kind != ContextKind.CHANNEL or context.state != ContextState.ACTIVE:
            return self._login_failed(message, StatusDetail.AUTHORIZATION_NOT_PROVIDED,
                                      "Identities are assumed in a session ending on the node")
        try:
            assumed = self._configuration.context.assume(context, identity, self._proofs(message))
        except ValueError:
            # Not the context currently at the session's end
            assumed = None
        if assumed is None:
            return self._login_failed(message, StatusDetail.AUTHENTICATION_NOT_APPLICABLE, "Authentication failed")
        return msecs(20), self._messaging.create_response(message, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS),
                                                          session=message.session)

    def _login_failed(self, message: Request, detail: StatusDetail, text: str) -> Tuple[Duration, Response]:
        return msecs(20), self._messaging.create_response(message, Status(StatusOrigin.SERVICE, StatusValue.FAILURE,
                                                                          detail), text, session=message.session)

    # ------------------------------------------------------------------------------------------------------------------
    # CYST:HOST
    def process_host_inspect(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        error = ""
        if message.src_ip != IPAddress("127.0.0.1"):  # Local IP has a free pass
            if not message.session:
                error = "Session not provided"
            elif message.session.end[0] not in [x.ip for x in node.interfaces]:
                error = "Session does not end in required node"

        if error:
            return msecs(0), self._messaging.create_response(message, Status(StatusOrigin.NETWORK, StatusValue.FAILURE),
                                                             error, session=message.session)

        return msecs(40), self._messaging.create_response(message, Status(StatusOrigin.NODE, StatusValue.SUCCESS),
                                                          describe_node(node), session=message.session)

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
    # How long cracking takes: a placeholder for a model of the strength of credentials and of the cost of cracking
    CRACKING_DURATION = mins(30)

    def _respond(self, message: Request, origin: StatusOrigin, value: StatusValue,
                 detail: StatusDetail = StatusDetail.UNKNOWN, content: Any = None,
                 duration: Duration = msecs(40)) -> Tuple[Duration, Response]:
        return duration, self._messaging.create_response(message, Status(origin, value, detail), content,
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
        # The context the request is performed under, or else of a token it carries, or else anonymous
        return service, self._configuration.context.get_contexts(message)[0], path, None

    def _not_existing(self, message: Request, path: str) -> Tuple[Duration, Response]:
        return self._respond(message, StatusOrigin.SERVICE, StatusValue.FAILURE, StatusDetail.DATA_NOT_EXISTING,
                             f"{path}: No such file or directory")

    def _denied(self, message: Request, path: str) -> Tuple[Duration, Response]:
        return self._respond(message, StatusOrigin.SERVICE, StatusValue.FAILURE, StatusDetail.DATA_ACCESS_DENIED,
                             f"{path}: Permission denied")

    def _key_invalid(self, message: Request, path: str) -> Tuple[Duration, Response]:
        return self._respond(message, StatusOrigin.SERVICE, StatusValue.FAILURE, StatusDetail.DATA_KEY_INVALID,
                             f"{path}: Bad decrypt")

    def process_data_list(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        service, context, path, refused = self._data_request(message, node)
        if refused:
            return refused
        listing = self._configuration.data.list(node, path, service)
        return self._respond(message, StatusOrigin.SERVICE, StatusValue.SUCCESS,
                             content=[(at, describe_data(data)) for at, data in listing])

    def process_data_read(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        service, context, path, refused = self._data_request(message, node)
        if refused:
            return refused
        try:
            content = self._configuration.data.read(node, path, service, self._parameter(message, "key"),
                                                    context=context)
        except FileNotFoundError:
            return self._not_existing(message, path)
        except PermissionError:
            return self._denied(message, path)
        except InvalidKeyError:
            return self._key_invalid(message, path)
        return self._respond(message, StatusOrigin.SERVICE, StatusValue.SUCCESS, content=content)

    def process_data_write(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        service, context, path, refused = self._data_request(message, node)
        if refused:
            return refused
        content, size = self._parameter(message, "content"), self._parameter(message, "size")
        if content is None or size is None:
            return self._respond(message, StatusOrigin.SERVICE, StatusValue.FAILURE,
                                 StatusDetail.ACTION_PARAMETER_NOT_PROVIDED, "No content or size")
        data_interface = self._configuration.data
        key = self._parameter(message, "key")
        try:
            if data_interface.resolve(node, path, service) is not None:
                data_interface.write(node, path, content, size, service, key, context=context)
            else:
                # Owned by the context's identity; an anonymous request can't create any
                data_interface.create(node, path, context.identity, content, size, service, key=key,
                                      context=context)
        except PermissionError:
            return self._denied(message, path)
        except FileNotFoundError:
            return self._not_existing(message, path)
        except TypeError as e:
            return self._respond(message, StatusOrigin.SERVICE, StatusValue.FAILURE,
                                 StatusDetail.ACTION_PARAMETER_NOT_APPLICABLE, str(e))
        return self._respond(message, StatusOrigin.SERVICE, StatusValue.SUCCESS)

    def process_data_crack(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        service, context, path, refused = self._data_request(message, node)
        if refused:
            return refused
        try:
            content = self._configuration.data.crack(node, path, service, context=context)
        except FileNotFoundError:
            return self._not_existing(message, path)
        except PermissionError:
            return self._denied(message, path)
        return self._respond(message, StatusOrigin.SERVICE, StatusValue.SUCCESS, content=content,
                             duration=self.CRACKING_DURATION)

    def process_data_encrypt(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        return self._seal_data(message, node, encrypt=True)

    def process_data_decrypt(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        return self._seal_data(message, node, encrypt=False)

    def _seal_data(self, message: Request, node: Node, encrypt: bool) -> Tuple[Duration, Response]:
        service, context, path, refused = self._data_request(message, node)
        if refused:
            return refused
        key = self._parameter(message, "key")
        if encrypt and not key:
            return self._respond(message, StatusOrigin.SERVICE, StatusValue.FAILURE,
                                 StatusDetail.ACTION_PARAMETER_NOT_PROVIDED, "No key")
        try:
            if encrypt:
                self._configuration.data.encrypt(node, path, key, service, context=context)
            else:
                self._configuration.data.decrypt(node, path, key, service, context=context)
        except FileNotFoundError:
            return self._not_existing(message, path)
        except PermissionError:
            return self._denied(message, path)
        except InvalidKeyError:
            return self._key_invalid(message, path)
        return self._respond(message, StatusOrigin.SERVICE, StatusValue.SUCCESS)

    def process_data_delete(self, message: Request, node: Node) -> Tuple[Duration, Response]:
        service, context, path, refused = self._data_request(message, node)
        if refused:
            return refused
        try:
            self._configuration.data.delete(node, path, service, context=context)
        except FileNotFoundError:
            return self._not_existing(message, path)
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
