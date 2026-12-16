"""
Traffic processors: active services that act on messages passing through their node.

- a `TrafficProcessor` gets every message it sees as a processor in `process_traffic`, with a `TrafficControl` valid for
  that call only: leaving its node, arriving at it (including messages addressed to the node), and forwarded through
  it; `control.point` says which,
- the processors of a node are one pipeline: called in configuration order, once per node, whatever the direction,
- `control.rewrite` changes a message's addressing at the current hop; actor, action and ID stay; a message rewritten
  away from the node is routed on, and its response retraces the path, so the processor can restore the addresses,
- `control.track` is write-only tracking linked to the message,
- `control.set_metadata` sets the value of an observable extension of the message, seen from then on along its path;
  hidden extensions and the `cyst:` ones, which the platform keeps, are refused. Writing through `message.metadata`
  fails: the message has been sealed when it was sent,
- a processor declares the operations it uses; an undeclared one is refused, and so is a `control` kept after its call;
  either terminates the run,
- every request gets a response: one dropped without a reply gets a NETWORK/FAILURE response, as if from the target
  the sender addressed, delivered directly to the sender, without traffic,
- traffic in a session passes the processors of every node on its path,
- an active service in `traffic_processors` that isn't a `TrafficProcessor` is refused,
- a processor sees a message down to its depth: the addresses; from TRANSPORT the services; from APPLICATION the tokens
  and the application's observables; never the action, the status or the content,
- it can set only the extensions it declares it provides, and none deeper than it sees; a run whose processor requires
  an extension that isn't enabled, or that nobody provides, fails at configuration,
- a session ending at a protected service is sealed: a processor that can't open the seal sees the addresses and
  services, not the application's layers; it opens it if it runs as the key's holder, e.g., the owner of the service
  the session ends at, or after using the key's content; a key made for one session (forward secrecy) can't be had.

The topology: a client, a load balancer, a backend and a gateway, all connected to one router.
"""
import unittest
from copy import deepcopy
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, RouterConfig, PassiveServiceConfig, ActiveServiceConfig, \
    InterfaceConfig, ConnectionConfig, AccessLevel
from cyst.api.environment.control import EnvironmentState
from cyst.api.environment.environment import Environment
from cyst.api.environment.message import Message, MessageType, Request, Response, Status, StatusOrigin, \
    StatusValue, StatusDetail, Signal, ComponentState
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import ActiveService, ActiveServiceDescription, Service
from cyst.api.logic.access import CredentialType
from cyst.api.logic.metadata import Depth, MetadataExtensionDescription, Visibility, FlowMetadata, Protection
from cyst.api.logic.sealing import SealKind
from cyst.api.network.node import Node
from cyst.api.network.session import Session, SessionKind
from cyst.api.environment.configuration import ServiceParameter
from cyst.api.network.traffic import ForwardingProcessor, NextHop, TrafficProcessor, TrafficControl, TrafficPoint, \
    TrafficOperation, TrafficPort
from cyst.api.utils.duration import Duration, secs
from cyst.api.environment.errors import ConfigurationError

from cyst.platform.network.session import SessionImpl
from cyst.core.logic.metadata import protection_metadata_description

from cyst_services.scripted_actor.main import ScriptedActorControl

CLIENT_IP = IPAddress("10.0.0.2")
FRONTEND_IP = IPAddress("10.0.1.2")
BACKEND_IP = IPAddress("10.0.1.3")
GW_IP = IPAddress("10.0.1.4")
UNROUTABLE_IP = IPAddress("10.9.9.9")


@dataclass
class Truth:
    actor: str = ""


truth_description = MetadataExtensionDescription(
    name="test:truth", version="1.0.0", description="Hidden ground truth", schema=Truth, visibility=Visibility.HIDDEN
)


@dataclass
class Note:
    text: str = ""


note_description = MetadataExtensionDescription(
    name="test:note", version="1.0.0", description="An observable note, e.g., a header", schema=Note
)


@dataclass
class Seen:
    """What a processor saw, as it saw it."""
    processor: str
    point: TrafficPoint
    type: MessageType
    id: int
    src_ip: IPAddress
    src_service: str
    dst_ip: IPAddress
    dst_service: str
    note: Optional[Note] = None


# ----------------------------------------------------------------------------------------------------------------------
# Test processors
# ----------------------------------------------------------------------------------------------------------------------
class Probe(TrafficProcessor):
    """
    Records what it sees, and tracks it. Configurable to drop requests or responses, or to reply to requests instead of
    letting them pass.
    """
    # It sees everything: the services and the notes
    depth = Depth.APPLICATION

    def __init__(self, msg: EnvironmentMessaging, res: EnvironmentResources, id: str, args: Optional[Dict[str, Any]]):
        self._msg = msg
        self._name = id
        self._drop = (args or {}).get("drop")
        self._reply = (args or {}).get("reply", False)
        self.seen: List[Seen] = []

    async def run(self) -> None:
        pass

    async def process_message(self, message: Message) -> None:
        pass

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        seen = Seen(self._name, control.point, message.type, message.id, message.src_ip, message.src_service,
                    message.dst_ip, message.dst_service, deepcopy(message.metadata.get(Note)))
        self.seen.append(seen)
        control.track("test:seen", seen, metadata=[truth_description.name])

        if self._drop == "request" and message.type == MessageType.REQUEST:
            return False, secs(0)
        if self._drop == "response" and message.type == MessageType.RESPONSE:
            return False, secs(0)
        if self._reply and message.type == MessageType.REQUEST:
            self._msg.send_message(self._msg.create_response(message, Status(StatusOrigin.NETWORK, StatusValue.FAILURE),
                                                             "blocked by probe"))
            return False, secs(0)
        return True, secs(0)


@dataclass
class LbLogLine:
    client_ip: IPAddress
    backend_ip: IPAddress


class LoadBalancer(TrafficProcessor):
    """
    One frontend, one backend. Rewrites the destination of requests to the frontend (DNAT), optionally the source
    (SNAT), and restores the addresses of their responses.
    """
    operations = {TrafficOperation.REWRITE}
    depth = Depth.TRANSPORT

    def __init__(self, msg: EnvironmentMessaging, res: EnvironmentResources, id: str, args: Optional[Dict[str, Any]]):
        self._frontend = (IPAddress(args["frontend_ip"]), args["frontend_service"])
        self._backend = (IPAddress(args["backend_ip"]), args["backend_service"])
        self._snat = args.get("snat", False)
        # Request ID -> the client's address, to restore responses
        self._connections: Dict[int, IPAddress] = {}

    async def run(self) -> None:
        pass

    async def process_message(self, message: Message) -> None:
        pass

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        if message.type == MessageType.REQUEST and (message.dst_ip, message.dst_service) == self._frontend:
            self._connections[message.id] = message.src_ip
            control.track("test:lb", LbLogLine(message.src_ip, self._backend[0]), metadata=[truth_description.name])
            control.rewrite(dst_ip=self._backend[0], dst_service=self._backend[1],
                            src_ip=self._frontend[0] if self._snat else None)
        elif message.type == MessageType.RESPONSE and message.id in self._connections:
            client_ip = self._connections.pop(message.id)
            control.rewrite(src_ip=self._frontend[0], src_service=self._frontend[1], dst_ip=client_ip)
        return True, secs(0)


class Terminated:
    """Remembers why the run was terminated, from the environment's signal."""
    termination = ""

    async def process_message(self, message: Message) -> None:
        if isinstance(message, Signal) and message.state == ComponentState.TERMINATED:
            self.termination = message.effect_description


class Rogue(Terminated, TrafficProcessor):
    """Rewrites without declaring it."""

    def __init__(self, msg, res, id, args):
        pass

    async def run(self) -> None:
        pass

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        if message.type == MessageType.REQUEST:
            control.rewrite(dst_ip=BACKEND_IP, dst_service="web")
        return True, secs(0)


class Hoarder(Terminated, TrafficProcessor):
    """Keeps the control of the first message and uses it on the second one: rewrites, or sets metadata."""
    operations = {TrafficOperation.REWRITE, TrafficOperation.METADATA}
    depth = Depth.APPLICATION
    provides = frozenset({"test:note"})

    def __init__(self, msg, res, id, args):
        self._kept: Optional[TrafficControl] = None
        self._metadata = (args or {}).get("metadata", False)

    async def run(self) -> None:
        pass

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        if message.type != MessageType.REQUEST:
            return True, secs(0)
        if self._kept is None:
            self._kept = control
        elif self._metadata:
            self._kept.set_metadata(Note, Note("late"))
        else:
            self._kept.rewrite(dst_ip=BACKEND_IP, dst_service="web")
        return True, secs(0)


class Annotator(Terminated, TrafficProcessor):
    """
    Sets a metadata extension of the requests it sees, e.g., a proxy adding a header. With `direct`, it tries to write
    through the message's metadata instead of its control.
    """
    operations = {TrafficOperation.METADATA}
    depth = Depth.APPLICATION
    # Including those it can't set anyway, so that it fails for the reason under test
    provides = frozenset({"test:note", "test:truth", "cyst:flow"})

    def __init__(self, msg, res, id, args):
        self._extension = args["extension"]
        self._value = args["value"]
        self._direct = args.get("direct", False)

    async def run(self) -> None:
        pass

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        if message.type == MessageType.REQUEST:
            if self._direct:
                message.metadata.set(self._extension, self._value)
            else:
                control.set_metadata(self._extension, self._value)
        return True, secs(0)


class UndeclaredAnnotator(Annotator):
    """Sets metadata without declaring it."""
    operations = {TrafficOperation.REWRITE}


class Steerer(Terminated, ForwardingProcessor):
    """
    Forwards the requests passing through its node by a chosen port, as an SDN agent would, and records the ports it
    sees. With `incoming`, it tries to forward the requests addressed to its node.
    """

    def __init__(self, msg, res, id, args):
        self._port = (args or {}).get("port")
        self._incoming = (args or {}).get("incoming", False)
        self.ingress: List[Optional[int]] = []
        self.ports: List[TrafficPort] = []

    async def run(self) -> None:
        pass

    def route(self, dst: IPAddress, ports: List[TrafficPort]) -> Optional[NextHop]:
        return NextHop(self._port) if self._port is not None else None

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        if message.type != MessageType.REQUEST:
            return True, secs(0)
        self.ingress.append(control.ingress)
        self.ports = control.ports
        if control.point == TrafficPoint.FORWARDED and self._port is not None:
            control.forward(self._port)
        if control.point == TrafficPoint.INCOMING and self._incoming:
            control.forward()
        return True, secs(0)


class DepthProbe(TrafficProcessor):
    """Records what it sees of the requests passing its node, at its depth."""

    def __init__(self, msg, res, id, args):
        self.seen: List[Tuple[Optional[str], Optional[List[str]], Optional[Note], bool]] = []

    async def run(self) -> None:
        pass

    async def process_message(self, message: Message) -> None:
        pass

    async def process_traffic(self, message, control: TrafficControl) -> Tuple[bool, Duration]:
        if message.type == MessageType.REQUEST and control.point == TrafficPoint.FORWARDED:
            self.seen.append((message.dst_service, message.presented_tokens, message.metadata.get(Note),
                              hasattr(message, "action")))
        return True, secs(0)


class Sniffer(DepthProbe):
    """Sees everything it can open, and uses a key once it is given one."""
    depth = Depth.APPLICATION
    operations = {TrafficOperation.KEYS}
    key: Optional[str] = None

    async def process_traffic(self, message, control: TrafficControl) -> Tuple[bool, Duration]:
        if self.key:
            control.use_key(self.key)
        if message.type == MessageType.REQUEST:
            self.seen.append((message.dst_service, message.presented_tokens, message.metadata.get(Note),
                              message.seal is not None))
        return True, secs(0)


class TransportProbe(DepthProbe):
    depth = Depth.TRANSPORT


class ApplicationProbe(DepthProbe):
    depth = Depth.APPLICATION


class ShallowAnnotator(Annotator):
    """Sets an APPLICATION extension from TRANSPORT depth."""
    depth = Depth.TRANSPORT


class NoteReader(DepthProbe):
    """Reads the note, which it requires."""
    depth = Depth.APPLICATION
    requires = frozenset({"test:note"})


class MissingReader(DepthProbe):
    """Requires an extension that isn't enabled."""
    requires = frozenset({"test:missing"})


class PlainProcessor(ActiveService):
    """An active service in `traffic_processors` that isn't a TrafficProcessor."""

    def __init__(self, msg, res, id, args):
        pass

    async def run(self) -> None:
        pass

    async def process_message(self, message: Message) -> None:
        pass


TEST_SERVICES = [
    ActiveServiceDescription("test_probe", "0.7.0", "Records traffic", Probe, frozenset()),
    ActiveServiceDescription("test_load_balancer", "0.7.0", "A load balancer with one backend", LoadBalancer, frozenset()),
    ActiveServiceDescription("test_rogue", "0.7.0", "Rewrites without declaring it", Rogue, frozenset()),
    ActiveServiceDescription("test_steerer", "0.7.0", "Forwards by a chosen port", Steerer, frozenset()),
    ActiveServiceDescription("test_hoarder", "0.7.0", "Keeps a control after its call", Hoarder, frozenset()),
    ActiveServiceDescription("test_annotator", "0.7.0", "Sets metadata of passing requests", Annotator, frozenset()),
    ActiveServiceDescription("test_undeclared_annotator", "0.7.0", "Sets metadata without declaring it", UndeclaredAnnotator, frozenset()),
    ActiveServiceDescription("test_plain", "0.7.0", "A processor that isn't a TrafficProcessor", PlainProcessor, frozenset()),
    ActiveServiceDescription("test_network_probe", "0.7.0", "Sees at NETWORK depth", DepthProbe, frozenset()),
    ActiveServiceDescription("test_sniffer", "0.7.0", "Sees what it can open", Sniffer, frozenset()),
    ActiveServiceDescription("test_transport_probe", "0.7.0", "Sees at TRANSPORT depth", TransportProbe, frozenset()),
    ActiveServiceDescription("test_application_probe", "0.7.0", "Sees at APPLICATION depth", ApplicationProbe,
                             frozenset()),
    ActiveServiceDescription("test_shallow_annotator", "0.7.0", "Sets metadata deeper than it sees", ShallowAnnotator,
                             frozenset()),
    ActiveServiceDescription("test_note_reader", "0.7.0", "Requires the note", NoteReader, frozenset()),
    ActiveServiceDescription("test_missing_reader", "0.7.0", "Requires a disabled extension", MissingReader,
                             frozenset()),
]


# ----------------------------------------------------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------------------------------------------------
def processor(type: str, node: str, name: str, **configuration) -> ActiveServiceConfig:
    return ActiveServiceConfig(type=type, name=name, owner="root", access_level=AccessLevel.ELEVATED,
                               configuration=configuration, id=f"{node}.{name}")


def probe(node: str, name: str = "probe", **configuration) -> ActiveServiceConfig:
    return processor("test_probe", node, name, **configuration)


def load_balancer(snat: bool = False, backend_ip: IPAddress = BACKEND_IP) -> ActiveServiceConfig:
    return processor("test_load_balancer", "lb", "load_balancer",
                     frontend_ip=str(FRONTEND_IP), frontend_service="https",
                     backend_ip=str(backend_ip), backend_service="web", snat=snat)


def create_configuration(processors: Optional[Dict[str, List[ActiveServiceConfig]]] = None) -> List:
    processors = processors or {}

    def node(id: str, ip: IPAddress, net: str, active=None, passive=None) -> NodeConfig:
        return NodeConfig(active_services=active or [], passive_services=passive or [], shell="",
                          traffic_processors=processors.get(id, []),
                          interfaces=[InterfaceConfig(ip, IPNetwork(net))], id=id)

    attacker = ActiveServiceConfig(type="scripted_actor", name="attacker", owner="attacker",
                                   access_level=AccessLevel.LIMITED, id="client.attacker")
    web = PassiveServiceConfig(name="web", owner="www", version="1.0.0", local=False, access_level=AccessLevel.LIMITED)

    client = node("client", CLIENT_IP, "10.0.0.0/24", active=[attacker])
    lb = node("lb", FRONTEND_IP, "10.0.1.0/24")
    backend = node("backend", BACKEND_IP, "10.0.1.0/24", passive=[web])
    vpn = PassiveServiceConfig(name="vpn", owner="root", version="1.0.0", local=False, access_level=AccessLevel.LIMITED)
    gw = node("gw", GW_IP, "10.0.1.0/24", passive=[vpn])

    router = RouterConfig(
        interfaces=[
            InterfaceConfig(IPAddress("10.0.0.1"), IPNetwork("10.0.0.0/24"), index=0),
            InterfaceConfig(IPAddress("10.0.1.1"), IPNetwork("10.0.1.0/24"), index=1),
            InterfaceConfig(IPAddress("10.0.1.1"), IPNetwork("10.0.1.0/24"), index=2),
            InterfaceConfig(IPAddress("10.0.1.1"), IPNetwork("10.0.1.0/24"), index=3),
        ],
        traffic_processors=processors.get("router", []),
        id="router",
    )

    return [client, lb, backend, gw, router,
            ConnectionConfig(client, 0, router, 0),
            ConnectionConfig(lb, 0, router, 1),
            ConnectionConfig(backend, 0, router, 2),
            ConnectionConfig(gw, 0, router, 3)]


class TrafficTestCase(unittest.TestCase):

    def configure(self, processors: Optional[Dict[str, List[ActiveServiceConfig]]] = None) -> None:
        self._env = Environment.create()
        # Bypassing private guards, like test_metadata.py and test_composite_actions.py do.
        for description in TEST_SERVICES:
            self._env._service_store.add_service(description)
        self._env._register_metadata_extension(truth_description, enabled=True)
        self._env._register_metadata_extension(note_description, enabled=True)
        # Built in, unless the installed entry points don't have it yet
        if not self._env._metadata_extensions.description("cyst:protection"):
            self._env._register_metadata_extension(protection_metadata_description, enabled=True)
        self._env.configure(*create_configuration(processors))
        self._env.control.init()

        service = self._env.configuration.general.get_object_by_id("client.attacker", Service)
        self._attacker = self._env.configuration.service.get_service_interface(service.active_service,
                                                                               ScriptedActorControl)
        self._echo = self._env.resources.action_store.get("cyst:test:echo_success")

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def send(self, ip: IPAddress, service: str, session=None, metadata: Optional[Dict] = None) -> Request:
        request = self._attacker.execute_action(str(ip), service, self._echo, session=session,
                                                metadata={"test:truth": Truth(actor="attacker"), **(metadata or {})})
        self._env.control.run()
        return request

    def terminated(self, processor: str) -> str:
        """Runs a request through the frontend, which the processor makes fail. Returns why the run was terminated."""
        self._attacker.execute_action(str(FRONTEND_IP), "https", self._echo)
        _, state, _ = self._env.control.run()
        self.assertEqual(state, EnvironmentState.TERMINATED)
        return self.processor(processor).termination

    def responses(self) -> List[Response]:
        responses = self._attacker.get_last_response(count=1000)
        return list(reversed(responses)) if responses else []

    def response(self) -> Response:
        [response] = self.responses()
        return response

    def processor(self, id: str) -> ActiveService:
        return self._env.infrastructure.service_store.get_active_service(id)

    def seen(self, id: str, type: Optional[MessageType] = None) -> List[Seen]:
        return [s for s in self.processor(id).seen if type is None or s.type == type]


# ----------------------------------------------------------------------------------------------------------------------
# Where processors are called
# ----------------------------------------------------------------------------------------------------------------------
class PointTest(TrafficTestCase):

    def setUp(self) -> None:
        self.configure({"client": [probe("client")], "backend": [probe("backend")], "router": [probe("router")]})

    def test_0000_leaving_and_arriving(self):
        request = self.send(BACKEND_IP, "web")

        self.assertEqual(self.response().status.value, StatusValue.SUCCESS)
        self.assertEqual([(s.point, s.type, s.id) for s in self.seen("client.probe")],
                         [(TrafficPoint.OUTGOING, MessageType.REQUEST, request.id),
                          (TrafficPoint.INCOMING, MessageType.RESPONSE, request.id)])
        self.assertEqual([(s.point, s.type, s.id) for s in self.seen("backend.probe")],
                         [(TrafficPoint.INCOMING, MessageType.REQUEST, request.id),
                          (TrafficPoint.OUTGOING, MessageType.RESPONSE, request.id)])

    def test_0001_forwarded_through_a_router(self):
        # Also: a processor on a router gets the ID it is configured with.
        self.send(BACKEND_IP, "web")

        self.assertEqual([(s.point, s.type) for s in self.seen("router.probe")],
                         [(TrafficPoint.FORWARDED, MessageType.REQUEST),
                          (TrafficPoint.FORWARDED, MessageType.RESPONSE)])


class OrderTest(TrafficTestCase):

    def setUp(self) -> None:
        self.configure({"backend": [probe("backend", "first"), probe("backend", "second")]})

    def test_0000_configuration_order_in_both_directions(self):
        # One pipeline: the order isn't reversed for messages leaving the node.
        self.send(BACKEND_IP, "web")

        order = [(e.entry.processor, e.entry.type) for e in self._env.infrastructure.tracking.tracked("test:seen")]
        self.assertEqual(order, [("backend.first", MessageType.REQUEST), ("backend.second", MessageType.REQUEST),
                                 ("backend.first", MessageType.RESPONSE), ("backend.second", MessageType.RESPONSE)])


# ----------------------------------------------------------------------------------------------------------------------
# Rewriting
# ----------------------------------------------------------------------------------------------------------------------
class LoadBalancerTest(TrafficTestCase):

    snat = False

    def setUp(self) -> None:
        self.configure({"lb": [load_balancer(snat=self.snat), probe("lb")],
                        "backend": [probe("backend")], "router": [probe("router")]})

    def test_0000_request_reaches_the_backend(self):
        request = self.send(FRONTEND_IP, "https")

        [seen] = self.seen("backend.probe", MessageType.REQUEST)
        self.assertEqual((seen.dst_ip, seen.dst_service), (BACKEND_IP, "web"))
        # The same message: rewriting doesn't create a new one.
        self.assertEqual(seen.id, request.id)
        self.assertEqual(self.response().status, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS))

    def test_0001_backend_sees_the_client(self):
        self.send(FRONTEND_IP, "https")

        [seen] = self.seen("backend.probe", MessageType.REQUEST)
        self.assertEqual(seen.src_ip, CLIENT_IP)

    def test_0002_later_processors_see_the_rewritten_message(self):
        # The probe is after the load balancer on its node. One pass per node: the request arrived at the node, so it
        # is INCOMING, even though it is routed on afterwards.
        self.send(FRONTEND_IP, "https")

        [seen] = self.seen("lb.probe", MessageType.REQUEST)
        self.assertEqual(seen.point, TrafficPoint.INCOMING)
        self.assertEqual((seen.dst_ip, seen.dst_service), (BACKEND_IP, "web"))

    def test_0003_the_response_comes_from_the_address_the_client_used(self):
        request = self.send(FRONTEND_IP, "https")

        response = self.response()
        self.assertEqual(response.id, request.id)
        self.assertEqual((response.src_ip, response.src_service), (FRONTEND_IP, "https"))

    def test_0004_the_rewritten_request_is_routed(self):
        # Through the router, twice: client -> load balancer, load balancer -> backend.
        request = self.send(FRONTEND_IP, "https")

        forwarded = self.seen("router.probe", MessageType.REQUEST)
        self.assertEqual([(s.id, s.dst_ip) for s in forwarded], [(request.id, FRONTEND_IP), (request.id, BACKEND_IP)])

    def test_0005_the_load_balancer_tracks_its_log(self):
        self.send(FRONTEND_IP, "https")

        [entry] = self._env.infrastructure.tracking.tracked("test:lb")
        self.assertEqual(entry.entry, LbLogLine(CLIENT_IP, BACKEND_IP))
        # Hidden metadata of the message, copied by cyst-core: the load balancer can't read it.
        self.assertEqual(entry.metadata["test:truth"], Truth(actor="attacker"))


class SnatLoadBalancerTest(LoadBalancerTest):

    snat = True

    def test_0001_backend_sees_the_client(self):
        # Overridden: with SNAT, the backend sees the load balancer.
        self.send(FRONTEND_IP, "https")

        [seen] = self.seen("backend.probe", MessageType.REQUEST)
        self.assertEqual(seen.src_ip, FRONTEND_IP)

    def test_0006_the_response_arrives_at_the_load_balancer(self):
        self.send(FRONTEND_IP, "https")

        [seen] = self.seen("lb.probe", MessageType.RESPONSE)
        self.assertEqual(seen.point, TrafficPoint.INCOMING)
        # Already restored by the load balancer before it.
        self.assertEqual((seen.src_ip, seen.src_service, seen.dst_ip), (FRONTEND_IP, "https", CLIENT_IP))


class UnroutableBackendTest(TrafficTestCase):

    def setUp(self) -> None:
        self.configure({"lb": [load_balancer(backend_ip=UNROUTABLE_IP)]})

    def test_0000_routing_applies_after_a_rewrite(self):
        self.send(FRONTEND_IP, "https")

        response = self.response()
        self.assertEqual((response.status.origin, response.status.value), (StatusOrigin.NETWORK, StatusValue.FAILURE))
        self.assertEqual(response.src_ip, FRONTEND_IP)


# ----------------------------------------------------------------------------------------------------------------------
# Every request gets a response
# ----------------------------------------------------------------------------------------------------------------------
DROPPED = Status(StatusOrigin.NETWORK, StatusValue.FAILURE, StatusDetail.RESPONSE_NOT_RECEIVED)


class DroppedRequestTest(TrafficTestCase):

    def setUp(self) -> None:
        self.configure({"backend": [probe("backend", drop="request")], "router": [probe("router")]})

    def test_0000_the_sender_gets_a_response(self):
        request = self.send(BACKEND_IP, "web")

        response = self.response()
        self.assertEqual(response.status, DROPPED)
        self.assertEqual(response.id, request.id)
        self.assertEqual((response.src_ip, response.src_service), (BACKEND_IP, "web"))
        self.assertIsNone(response.content)

    def test_0001_the_response_is_not_traffic(self):
        self.send(BACKEND_IP, "web")

        self.assertEqual(self.seen("router.probe", MessageType.RESPONSE), [])


class DroppedBehindLoadBalancerTest(TrafficTestCase):

    def setUp(self) -> None:
        self.configure({"lb": [load_balancer()], "backend": [probe("backend", drop="request")]})

    def test_0000_the_response_comes_from_the_address_the_client_used(self):
        self.send(FRONTEND_IP, "https")

        response = self.response()
        self.assertEqual(response.status, DROPPED)
        self.assertEqual((response.src_ip, response.src_service), (FRONTEND_IP, "https"))


class BlockedConnectionTest(TrafficTestCase):

    def setUp(self) -> None:
        self.configure({"backend": [probe("backend")], "router": [probe("router")]})
        backend = self._env.configuration.general.get_object_by_id("backend", Node)
        [connection] = self._env.configuration.network.get_connections(backend)
        connection.set_params(blocked=True)

    def test_0000_the_request_is_lost_on_it(self):
        request = self.send(BACKEND_IP, "web")

        response = self.response()
        self.assertEqual(response.status, DROPPED)
        self.assertEqual(response.id, request.id)
        self.assertEqual(self.seen("backend.probe"), [])
        self.assertEqual(self.seen("router.probe", MessageType.RESPONSE), [])


class DroppedResponseTest(TrafficTestCase):

    def setUp(self) -> None:
        self.configure({"router": [probe("router", drop="response")]})

    def test_0000_the_sender_gets_a_response(self):
        request = self.send(BACKEND_IP, "web")

        response = self.response()
        self.assertEqual(response.status, DROPPED)
        self.assertEqual(response.id, request.id)


class ProcessorReplyTest(TrafficTestCase):

    def setUp(self) -> None:
        self.configure({"backend": [probe("backend", reply=True)]})

    def test_0000_a_reply_replaces_the_drop_response(self):
        self.send(BACKEND_IP, "web")

        response = self.response()
        self.assertEqual((response.status.origin, response.status.value), (StatusOrigin.NETWORK, StatusValue.FAILURE))
        self.assertEqual(response.content, "blocked by probe")


# ----------------------------------------------------------------------------------------------------------------------
# The control
# ----------------------------------------------------------------------------------------------------------------------
class ControlTest(TrafficTestCase):
    """A violation terminates the run, as an exception in a behavioral model does."""

    def test_0000_an_undeclared_operation_is_refused(self):
        self.configure({"lb": [processor("test_rogue", "lb", "rogue")]})
        self._attacker.execute_action(str(FRONTEND_IP), "https", self._echo)

        _, state, _ = self._env.control.run()

        self.assertEqual(state, EnvironmentState.TERMINATED)
        self.assertIn("without declaring it", self.processor("lb.rogue").termination)
        self.assertIn("rewrite", self.processor("lb.rogue").termination)

    def test_0001_a_control_is_valid_only_during_its_call(self):
        self.configure({"lb": [processor("test_hoarder", "lb", "hoarder")]})
        self._attacker.execute_action(str(FRONTEND_IP), "https", self._echo)
        self._attacker.execute_action(str(FRONTEND_IP), "https", self._echo)

        _, state, _ = self._env.control.run()

        self.assertEqual(state, EnvironmentState.TERMINATED)
        self.assertIn("after the processing it was given for had finished",
                      self.processor("lb.hoarder").termination)

    def test_0002_a_control_is_valid_only_during_its_call_for_metadata_too(self):
        self.configure({"lb": [processor("test_hoarder", "lb", "hoarder", metadata=True)]})
        self._attacker.execute_action(str(FRONTEND_IP), "https", self._echo)
        self._attacker.execute_action(str(FRONTEND_IP), "https", self._echo)

        _, state, _ = self._env.control.run()

        self.assertEqual(state, EnvironmentState.TERMINATED)
        self.assertIn("after the processing it was given for had finished",
                      self.processor("lb.hoarder").termination)


# ----------------------------------------------------------------------------------------------------------------------
# Metadata
# ----------------------------------------------------------------------------------------------------------------------
def annotator(node: str, extension, value, direct: bool = False, declared: bool = True) -> ActiveServiceConfig:
    return processor("test_annotator" if declared else "test_undeclared_annotator", node, "annotator",
                     extension=extension, value=value, direct=direct)


class SetMetadataTest(TrafficTestCase):

    def setUp(self) -> None:
        # The router annotates, e.g., a proxy adding a header; the backend's probe and the annotator's neighbour see it.
        self.configure({"router": [annotator("router", Note, Note("via router")), probe("router")],
                        "backend": [probe("backend")], "client": [probe("client")]})

    def test_0000_seen_downstream(self):
        self.send(BACKEND_IP, "web")

        [seen] = self.seen("backend.probe", MessageType.REQUEST)
        self.assertEqual(seen.note, Note("via router"))
        self.assertEqual(self.response().status.value, StatusValue.SUCCESS)

    def test_0001_seen_by_the_next_processor_on_the_node(self):
        self.send(BACKEND_IP, "web")

        [seen] = self.seen("router.probe", MessageType.REQUEST)
        self.assertEqual(seen.note, Note("via router"))

    def test_0002_not_seen_upstream(self):
        self.send(BACKEND_IP, "web")

        [seen] = self.seen("client.probe", MessageType.REQUEST)
        self.assertIsNone(seen.note)

    def test_0003_replaces_the_value(self):
        self.send(BACKEND_IP, "web", metadata={Note: Note("from the agent")})

        [seen] = self.seen("backend.probe", MessageType.REQUEST)
        self.assertEqual(seen.note, Note("via router"))

    def test_0004_the_response_has_its_own_metadata(self):
        # The extension isn't inherited: the response starts without a value.
        self.send(BACKEND_IP, "web")

        self.assertIsNone(self.response().metadata.get(Note))

    def test_0005_the_hidden_values_stay(self):
        self.send(BACKEND_IP, "web")

        [entry] = [e for e in self._env.infrastructure.tracking.tracked("test:seen")
                   if e.entry.processor == "backend.probe" and e.entry.type == MessageType.REQUEST]
        self.assertEqual(entry.metadata["test:truth"], Truth(actor="attacker"))


class SetMetadataRefusedTest(TrafficTestCase):
    """A violation terminates the run, as with rewriting."""

    def test_0000_a_hidden_extension(self):
        self.configure({"lb": [annotator("lb", "test:truth", Truth(actor="someone else"))]})

        termination = self.terminated("lb.annotator")
        self.assertIn("hidden", termination)
        self.assertIn("test:truth", termination)

    def test_0001_a_platform_extension(self):
        self.configure({"lb": [annotator("lb", FlowMetadata, FlowMetadata(src_ip=CLIENT_IP))]})

        termination = self.terminated("lb.annotator")
        self.assertIn("cyst:flow", termination)

    def test_0002_undeclared(self):
        self.configure({"lb": [annotator("lb", Note, Note("x"), declared=False)]})

        termination = self.terminated("lb.annotator")
        self.assertIn("without declaring it", termination)
        self.assertIn("set_metadata", termination)

    def test_0003_a_value_of_another_schema(self):
        self.configure({"lb": [annotator("lb", Note, Truth(actor="x"))]})

        self.assertIn("Note", self.terminated("lb.annotator"))

    def test_0004_writing_through_the_message(self):
        # The message was sealed when it was sent.
        self.configure({"lb": [annotator("lb", Note, Note("x"), direct=True)]})

        self.assertIn("sealed", self.terminated("lb.annotator"))


    def test_0005_deeper_than_it_sees(self):
        self.configure({"lb": [processor("test_shallow_annotator", "lb", "annotator", extension=Note,
                                         value=Note("x"))]})

        termination = self.terminated("lb.annotator")
        self.assertIn("deeper than it sees", termination)
        self.assertIn("test:note", termination)


# ----------------------------------------------------------------------------------------------------------------------
# Depth
# ----------------------------------------------------------------------------------------------------------------------
class DepthTest(TrafficTestCase):
    """A processor sees a message down to its depth, and never its action."""

    def setUp(self) -> None:
        self.configure({"router": [processor(f"test_{depth}_probe", "router", depth)
                                   for depth in ("network", "transport", "application")]})
        self._attacker.execute_action(str(BACKEND_IP), "web", self._echo, presented_tokens=["cookie"],
                                      metadata={Note: Note("a header")})
        self._env.control.run()

    def test_0000_network_sees_the_addresses(self):
        self.assertEqual(self.processor("router.network").seen, [(None, None, None, False)])

    def test_0001_transport_also_the_services(self):
        self.assertEqual(self.processor("router.transport").seen, [("web", None, None, False)])

    def test_0002_application_also_the_tokens_and_the_observables(self):
        self.assertEqual(self.processor("router.application").seen, [("web", ["cookie"], Note("a header"), False)])


class SealTest(TrafficTestCase):
    """A session ending at a protected service is sealed; who opens the seal sees inside, others the addresses."""

    def setUp(self) -> None:
        www = ActiveServiceConfig(type="test_sniffer", name="ingress", owner="www", access_level=AccessLevel.LIMITED,
                                  id="backend.ingress")
        self.configure({"router": [processor("test_sniffer", "router", "sniffer")], "backend": [www]})
        # Some tests send more than once
        self._env.control.add_pause_on_response("client.attacker")

    def protect(self, protection: Optional[Protection]) -> None:
        web = self._env.configuration.general.get_object_by_id("backend.web", Service)
        self._env.configuration.service.set_service_parameter(web.passive_service, ServiceParameter.PROTECTION,
                                                              protection)

    def session(self) -> Session:
        action = self._env.resources.action_store.get("cyst:network:create_session")
        self._attacker.execute_action(str(BACKEND_IP), "web", action)
        self._env.control.run()
        return self._attacker.get_last_response().session

    def send_in(self, session: Session) -> Request:
        request = self._attacker.execute_action(str(BACKEND_IP), "web", self._echo, session=session,
                                                presented_tokens=["cookie"], metadata={Note: Note("a header")})
        self._env.control.run()
        return request

    def service_key(self) -> str:
        identity = self._env.configuration.identity
        backend = self._env.configuration.general.get_object_by_id("backend", Node)
        www = identity.get_identity(identity.get_scope(backend), "www")
        [key] = [c for c in self._env.configuration.access.credentials(www) if c.type == CredentialType.KEY]
        return self._env.configuration.access.credential_content(key)

    def last_seen(self, processor: str):
        return self.processor(processor).seen[-1]

    def test_0000_in_the_clear_it_sees_everything(self):
        self.send_in(self.session())

        self.assertEqual(self.last_seen("router.sniffer"), ("web", ["cookie"], Note("a header"), False))

    def test_0001_sealed_it_sees_the_addresses_and_services(self):
        self.protect(Protection())
        self.send_in(self.session())

        self.assertEqual(self.last_seen("router.sniffer"), ("web", None, None, True))

    def test_0002_the_end_opens_it(self):
        # It runs as the owner of the service the session ends at, at its node
        self.protect(Protection())
        self.send_in(self.session())

        self.assertEqual(self.last_seen("backend.ingress"), ("web", ["cookie"], Note("a header"), False))

    def test_0003_a_stolen_key_opens_it(self):
        self.protect(Protection(forward_secrecy=False))
        session = self.session()
        self.processor("router.sniffer").key = self.service_key()

        self.send_in(session)

        self.assertEqual(self.last_seen("router.sniffer"), ("web", ["cookie"], Note("a header"), False))

    def test_0004_but_not_with_forward_secrecy(self):
        self.protect(Protection(forward_secrecy=False))
        self.session()
        key = self.service_key()
        self.protect(Protection())
        session = self.session()
        self.processor("router.sniffer").key = key

        self.send_in(session)

        self.assertEqual(self.last_seen("router.sniffer"), ("web", None, None, True))

    def test_0005_the_seal_and_what_is_observable(self):
        self.protect(Protection())
        session = self.session()
        request = self.send_in(session)

        seal = SessionImpl.cast_from(session).seal
        self.assertEqual((seal.kind, seal.ephemeral), (SealKind.KEY, True))
        # That it is protected is seen on the wire
        self.assertEqual(request.metadata.get(Protection), Protection(forward_secrecy=True))

    def test_0006_an_unprotected_service_seals_nothing(self):
        session = self.session()
        request = self.send_in(session)

        self.assertIsNone(SessionImpl.cast_from(session).seal)
        self.assertIsNone(request.metadata.get(Protection))


class RequiredExtensionTest(unittest.TestCase):
    """A processor's required extensions are enabled and provided, or the run fails at configuration."""

    def configure(self, processors: List[ActiveServiceConfig]) -> None:
        env = Environment.create()
        for description in TEST_SERVICES:
            env._service_store.add_service(description)
        env._register_metadata_extension(note_description, enabled=True)
        try:
            env.configure(*create_configuration({"router": processors}))
        finally:
            env.control.cleanup(force=True)

    def test_0000_not_enabled(self):
        with self.assertRaises(ConfigurationError) as raised:
            self.configure([processor("test_missing_reader", "router", "reader")])
        self.assertIn("isn't enabled", str(raised.exception))

    def test_0001_nobody_provides_it(self):
        with self.assertRaises(ConfigurationError) as raised:
            self.configure([processor("test_note_reader", "router", "reader")])
        self.assertIn("no metadata provider or traffic processor sets", str(raised.exception))

    def test_0002_a_processor_provides_it(self):
        self.configure([annotator("router", Note, Note("x")), processor("test_note_reader", "router", "reader")])


# ----------------------------------------------------------------------------------------------------------------------
# Forwarding
# ----------------------------------------------------------------------------------------------------------------------
class ForwardingTest(TrafficTestCase):
    """
    A router forwards by its routing processor; another processor can forward by a port of its choice (the last one
    to forward decides), and sees the port a message arrived on and the node's ports.
    """

    def test_0000_by_a_chosen_port(self):
        # Steered to the gateway's port instead of the backend's: the gateway is neither the destination nor forwards,
        # so it doesn't take the request, and the router answers that the host is unreachable
        self.configure({"router": [processor("test_steerer", "router", "steerer", port=3)],
                        "backend": [probe("backend")], "gw": [probe("gw")]})
        self.send(BACKEND_IP, "web")

        self.assertEqual(self.seen("backend.probe"), [])
        self.assertEqual(self.seen("gw.probe"), [])
        response = self.response()
        self.assertEqual((response.status.origin, response.status.value, response.content),
                         (StatusOrigin.NETWORK, StatusValue.FAILURE, "Host unreachable"))

    def test_0001_the_ingress_and_the_ports(self):
        self.configure({"router": [processor("test_steerer", "router", "steerer")]})
        self.send(BACKEND_IP, "web")

        steerer = self.processor("router.steerer")
        self.assertEqual(steerer.ingress, [0])
        self.assertEqual([(port.index, port.neighbour) for port in steerer.ports],
                         [(0, CLIENT_IP), (1, FRONTEND_IP), (2, BACKEND_IP), (3, GW_IP)])
        self.assertTrue(self.response().status.value == StatusValue.SUCCESS)

    def test_0002_only_passing_traffic(self):
        self.configure({"lb": [processor("test_steerer", "lb", "steerer", incoming=True)]})
        self._attacker.execute_action(str(FRONTEND_IP), "https", self._echo)

        _, state, _ = self._env.control.run()

        self.assertEqual(state, EnvironmentState.TERMINATED)
        self.assertIn("isn't passing through", self.processor("lb.steerer").termination)


# ----------------------------------------------------------------------------------------------------------------------
# Sessions
# ----------------------------------------------------------------------------------------------------------------------
class SessionTest(TrafficTestCase):

    def setUp(self) -> None:
        self.configure({"router": [probe("router")], "gw": [probe("gw")]})
        # A VPN: the gateway routes what comes out of the tunnel on
        self._session = self._env.configuration.network.create_session("attacker", ["client", "router", "gw"],
                                                                       src_service="attacker", dst_service="vpn",
                                                                       kind=SessionKind.ROUTED)

    def test_0000_traffic_in_a_session_passes_the_processors(self):
        # The session ends at the gateway, which isn't the destination and routes the request on to the backend.
        request = self.send(BACKEND_IP, "web", session=self._session)

        self.assertEqual(self.response().status.value, StatusValue.SUCCESS)
        self.assertIn((TrafficPoint.FORWARDED, request.id),
                      [(s.point, s.id) for s in self.seen("gw.probe", MessageType.REQUEST)])
        self.assertIn(request.id, [s.id for s in self.seen("router.probe", MessageType.REQUEST)])


# ----------------------------------------------------------------------------------------------------------------------
# Processors that aren't TrafficProcessors
# ----------------------------------------------------------------------------------------------------------------------
class PlainProcessorTest(unittest.TestCase):

    def test_0000_is_refused(self):
        env = Environment.create()
        for description in TEST_SERVICES:
            env._service_store.add_service(description)

        with self.assertRaisesRegex(ConfigurationError, "isn't a TrafficProcessor"):
            env.configure(*create_configuration({"backend": [processor("test_plain", "backend", "plain")]}))


if __name__ == '__main__':
    unittest.main()
