"""
The switch of the mock SDN: a forwarding processor that forwards by the flows its controller gives it.

It shows the two sides of a forwarding processor:

- at run time, :func:`SdnSwitch.process_traffic` forwards a message by the port of its flow, which can depend on more
  than the destination (here, the service), and
- :func:`SdnSwitch.route` tells the platform where a request for a destination would go, so that sessions can be built
  across the switch.

The switch is also an ordinary active service: the controller addresses it by its name at the switch's address, and its
:func:`SdnSwitch.process_message` gets the flows.
"""
from typing import Any, Dict, List, Optional, Tuple

from netaddr import IPAddress

from cyst.api.environment.message import Message, MessageType, Request, Status, StatusOrigin, StatusValue
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import ActiveService, ActiveServiceDescription
from cyst.api.logic.metadata import Depth
from cyst.api.network.traffic import ForwardingProcessor, NextHop, TrafficControl, TrafficPoint, TrafficPort
from cyst.api.utils.duration import Duration, msecs, secs

from cyst_examples.sdn.flows import FLOW_MOD, Flow, match, register_flow_mod

# How long the switch takes to forward a message
SWITCH_TIME = msecs(5)


class SdnSwitch(ForwardingProcessor):
    # Its flows match services, the stand-in for ports
    depth = Depth.TRANSPORT

    def __init__(self, msg: EnvironmentMessaging, res: EnvironmentResources, id: str,
                 args: Optional[Dict[str, Any]]) -> None:
        self._id = id
        self._messaging = msg
        self._flows: List[Flow] = []
        # What the switch did with the requests passing through it: (destination, service, port or None for a miss)
        self.log: List[Tuple[IPAddress, str, Optional[int]]] = []
        register_flow_mod(res.action_store)

    @property
    def flows(self) -> List[Flow]:
        return self._flows

    async def run(self) -> None:
        pass

    # ------------------------------------------------------------------------------------------------------------------
    # Forwarding
    def route(self, dst: IPAddress, ports: List[TrafficPort]) -> Optional[NextHop]:
        # Without a message, the service isn't known: only the flows without one match
        flow = match(self._flows, dst, None)
        return NextHop(flow.port) if flow else None

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        # The switch's own traffic (its talk with the controller) isn't forwarded
        if control.point != TrafficPoint.FORWARDED:
            return True, secs(0)

        # A response goes back its request's way, whatever the port
        if message.type == MessageType.RESPONSE:
            control.forward()
            return True, SWITCH_TIME

        flow = match(self._flows, message.dst_ip, message.dst_service)
        self.log.append((message.dst_ip, message.dst_service, flow.port if flow else None))

        # A miss: the request isn't forwarded, and its sender learns that the address isn't routable. A real switch
        # would ask its controller here, which would need holding the message until the controller answers.
        if flow:
            control.forward(flow.port)
        return True, SWITCH_TIME

    # ------------------------------------------------------------------------------------------------------------------
    # Talking to the controller
    async def process_message(self, message: Message) -> None:
        if message.type != MessageType.REQUEST:
            return

        request = message.cast_to(Request)
        if request.action.id != FLOW_MOD:
            self._messaging.send_message(self._messaging.create_response(
                request, Status(StatusOrigin.SERVICE, StatusValue.ERROR), f"Unsupported action {request.action.id}",
                session=request.session))
            return

        self._flows = list(request.action.parameters["flows"].value)
        self._messaging.send_message(self._messaging.create_response(
            request, Status(StatusOrigin.SERVICE, StatusValue.SUCCESS), len(self._flows), session=request.session))


def create_switch(msg: EnvironmentMessaging, res: EnvironmentResources, id: str,
                  args: Optional[Dict[str, Any]]) -> ActiveService:
    return SdnSwitch(msg, res, id, args)


service_description = ActiveServiceDescription(
    name="sdn_switch",
    version="0.7.0",
    description="A switch of the mock SDN, which forwards by the flows from its controller",
    creation_fn=create_switch,
    required_capabilities=frozenset()
)
