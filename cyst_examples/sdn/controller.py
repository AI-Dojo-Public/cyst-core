"""
The controller of the mock SDN: an ordinary active service that programs the switches by sending them flows.

It knows the policies to choose from, each a flow table for each switch, and the switches' addresses on the management
network. It applies a policy when it starts, and whenever it is told to (:func:`SdnController.apply`), e.g., to steer
the traffic of a service through an inspection switch.
"""
from typing import Any, Dict, List, Optional, Tuple

from netaddr import IPAddress

from cyst.api.environment.message import Message, MessageType, Response
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import ActiveService, ActiveServiceDescription
from cyst.api.utils.duration import Duration, secs

from cyst_examples.sdn.flows import FLOW_MOD, Flow, register_flow_mod

# The name the switches' processors have; the controller addresses them by it
SWITCH_SERVICE = "switch"


class SdnController(ActiveService):
    """
    :param args: The configuration:

        - `switches`: the management address of each switch, by its name,
        - `policies`: the policies, by their names; a policy is a list of flows for each switch, by its name,
        - `policy`: the policy to apply when the controller starts, if any.
    """

    def __init__(self, msg: EnvironmentMessaging, res: EnvironmentResources, id: str,
                 args: Optional[Dict[str, Any]]) -> None:
        self._messaging = msg
        self._resources = res
        args = args or {}
        self._switches: Dict[str, IPAddress] = {name: IPAddress(ip) for name, ip in args.get("switches", {}).items()}
        self._policies: Dict[str, Dict[str, List[Flow]]] = args.get("policies", {})
        self._initial: Optional[str] = args.get("policy")
        self._pending: Dict[int, str] = {}
        # The switches' answers to the flows sent to them: (switch, status, number of flows installed)
        self.answers: List[Tuple[str, str, Any]] = []
        register_flow_mod(res.action_store)

    async def run(self) -> None:
        if self._initial:
            self.apply(self._initial)

    @property
    def pending(self) -> bool:
        """Whether some switches haven't answered yet."""
        return bool(self._pending)

    def apply(self, policy: str) -> None:
        """Sends each switch its flows of the policy, which replace the ones it has."""
        for switch, flows in self._policies[policy].items():
            action = self._resources.action_store.get(FLOW_MOD)
            action.parameters["flows"].value = list(flows)
            request = self._messaging.create_request(self._switches[switch], SWITCH_SERVICE, action)
            self._pending[request.id] = switch
            self._messaging.send_message(request)

    async def process_message(self, message: Message) -> Tuple[bool, Duration]:
        if message.type == MessageType.RESPONSE:
            response = message.cast_to(Response)
            switch = self._pending.pop(response.id, None)
            if switch:
                self.answers.append((switch, str(response.status), response.content))
        return True, secs(0)


def create_controller(msg: EnvironmentMessaging, res: EnvironmentResources, id: str,
                      args: Optional[Dict[str, Any]]) -> ActiveService:
    return SdnController(msg, res, id, args)


service_description = ActiveServiceDescription(
    "sdn_controller",
    "The controller of the mock SDN, which programs its switches",
    create_controller
)
