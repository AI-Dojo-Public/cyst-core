"""
Flows and the flow modification action of the mock SDN: what the controller tells the switches, and how a switch picks
a flow for a message.
"""
from dataclasses import dataclass
from typing import List, Optional

from netaddr import IPAddress, IPNetwork

from cyst.api.environment.platform_specification import PlatformSpecification, PlatformType
from cyst.api.environment.stores import ActionStore
from cyst.api.logic.action import ActionDescription, ActionParameter, ActionParameterType, ActionType

# The action a controller sends a switch its flows with. It isn't a part of any behavioral model: it only carries the
# flows between two active services, which process it themselves.
FLOW_MOD = "sdn:flow_mod"


@dataclass(frozen=True)
class Flow:
    """
    A flow entry: messages for the destination network (and the service, if given) leave the switch by the port.

    Of the flows that match a message, the switch takes the one with the highest priority, then the one with a service,
    then the one with the most specific network.
    """
    dst: IPNetwork
    port: int
    service: Optional[str] = None
    priority: int = 0


def match(flows: List[Flow], dst: IPAddress, service: Optional[str]) -> Optional[Flow]:
    """
    The flow for a message, or None. A message whose service isn't known (`service` is None) matches only the flows
    without a service.
    """
    matching = [flow for flow in flows
                if dst in flow.dst and (flow.service is None or (service is not None and flow.service == service))]
    if not matching:
        return None
    return max(matching, key=lambda flow: (flow.priority, flow.service is not None, flow.dst.prefixlen))


def register_flow_mod(action_store: ActionStore) -> None:
    """Adds the flow modification action to the store, unless it is already there."""
    if action_store.get_ref(FLOW_MOD):
        return
    action_store.add(ActionDescription(
        id=FLOW_MOD,
        type=ActionType.DIRECT,
        description="Replaces the flow table of a switch with the flows in the parameter 'flows'",
        parameters=[ActionParameter(ActionParameterType.NONE, "flows")],
        platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"),
                  PlatformSpecification(PlatformType.REAL_TIME, "CYST")]
    ))
