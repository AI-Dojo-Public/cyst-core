from typing import Any, Dict, List, Optional, Tuple

from netaddr import IPAddress

from cyst.api.environment.message import Message
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import ActiveService, ActiveServiceDescription
from cyst.api.network.elements import Route
from cyst.api.network.traffic import ForwardingProcessor, TrafficControl, TrafficPoint, TrafficPort, route_by_table
from cyst.api.utils.duration import Duration, msecs, secs

# How long a router takes to forward a message. A placeholder, like the other timings of the platform.
ROUTER_TIME = msecs(20)


class RoutingProcessor(ForwardingProcessor):
    """
    The forwarding of a router: it forwards the traffic passing through its node by its routing table, the networks of
    the node's ports and its static routes (see :func:`cyst.api.network.traffic.route_by_table`).
    """

    def __init__(self, msg: EnvironmentMessaging, res: EnvironmentResources, id: str,
                 args: Optional[Dict[str, Any]]) -> None:
        self._id = id
        # The static routes, in the order they are tried: by metric, then the longest prefix
        self._routes: List[Route] = []

    def add_route(self, route: Route) -> None:
        self._routes.append(route)
        self._routes.sort()

    @property
    def routes(self) -> List[Route]:
        return self._routes

    async def run(self) -> None:
        pass

    async def process_message(self, message: Message) -> Tuple[bool, Duration]:
        return True, secs(0)

    def route(self, dst: IPAddress, ports: List[TrafficPort]) -> Optional[int]:
        return route_by_table(dst, ports, self._routes)

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        if control.point != TrafficPoint.FORWARDED:
            return True, secs(0)
        # Without a route, a request with no way of its own isn't forwarded, and its sender gets a failure
        control.forward(self.route(message.dst_ip, control.ports))
        return True, ROUTER_TIME


def create_routing(msg: EnvironmentMessaging, res: EnvironmentResources, id: str,
                   args: Optional[Dict[str, Any]]) -> ActiveService:
    return RoutingProcessor(msg, res, id, args)


service_description = ActiveServiceDescription(
    "routing",
    "The forwarding of a router, by its routing table",
    create_routing
)
