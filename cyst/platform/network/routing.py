from typing import Any, Dict, List, Optional, Tuple

from netaddr import IPAddress

from cyst.api.environment.message import Message
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import ActiveService, ActiveServiceDescription
from cyst.api.network.elements import Route
from cyst.api.network.traffic import ForwardingProcessor, NextHop, TrafficControl, TrafficPoint, TrafficPort
from cyst.api.utils.duration import Duration, msecs, secs

# How long a router takes to forward a message. A placeholder, like the other timings of the platform.
ROUTER_TIME = msecs(20)


def route_order(route: Route) -> Tuple[int, int, IPAddress]:
    """
    The order in which routes are tried: by their metrics, which override the default, then the most specific network
    first, then by the network's address, for stability.
    """
    return route.metric, -route.net.prefixlen, route.net.ip


def route_by_table(dst: IPAddress, ports: List[TrafficPort], routes: List[Route]) -> Optional[NextHop]:
    """
    Where a router sends a message for the destination. Only the ports that are linked count. It is:

    1. the port whose neighbour is the destination,
    2. the port whose network has the destination (the most specific one),
    3. the port and the gateway of the first route whose network has the destination, in the routes' order (see
       :func:`route_order`).

    :param dst: The destination address.
    :type dst: IPAddress

    :param ports: The ports of the router.
    :type ports: List[TrafficPort]

    :param routes: The router's routes, in any order.
    :type routes: List[Route]

    :return: Where the message goes, or None if the destination isn't routable.
    """
    linked = {port.index: port for port in ports if port.linked}

    for port in linked.values():
        if port.neighbour is not None and port.neighbour == dst:
            return NextHop(port.index)

    on_network = [port for port in linked.values() if port.net is not None and dst in port.net]
    if on_network:
        return NextHop(max(on_network, key=lambda port: port.net.prefixlen).index)

    for route in sorted(routes, key=route_order):
        if dst in route.net and route.port in linked:
            return NextHop(route.port, route.gateway)

    return None


class RoutingProcessor(ForwardingProcessor):
    """
    The forwarding of a router: it forwards the traffic passing through its node by its routing table, the networks of
    the node's ports and its static routes (see :func:`route_by_table`).
    """

    def __init__(self, msg: EnvironmentMessaging, res: EnvironmentResources, id: str,
                 args: Optional[Dict[str, Any]]) -> None:
        self._id = id
        # The static routes, in the order they are tried
        self._routes: List[Route] = []

    def add_route(self, route: Route) -> None:
        self._routes.append(route)
        self._routes.sort(key=route_order)

    @property
    def routes(self) -> List[Route]:
        return self._routes

    async def run(self) -> None:
        pass

    async def process_message(self, message: Message) -> None:
        pass

    def route(self, dst: IPAddress, ports: List[TrafficPort]) -> Optional[NextHop]:
        return route_by_table(dst, ports, self._routes)

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        if control.point != TrafficPoint.FORWARDED:
            return True, secs(0)
        # Without a route, a request with no way of its own isn't forwarded, and its sender gets a failure
        next_hop = self.route(message.dst_ip, control.ports)
        if next_hop:
            control.forward(next_hop.port, next_hop.via)
        else:
            control.forward()
        return True, ROUTER_TIME


def create_routing(msg: EnvironmentMessaging, res: EnvironmentResources, id: str,
                   args: Optional[Dict[str, Any]]) -> ActiveService:
    return RoutingProcessor(msg, res, id, args)


service_description = ActiveServiceDescription(
    name="routing",
    version="0.7.0",
    description="The forwarding of a router, by its routing table",
    creation_fn=create_routing,
    required_capabilities=frozenset()
)
