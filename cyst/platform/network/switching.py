from typing import Any, Dict, Optional, Tuple

from cyst.api.environment.message import Message
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import ActiveService, ActiveServiceDescription
from cyst.api.network.traffic import TrafficControl, TrafficPoint, TrafficProcessor
from cyst.api.utils.duration import Duration, msecs, secs

# How long a switch takes to pass a message on. A placeholder, like the other timings of the platform.
SWITCH_TIME = msecs(1)


class SwitchingProcessor(TrafficProcessor):
    """
    The switching of a switch: a node with it links the nodes of one network into a switched segment. The platform
    finds the way through the segment's switches, as their tables would; the processor only takes its time with the
    messages passing through.
    """

    def __init__(self, msg: EnvironmentMessaging, res: EnvironmentResources, id: str,
                 args: Optional[Dict[str, Any]]) -> None:
        self._id = id

    async def run(self) -> None:
        pass

    async def process_message(self, message: Message) -> None:
        pass

    async def process_traffic(self, message: Message, control: TrafficControl) -> Tuple[bool, Duration]:
        if control.point != TrafficPoint.FORWARDED:
            return True, secs(0)
        return True, SWITCH_TIME


def create_switching(msg: EnvironmentMessaging, res: EnvironmentResources, id: str,
                     args: Optional[Dict[str, Any]]) -> ActiveService:
    return SwitchingProcessor(msg, res, id, args)


service_description = ActiveServiceDescription(
    name="switching",
    version="0.7.0",
    description="The switching of a switch",
    creation_fn=create_switching,
    required_capabilities=frozenset()
)
