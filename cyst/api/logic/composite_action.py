from abc import abstractmethod
from deprecated.sphinx import versionchanged

from cyst.api.environment.message import Request
from cyst.api.utils.duration import Duration, secs


class CompositeActionManager:

    @versionchanged(version="0.7.0", reason="The delay is a Duration.")
    @abstractmethod
    async def call_action(self, request: Request, delay: Duration = secs(0)) -> None:
        pass

    @versionchanged(version="0.7.0", reason="The delay is a Duration.")
    @abstractmethod
    async def delay(self, delay: Duration = secs(0)) -> None:
        pass
