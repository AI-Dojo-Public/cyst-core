from __future__ import annotations

import asyncio
import math
import time

from datetime import datetime
from typing import TYPE_CHECKING, Any, Callable, Tuple, Union

from cyst.api.environment.clock import Clock
from cyst.api.environment.message import Message
from cyst.api.environment.platform_specification import PlatformType
from cyst.api.host.service import ActiveService
from cyst.api.utils.duration import Duration

from cyst.platform.environment.message import TimeoutImpl

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform


class PlatformClock(Clock):
    """
    The platform's time. Simulated time is moved by the platform, to its next event; real time runs by itself and is
    read from the system.
    """

    # The longest the platform waits for real time to pass at once, so that the run loop stays responsive
    REAL_TIME_WAIT = 0.1

    def __init__(self, platform: CYSTPlatform, platform_type: PlatformType):
        self._platform = platform
        self._real = platform_type == PlatformType.REAL_TIME
        self._time = 0.0
        # The system time when the platform was initialized: where simulated time starts in real_time()
        self._start = 0.0

    def start(self) -> None:
        self._start = time.time()

    def current_time(self) -> float:
        if self._real:
            self._time = time.time()
        return self._time

    def real_time(self) -> datetime:
        if self._real:
            return datetime.fromtimestamp(self.current_time())
        return datetime.fromtimestamp(self._start + self._time)

    def timeout(self, callback: Union[ActiveService, Callable[[Message], Tuple[bool, Duration]]], delay: Duration,
                parameter: Any = None) -> None:
        timeout = TimeoutImpl(callback, self.current_time(), delay, parameter,
                              metadata=self._platform._platform_interface.create_metadata())
        self._platform.messaging.send_message(timeout, delay)

    async def advance(self, target: float) -> None:
        """
        Moves time towards the target: simulated time jumps to it; real time is waited for, at most REAL_TIME_WAIT at
        once, without blocking the event loop.
        """
        if not self._real:
            if target != math.inf and target > self._time:
                self._time = target
            return

        wait = min(target - self.current_time(), self.REAL_TIME_WAIT)
        if wait > 0:
            await asyncio.sleep(wait)
        self.current_time()
