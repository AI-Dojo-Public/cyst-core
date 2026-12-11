import asyncio
import codecs
import heapq
import io

import requests

from heapq import heappush, heappop
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple, Union
from urllib.parse import urlparse, ParseResult
from urllib.request import url2pathname

from cyst.api.environment.clock import Clock
from cyst.api.environment.errors import ConfigurationError
from cyst.api.environment.external import ExternalResources, Resource, ResourceDriver, ResourceDescription, Content
from cyst.api.utils.counter import Counter
from cyst.api.utils.duration import Duration, secs


# ----------------------------------------------------------------------------------------------------------------------
class OpenedResource(Resource):
    """A resource opened with open(): its driver, until it is closed."""

    def __init__(self, url: str, driver: ResourceDriver) -> None:
        self._url = url
        self.driver = driver
        self.closed = False

    @property
    def url(self) -> str:
        return self._url


# ----------------------------------------------------------------------------------------------------------------------
class FileDriver(ResourceDriver):
    """
    Files. A relative path is relative to the working directory, e.g., "file:data/weights.bin". Options, of the resource
    or of an operation:

    - binary: fetch gives bytes rather than text (UTF-8); send writes bytes anyway, if given bytes,
    - append: send appends rather than overwrites,
    - follow: fetch gives what was added since the previous fetch, or None if nothing was, e.g., to follow a log an
      IDS writes its alerts to; without it, fetch gives the whole file,
    - size: with follow, a fetch gives at most that many bytes, e.g., to read a big file in chunks.

    The file I/O runs in a thread, so that it doesn't block the event loop.
    """

    def __init__(self) -> None:
        self._path: Optional[Path] = None
        self._options: Dict[str, Any] = {}
        # Where the next followed fetch starts, and the decoder of the text read so far, which keeps a character split
        # between two fetches and translates newlines, as reading the whole file as text does
        self._position = 0
        self._decoder = io.IncrementalNewlineDecoder(codecs.getincrementaldecoder("utf-8")(), translate=True)

    async def open(self, url: ParseResult, options: Dict[str, Any]) -> None:
        self._path = Path(url2pathname(url.path))
        self._options = options

    async def close(self) -> None:
        pass

    def _option(self, options: Dict[str, Any], name: str) -> bool:
        return bool(options.get(name, self._options.get(name, False)))

    async def fetch(self, options: Dict[str, Any]) -> Optional[Content]:
        binary = self._option(options, "binary")
        if not self._option(options, "follow"):
            if binary:
                return await asyncio.to_thread(self._path.read_bytes)
            return await asyncio.to_thread(self._path.read_text, encoding="utf-8")

        size = options.get("size", self._options.get("size")) or -1

        def read() -> bytes:
            with open(self._path, "rb") as f:
                f.seek(self._position)
                return f.read(size)

        data = await asyncio.to_thread(read)
        self._position += len(data)
        content = data if binary else self._decoder.decode(data)
        return content or None

    async def send(self, data: Content, options: Dict[str, Any]) -> None:
        mode = ("a" if self._option(options, "append") else "w") + ("b" if isinstance(data, bytes) else "")

        def write():
            with open(self._path, mode, **({} if isinstance(data, bytes) else {"encoding": "utf-8"})) as f:
                f.write(data)

        await asyncio.to_thread(write)


file_resource_description = ResourceDescription(
    scheme="file",
    version="1.0.0",
    description="Files, read whole, followed, or in chunks, and written, as text or bytes.",
    creation_fn=FileDriver
)


# ----------------------------------------------------------------------------------------------------------------------
class WebDriver(ResourceDriver):
    """
    HTTP and HTTPS, through requests. An opened resource is a session: it keeps connections, cookies and headers.
    Options, of the resource or of an operation:

    - binary: fetch gives bytes rather than text,
    - headers: HTTP headers, a dictionary,
    - params: the query parameters, a dictionary,
    - method: the method of send, POST by default; fetch always uses GET,
    - timeout: how long, in real seconds, a request may take before it fails; it has nothing to do with the duration of
      an operation, which is in the platform's time,
    - auth, verify: passed to requests as they are.

    A response with an error status raises requests.HTTPError. The body of a response to send is not kept. Each request
    runs in a thread, so that it doesn't block the event loop.
    """

    def __init__(self) -> None:
        self._url = ""
        self._options: Dict[str, Any] = {}
        self._session: Optional[requests.Session] = None

    async def open(self, url: ParseResult, options: Dict[str, Any]) -> None:
        self._url = url.geturl()
        self._options = options
        self._session = requests.Session()

    async def close(self) -> None:
        if self._session:
            self._session.close()

    def _request(self, method: str, options: Dict[str, Any], data: Optional[Content] = None) -> requests.Response:
        merged = {**self._options, **options}
        arguments = {name: merged[name] for name in ("headers", "params", "timeout", "auth", "verify") if name in merged}
        response = self._session.request(method, self._url, data=data, **arguments)
        response.raise_for_status()
        return response

    async def fetch(self, options: Dict[str, Any]) -> Optional[Content]:
        response = await asyncio.to_thread(self._request, "GET", options)
        binary = options.get("binary", self._options.get("binary", False))
        return (response.content if binary else response.text) or None

    async def send(self, data: Content, options: Dict[str, Any]) -> None:
        method = options.get("method", self._options.get("method", "POST"))
        await asyncio.to_thread(self._request, method, options, data)


http_resource_description = ResourceDescription(
    scheme="http",
    version="1.0.0",
    description="HTTP, through requests: fetch is a GET, send a POST or another method.",
    creation_fn=WebDriver
)

https_resource_description = ResourceDescription(
    scheme="https",
    version="1.0.0",
    description="HTTPS, through requests: fetch is a GET, send a POST or another method.",
    creation_fn=WebDriver
)


# ----------------------------------------------------------------------------------------------------------------------
class ExternalResourcesImpl(ExternalResources):
    """
    The external resources of an environment. An operation runs as a task of its own, outside the run loop's tasks, so
    that time can advance while its I/O is in flight; its result is delivered to the awaiting caller by the run loop, no
    earlier than its deadline (see collect_at()).
    """

    def __init__(self, loop: asyncio.AbstractEventLoop, clock: Clock,
                 descriptions: Optional[List[ResourceDescription]] = None) -> None:
        self._loop = loop
        self._clock = clock
        self._descriptions: Dict[str, ResourceDescription] = {d.key: d for d in descriptions or []}

        # Operations in flight, with the future their caller awaits and their deadline
        self._in_flight: Dict[asyncio.Task, Tuple[asyncio.Future, float]] = {}
        # Finished operations waiting for their deadline
        self._finished: List[Tuple[float, int, asyncio.Future, asyncio.Task]] = []
        # The deadlines of all operations not yet delivered
        self._pending: List[float] = []
        # The resources opened and not closed yet
        self._opened: List[OpenedResource] = []

        # Set by the environment: owned futures
        self._environment_tasks = None

    def attach(self, tasks, spawn=None) -> None:
        self._environment_tasks = tasks

    @staticmethod
    def cast_from(o: ExternalResources) -> 'ExternalResourcesImpl':
        if isinstance(o, ExternalResourcesImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the ExternalResources interface")

    # ------------------------------------------------------------------------------------------------------------------
    # The interface
    async def open(self, url: str, options: Optional[Dict[str, Any]] = None) -> Resource:
        driver, parsed = self._driver(url)
        await driver.open(parsed, dict(options or {}))
        resource = OpenedResource(url, driver)
        self._opened.append(resource)
        return resource

    async def close(self, resource: Resource) -> None:
        opened = self._opened_resource(resource)
        if opened.closed:
            return
        opened.closed = True
        self._opened.remove(opened)
        await opened.driver.close()

    async def fetch(self, resource: Union[str, Resource], options: Optional[Dict[str, Any]] = None,
                    duration: Duration = secs(0)) -> Optional[Content]:
        return await self._operation(resource, options, duration, lambda driver, o: driver.fetch(o))

    async def send(self, resource: Union[str, Resource], data: Content, options: Optional[Dict[str, Any]] = None,
                   duration: Duration = secs(0)) -> None:
        await self._operation(resource, options, duration, lambda driver, o: driver.send(data, o))

    # ------------------------------------------------------------------------------------------------------------------
    # Operations
    def _driver(self, url: str) -> Tuple[ResourceDriver, ParseResult]:
        parsed = urlparse(url)
        if not parsed.scheme:
            raise ConfigurationError(f"The URL '{url}' has no scheme, e.g., 'file:'.")
        description = self._descriptions.get(parsed.scheme)
        if description is None:
            raise ConfigurationError(f"No resource driver is registered for the scheme '{parsed.scheme}' of the URL "
                                     f"'{url}'. The registered ones are: {', '.join(self._descriptions) or 'none'}.")
        return description.creation_fn(), parsed

    @staticmethod
    def _opened_resource(resource: Resource) -> OpenedResource:
        if not isinstance(resource, OpenedResource):
            raise ValueError(f"The resource {resource!r} was not opened by the environment's open().")
        return resource

    async def _operation(self, resource: Union[str, Resource], options: Optional[Dict[str, Any]], duration: Duration,
                         operation: Callable[[ResourceDriver, Dict[str, Any]], Awaitable[Any]]) -> Any:
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is not self._loop or self._environment_tasks is None:
            raise RuntimeError("External resources can be used only during a run, from the environment's tasks.")

        options = dict(options or {})
        if isinstance(resource, str):
            # A URL is opened for the operation, with its options, and closed after it
            driver, parsed = self._driver(resource)

            async def io():
                await driver.open(parsed, options)
                try:
                    return await operation(driver, options)
                finally:
                    await driver.close()
        else:
            opened = self._opened_resource(resource)
            if opened.closed:
                raise RuntimeError(f"The resource '{opened.url}' is closed.")

            def io():
                return operation(opened.driver, options)

        # A future the environment owns: the awaiting task is blocked, and time may advance up to the deadline
        future = self._environment_tasks.future()
        deadline = self._clock.current_time() + duration.to_float()
        task = self._loop.create_task(io())
        self._in_flight[task] = (future, deadline)
        heappush(self._pending, deadline)
        task.add_done_callback(self._finish)

        return await future

    def _finish(self, task: asyncio.Task) -> None:
        future, deadline = self._in_flight.pop(task)
        heappush(self._finished, (deadline, Counter().get("resource"), future, task))
        if self._environment_tasks:
            self._environment_tasks.activity()

    async def release(self) -> None:
        """Ends what the run left: cancels the operations in flight, and closes the opened resources."""
        for task in list(self._in_flight):
            task.cancel()
        for resource in list(self._opened):
            await self.close(resource)

    # ------------------------------------------------------------------------------------------------------------------
    # The run loop's view: an operation's duration is its minimum. Its result is delivered no earlier than its deadline
    # and no earlier than its completion; time doesn't move past the deadline while it is in flight.
    def next_deadline(self) -> Optional[float]:
        """The earliest deadline of an operation not yet delivered."""
        return self._pending[0] if self._pending else None

    def in_flight_deadline_reached(self, current_time: float) -> bool:
        """Whether an operation still in flight has reached its deadline."""
        return any(deadline <= current_time for _, deadline in self._in_flight.values())

    def active(self) -> bool:
        """Whether an operation is in flight or waits for delivery."""
        return bool(self._pending)

    def collect_at(self, current_time: float) -> int:
        """Delivers the finished operations whose deadline has come."""
        count = 0

        while self._finished and self._finished[0][0] <= current_time:
            deadline, _, future, task = heappop(self._finished)
            self._pending.remove(deadline)
            count += 1

            if future.done():
                continue
            if task.cancelled():
                future.cancel()
            elif task.exception():
                future.set_exception(task.exception())
            else:
                future.set_result(task.result())

        if count:
            heapq.heapify(self._pending)

        return count
