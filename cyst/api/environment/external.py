from abc import ABC, abstractmethod
from dataclasses import dataclass
from deprecated.sphinx import versionadded, versionchanged
from typing import Any, Callable, Dict, Optional, Union
from urllib.parse import ParseResult

from cyst.api.environment.plugins import Plugin, PluginDescription
from cyst.api.utils.duration import Duration, secs


#: The content of a resource: text or bytes, as the resource gives it.
Content = Union[str, bytes]


@versionchanged(version="0.7.0", reason="An opened resource, as open() returns it; nothing to implement.")
class Resource(ABC):
    """
    An opened resource, e.g., a connection to a service outside the simulation. It stays open until it is closed, or
    until the environment is cleaned up.
    """

    @property
    @abstractmethod
    def url(self) -> str:
        """
        The URL the resource was opened with.

        :return: The URL.
        """


@versionadded(version="0.7.0")
class ResourceDriver(Plugin, ABC):
    """
    The implementation of a kind of resource, e.g., files, or a connection to an IDS. The environment creates one driver
    for each opened resource and calls it from the event loop: all methods must not block it.
    """

    @abstractmethod
    async def open(self, url: ParseResult, options: Dict[str, Any]) -> None:
        """
        Opens the resource.

        :param url: The URL, parsed. Its scheme is the one the driver is registered for.
        :type url: ParseResult

        :param options: Options of the resource, e.g., whether a file is read as bytes. They are up to the driver.
        :type options: Dict[str, Any]

        :return: None
        """

    @abstractmethod
    async def close(self) -> None:
        """
        Closes the resource. It is called once, after the last operation.

        :return: None
        """

    @abstractmethod
    async def fetch(self, options: Dict[str, Any]) -> Optional[Content]:
        """
        Fetches what the resource has: the content of a file, or what has arrived from a service since the last fetch.
        It doesn't wait for anything to arrive: if nothing has, it returns None or empty content.

        :param options: Options of the operation, up to the driver.
        :type options: Dict[str, Any]

        :return: The content, or None if there is nothing.
        """

    @abstractmethod
    async def send(self, data: Content, options: Dict[str, Any]) -> None:
        """
        Sends data to the resource, e.g., writes it to a file, or to a service. It sends all of it, or raises.

        :param data: The data.
        :type data: Content

        :param options: Options of the operation, up to the driver.
        :type options: Dict[str, Any]

        :return: None
        """


@versionadded(version="0.7.0")
@dataclass
class ResourceDescription(PluginDescription):
    """
    A description of a kind of resource. It is used to register a new resource driver into the system.

    :param scheme: The URL scheme the driver handles, e.g., "file". It is unique among the registered drivers.
    :type scheme: str

    :param version: The version of the plugin's own code, not of the package that distributes it. It changes only
        when the plugin's code does. It is an opaque string: it is compared, never interpreted.
    :type version: str

    :param description: A short description of the resource.
    :type description: str

    :param creation_fn: A function that creates a driver, one for each opened resource.
    :type creation_fn: Callable[[], ResourceDriver]
    """
    scheme: str
    version: str
    description: str
    creation_fn: Callable[[], ResourceDriver]

    @property
    def key(self) -> str:
        """
        The key of the plugin, unique within its plugin group: its scheme. See
        :class:`cyst.api.environment.plugins.PluginDescription`.

        :return: The key.
        """
        return self.scheme


@versionchanged(version="0.7.0", reason="One awaitable interface; resources are plugins; content is text or bytes.")
class ExternalResources(ABC):
    """
    External resources are anything outside the simulation: files, databases, or services such as an IDS that analyzes
    traces of the simulated traffic. All I/O with them goes through this interface, so that it is in step with the
    platform's time.

    Each operation has a duration: the least time it takes in the platform's time, i.e., the cost of the I/O in the
    simulation. Its result comes no earlier than that, and no earlier than the I/O completes; time doesn't advance past
    the end of the duration while the I/O is in flight. A duration of 0 costs no time: the simulation waits for the I/O
    in the same instant.

    The operations are awaited, e.g., in a service's run() or process_message(), a behavioral model's action_effect(),
    or a traffic processor's process_traffic(), and only during a run. A constructor can't await, so resources are not
    for __init__.

    A resource is given by its URL, which opens it for one operation and closes it after, or opened with open() and
    used until close(). The environment closes what is left open when it is cleaned up. The kinds of resources are
    plugins, see :class:`ResourceDescription`; "file", "http" and "https" are built in.
    """

    @abstractmethod
    async def open(self, url: str, options: Optional[Dict[str, Any]] = None) -> Resource:
        """
        Opens a resource, which stays open until close(). Opening costs no time in the simulation.

        :param url: The URL of the resource, with a scheme, e.g., "file:///tmp/data.bin".
        :type url: str

        :param options: Options of the resource, up to its driver.
        :type options: Optional[Dict[str, Any]]

        :return: The opened resource.

        :raises ConfigurationError: If no driver is registered for the URL's scheme.
        """

    @abstractmethod
    async def close(self, resource: Resource) -> None:
        """
        Closes an opened resource. Closing a closed resource does nothing.

        :param resource: The resource.
        :type resource: Resource

        :return: None
        """

    @abstractmethod
    async def fetch(self, resource: Union[str, Resource], options: Optional[Dict[str, Any]] = None,
                    duration: Duration = secs(0)) -> Optional[Content]:
        """
        Fetches what a resource has: the content of a file, or what has arrived from a service since the last fetch.
        It is a poll: if nothing has arrived, it returns None or empty content, and waiting is up to the caller, e.g.,
        by polling periodically.

        :param resource: An opened resource, or a URL, which is opened for this operation, with the options.
        :type resource: Union[str, Resource]

        :param options: Options of the operation, up to the resource's driver.
        :type options: Optional[Dict[str, Any]]

        :param duration: The least time the operation takes in the platform's time.
        :type duration: Duration

        :return: The content, or None if there is nothing.

        :raises ConfigurationError: If no driver is registered for the URL's scheme.
        :raises RuntimeError: If the resource is closed, or it is called outside a run.
        """

    @abstractmethod
    async def send(self, resource: Union[str, Resource], data: Content, options: Optional[Dict[str, Any]] = None,
                   duration: Duration = secs(0)) -> None:
        """
        Sends data to a resource, e.g., writes it to a file, or to a service. It sends all of it, or raises.

        :param resource: An opened resource, or a URL, which is opened for this operation, with the options.
        :type resource: Union[str, Resource]

        :param data: The data.
        :type data: Content

        :param options: Options of the operation, up to the resource's driver.
        :type options: Optional[Dict[str, Any]]

        :param duration: The least time the operation takes in the platform's time.
        :type duration: Duration

        :return: None

        :raises ConfigurationError: If no driver is registered for the URL's scheme.
        :raises RuntimeError: If the resource is closed, or it is called outside a run.
        """
