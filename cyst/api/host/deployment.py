from abc import ABC, abstractmethod
from dataclasses import dataclass
from deprecated.sphinx import versionadded
from typing import Any, Callable, Dict, List, Optional

from cyst.api.environment.errors import ConfigurationError
from cyst.api.environment.plugins import CheckablePlugin, PluginDescription


@versionadded(version="0.7.0")
class DeploymentHook(CheckablePlugin, ABC):
    """
    A deployment hook prepares the infrastructure an active service needs, e.g., starts the container an agent runs
    in, before the service's run() is called, and releases it when the run ends.

    Which hook prepares a service is decided by the environment. A service configured in the configuration names its
    hook (see :class:`cyst.api.configuration.host.deployment.DeploymentHookConfiguration`). For a service created
    during the run, the environment selects the most specific hook that covers its type and the capabilities it
    requires (see :class:`cyst.api.host.service.ActiveServiceDescription`).

    The environment creates one instance of each hook and uses it for all services. All methods can be called
    concurrently, with themselves and with each other, and must not block the event loop.
    """

    @abstractmethod
    async def deploy(self, run_id: str, service_id: str, settings: Optional[Dict[str, Any]]) -> None:
        """
        Prepares the infrastructure of a service. The service's run() is called only after this returns. The IDs are
        for correlation only, e.g., to label what is created, so that it can be found again for a teardown.

        :param run_id: The ID of the run.
        :type run_id: str

        :param service_id: The ID of the service.
        :type service_id: str

        :param settings: The settings for this service, passed as they were configured, or None if none apply.
        :type settings: Optional[Dict[str, Any]]

        :return: None

        :raises DeploymentHookError: If the infrastructure can't be prepared, e.g., a setting the hook needs is
            missing, or the infrastructure refuses it.
        """

    @abstractmethod
    async def check(self) -> bool:
        """
        Checks whether the infrastructure behind the hook is operational, independently of any service. The environment
        calls it only when asked to, see :meth:`cyst.api.environment.plugins.EnvironmentPlugins.check`.

        :return: Whether it is operational. False is a normal result, not an error.
        """

    @abstractmethod
    async def teardown(self, run_id: str, service_id: Optional[str] = None) -> None:
        """
        Releases what the hook deployed. With a service ID, it releases what was deployed for that service. Without
        one, it releases everything deployed for the run: this is the cleanup after the process that ran it died,
        so it must find what was deployed from the hook's durable records (e.g., labels on what was created), not
        from this instance's memory. It may be called on an instance that deployed nothing itself, e.g., one created
        by a cleanup job. The environment always passes a service ID.

        Releasing what was never deployed, or was released already, does nothing.

        :param run_id: The ID of the run.
        :type run_id: str

        :param service_id: The ID of the service, or None for the whole run.
        :type service_id: Optional[str]

        :return: None

        :raises DeploymentHookCleanupError: If the release fails.
        """

    @abstractmethod
    async def shutdown(self) -> None:
        """
        Releases what is still deployed, then the hook's own state, e.g., its connections. Calling it again does
        nothing, and a deploy() after it has returned does nothing either.

        :return: None

        :raises DeploymentHookCleanupError: If the release of a service's infrastructure fails.
        """


@versionadded(version="0.7.0")
@dataclass
class DeploymentHookDescription(PluginDescription):
    """
    A description of a deployment hook, through which it is registered into the system, in the
    `cyst.deployment_hooks` entry-point group. All its fields can be read without creating the hook.

    :param name: The name of the hook. It has to be unique among the registered hooks. Configurations refer to the
        hook by it.
    :type name: str

    :param version: The version of the plugin's own code, not of the package that distributes it. It changes only
        when the plugin's code does. It is an opaque string: it is compared, never interpreted.
    :type version: str

    :param description: A short description of the hook.
    :type description: str

    :param creation_fn: A function creating the hook. The environment calls it once. It takes nothing from the
        environment, and must work outside it too, e.g., in a job that cleans up after a run whose process died.
    :type creation_fn: Callable[[], DeploymentHook]

    :param service_types: The types of active services the hook can prepare: exact names, or patterns where `*`
        matches any number of characters and `?` exactly one.
    :type service_types: List[str]

    :param capabilities: What the hook can provide, e.g., "cyst.container". A hook is selected for a service only
        if it provides everything the service requires. Capabilities are opaque strings: they are compared, never
        interpreted.
    :type capabilities: List[str]

    :param own_settings: A JSON Schema (2020-12) of the settings keys the hook adds to the settings its capabilities
        define, or None if it adds none. If the schema is not well-formed, the plugin resolution refuses the hook,
        and the environment can't be created. The settings themselves are never validated against it: they are
        passed to the hook as they were configured.
    :type own_settings: Optional[Dict[str, Any]]
    """
    name: str
    version: str
    description: str
    creation_fn: Callable[[], DeploymentHook]
    service_types: List[str]
    capabilities: List[str]
    own_settings: Optional[Dict[str, Any]] = None

    @property
    @versionadded(version="0.7.0")
    def key(self) -> str:
        """
        The key of the plugin, unique within its plugin group: its name. See
        :class:`cyst.api.environment.plugins.PluginDescription`.

        :return: The key.
        """
        return self.name


@versionadded(version="0.7.0")
class DeploymentHookError(Exception):
    """
    Raised by a deployment hook's deploy() when it can't prepare the infrastructure of a service. During configure(),
    it is raised out of it, and the run never starts. During the run, it ends the run as TERMINATED.

    :param service_id: The ID of the service.
    :type service_id: str

    :param reason: Why the infrastructure couldn't be prepared.
    :type reason: str
    """
    def __init__(self, service_id: str, reason: str) -> None:
        super().__init__(service_id, reason)
        self.service_id = service_id
        self.reason = reason

    def __str__(self) -> str:
        return f"Deployment of the service '{self.service_id}' failed: {self.reason}"


@versionadded(version="0.7.0")
class DeploymentHookResolutionError(ConfigurationError):
    """
    Raised by the environment, never by a hook, when it can't decide the deployment hook of a service: the hook a
    configuration names can't be used, the service requires capabilities no hook provides, several hooks are equally
    suitable, or several settings apply. No deploy() is called for the service then. During configure(), it is
    raised out of it, and the run never starts. During the run, it ends the run as TERMINATED.

    :param service_id: The ID of the service.
    :type service_id: str

    :param reason: Why no hook could be decided.
    :type reason: str
    """
    def __init__(self, service_id: str, reason: str) -> None:
        super().__init__(service_id, reason)
        self.service_id = service_id
        self.reason = reason

    def __str__(self) -> str:
        return f"No deployment hook for the service '{self.service_id}': {self.reason}"


@versionadded(version="0.7.0")
class DeploymentHookCleanupError(Exception):
    """
    Raised by a deployment hook's teardown() or shutdown() when a release fails. The environment logs it; it doesn't
    change the outcome of the run.

    :param service_id: The ID of the service whose release failed, or None for the whole run.
    :type service_id: Optional[str]

    :param reason: Why the release failed.
    :type reason: str
    """
    def __init__(self, service_id: Optional[str], reason: str) -> None:
        super().__init__(service_id, reason)
        self.service_id = service_id
        self.reason = reason

    def __str__(self) -> str:
        what = f"the service '{self.service_id}'" if self.service_id else "the run"
        return f"Release of {what} failed: {self.reason}"
