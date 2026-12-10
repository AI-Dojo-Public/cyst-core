from abc import ABC, abstractmethod
from dataclasses import dataclass
from deprecated.sphinx import versionadded
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Union

from cyst.api.environment.platform_specification import PlatformSpecification
from cyst.api.environment.errors import ConfigurationError


@versionadded(version="0.7.0")
class Plugin(ABC):
    """
    An object created from a plugin, e.g., a behavioral model, a platform, an active service, or a deployment hook. The
    interfaces of all kinds of plugins inherit it, so every plugin is a Plugin through its interface.
    """


@versionadded(version="0.7.0")
class PluginDescription(ABC):
    """
    The registration record of a plugin, which its entry point gives, e.g.,
    :class:`cyst.api.host.service.ActiveServiceDescription` or
    :class:`cyst.api.logic.behavioral_model.BehavioralModelDescription`. Every record inherits it.

    Besides the key, every record has two fields: `version`, the version of the plugin's own code, and `description`,
    a short description of the plugin. Most records also have a `creation_fn`, but its signature differs by plugin
    group, and a metadata extension has none.
    """

    @property
    @abstractmethod
    def key(self) -> str:
        """
        The key of the plugin, unique within its plugin group, e.g., the name of an active service, or the namespace
        of a behavioral model. It is how the resolution of plugins tells plugins apart, and how they are named in
        :class:`PluginReport` and :meth:`EnvironmentPlugins.check`.

        :return: The key.
        """


@versionadded(version="0.7.0")
class PluginOutcome(Enum):
    """
    What the resolution of plugins did with an entry point.

    Possible values:
        :KEPT: The plugin is used.
        :FILTERED: The plugin is valid, but it is not for the platform of the resolution, so it isn't used.
        :REFUSED: The plugin is invalid, the reason says why. An environment can't be created while a plugin is refused.
    """
    KEPT = auto()
    FILTERED = auto()
    REFUSED = auto()


@versionadded(version="0.7.0")
@dataclass(frozen=True)
class PluginEntry:
    """
    An entry point of a plugin group, and what the resolution of plugins did with it.

    :param group: The entry-point group, e.g., "cyst.services".
    :type group: str

    :param entry_point: The entry point, in the form `name = module:attribute`.
    :type entry_point: str

    :param outcome: What the resolution did with the entry point.
    :type outcome: PluginOutcome

    :param description: The registration record the entry point gives, e.g., an ActiveServiceDescription. None if it
        couldn't be loaded.
    :type description: Optional[Any]

    :param reason: Why the plugin was filtered out or refused. Empty for a kept plugin.
    :type reason: str
    """
    group: str
    entry_point: str
    outcome: PluginOutcome
    description: Optional[Any] = None
    reason: str = ""


@versionadded(version="0.7.0")
@dataclass(frozen=True)
class PluginReport:
    """
    The result of resolving the installed plugins: every entry point of every plugin group, and what was done with it.
    Resolving loads the entry points, which imports the plugins' modules, and checks their registration records. It
    constructs nothing.

    The same entry point listed twice is resolved once. Two entry points giving the same registration record, i.e.,
    the same object, are resolved once, under the first of them. Two different records with the same key (e.g., the
    name of an active service) are both refused.

    :param platform: The platform the plugins were resolved for. Behavioral models for other platforms are filtered out.
        If None, no behavioral model is filtered out.
    :type platform: Optional[PlatformSpecification]

    :param entries: The entries of each plugin group, keyed by the group, in the order of discovery. Every group is
        present, even without entries.
    :type entries: Dict[str, List[PluginEntry]]
    """
    platform: Optional[PlatformSpecification]
    entries: Dict[str, List[PluginEntry]]


@versionadded(version="0.7.0")
class PluginResolutionError(ConfigurationError):
    """
    Raised when an environment is created while a plugin is refused. The message lists every refused plugin with the
    reason.

    :param report: The report of the resolution, including the refused plugins.
    :type report: PluginReport
    """
    def __init__(self, message: str, report: PluginReport) -> None:
        super().__init__(message)
        self.report = report


@versionadded(version="0.7.0")
class CheckablePlugin(Plugin, ABC):
    """
    A plugin that can say whether what it depends on outside the environment is ready, e.g., whether a cluster or a
    database it uses is reachable. A plugin implements this interface in addition to its own, if it has something to
    check, and :meth:`EnvironmentPlugins.check` calls it.

    Only plugins with one live instance in an environment are checked: deployment hooks, behavioral models, metadata
    providers, data stores and platforms. Active services are not, they are instantiated for each placement.
    """

    @abstractmethod
    async def check(self) -> bool:
        """
        Checks whether what the plugin depends on is ready. It must not change anything, and it must not block the
        event loop.

        :return: True if it is ready, False otherwise.
        """


@versionadded(version="0.7.0")
class EnvironmentPlugins(ABC):
    """
    The plugins of an environment: which would be used before an environment is created, which an environment uses,
    and whether what they depend on is ready.
    """

    @staticmethod
    def resolve(platform: Optional[Union[str, PlatformSpecification]] = None) -> PluginReport:
        """
        Resolves the installed plugins without creating an environment: which would be used for a platform, which would
        be filtered out, and which are refused. An environment resolves them the same way when it is created, and fails
        if any is refused. Resolving imports the plugins' modules and constructs nothing.

        :param platform: The platform to resolve the plugins for, as in Environment.create(). If None, no behavioral
            model is filtered out by platform.
        :type platform: Optional[Union[str, PlatformSpecification]]

        :return: The report of the resolution. It is returned even if some plugins are refused.
        """
        import cyst.core.environment.plugins
        return cyst.core.environment.plugins.resolve_plugins(platform)

    @property
    @abstractmethod
    def loaded(self) -> PluginReport:
        """
        The plugins the environment was created with: what was kept, filtered out by platform, or refused.

        :return: The report of the resolution of plugins.
        """

    @abstractmethod
    def check(self, *groups: str) -> Dict[str, Dict[str, bool]]:
        """
        Checks whether what the plugins depend on is ready, by calling check() of every plugin that implements
        :class:`CheckablePlugin`, concurrently. It can be called any time after the environment is created, except
        during run(); it changes nothing. A failed check doesn't raise: what it means, e.g., not to start a run, is up
        to the caller. A check() that raises counts as failed, and the exception is logged.

        :param groups: The plugin groups to check, e.g., "cyst.deployment_hooks". None means all.
        :type groups: str

        :return: The result of each checked plugin, by its group, then by its key, see :class:`PluginEntry`. A plugin
            that doesn't implement :class:`CheckablePlugin` is not in the result.

        :raises ValueError: If a group is not a plugin group.
        :raises RuntimeError: If it is called during run(), or after the environment was cleaned up.
        """
