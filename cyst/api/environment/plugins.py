from dataclasses import dataclass
from deprecated.sphinx import versionadded
from enum import Enum, auto
from typing import Any, Dict, List, Optional

from cyst.api.environment.platform_specification import PlatformSpecification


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
class PluginResolutionError(RuntimeError):
    """
    Raised when an environment is created while a plugin is refused. The message lists every refused plugin with the
    reason.

    :param report: The report of the resolution, including the refused plugins.
    :type report: PluginReport
    """
    def __init__(self, message: str, report: PluginReport) -> None:
        super().__init__(message)
        self.report = report
