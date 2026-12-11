import logging

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

from importlib.metadata import entry_points
from typing import Any, Dict, Iterable, List, Optional, Tuple, Type, Union

from cyst.api.environment.metadata_provider import MetadataProviderDescription
from cyst.api.environment.platform import PlatformDescription
from cyst.api.environment.platform_specification import PlatformSpecification, PlatformType
from cyst.api.environment.plugins import PluginEntry, PluginOutcome, PluginReport, PluginResolutionError, \
    PluginDescription, Plugin
from cyst.api.environment.stores import DataStoreDescription
from cyst.api.environment.external import ResourceDescription
from cyst.api.host.deployment import DeploymentHookDescription
from cyst.api.host.service import ActiveServiceDescription
from cyst.api.host.translator import TranslatorDescription
from cyst.api.logic.behavioral_model import BehavioralModelDescription
from cyst.api.logic.metadata import MetadataExtensionDescription
from cyst.api.environment.errors import ConfigurationError

from cyst.core.logic.metadata import MetadataExtensionRegistry


class PluginGroup:
    """
    How the plugins of a group are resolved: the record each entry point must give, what makes a record valid, its
    keys, and whether it is for the platform of the resolution. This class covers what all groups share; a group with
    more overrides it.
    """

    def __init__(self, name: str, record: Type[PluginDescription]) -> None:
        self.name = name
        self.record = record

    def invalid(self, description: Any) -> str:
        """Why a loaded record is invalid, or an empty string."""
        if not isinstance(description, self.record):
            return f"It is a {type(description).__name__}, not a {self.record.__name__}."
        if not isinstance(description.version, str) or not description.version:
            return f"Its version must be a non-empty string, not {description.version!r}."
        return self._invalid_fields(description)

    def _invalid_fields(self, description: Any) -> str:
        """Why the group's own fields of a record are invalid, or an empty string."""
        return ""

    def keys(self, description: Any) -> List[Any]:
        """The keys under which a record must be unique within the group."""
        return [description.key]

    def for_platform(self, entry: PluginEntry, platform: PlatformSpecification) -> PluginEntry:
        """The entry, filtered out if the plugin is not for the platform."""
        return entry

    def checked_together(self, entries: List[PluginEntry]) -> List[PluginEntry]:
        """The entries, after a check of the kept ones together."""
        return entries


class _ServiceGroup(PluginGroup):

    def _invalid_fields(self, description: ActiveServiceDescription) -> str:
        capabilities = description.required_capabilities
        if not isinstance(capabilities, frozenset) or not all(isinstance(c, str) for c in capabilities):
            return f"Its required_capabilities must be a frozenset of strings, not {capabilities!r}."
        return ""


class _ModelGroup(PluginGroup):

    @staticmethod
    def _platforms(description: BehavioralModelDescription) -> List[PlatformSpecification]:
        return description.platform if isinstance(description.platform, list) else [description.platform]

    def keys(self, description: BehavioralModelDescription) -> List[Any]:
        # A behavioral model's namespace is unique for each platform: models for different platforms can share it
        return [(description.key, p) for p in self._platforms(description)]

    def for_platform(self, entry: PluginEntry, platform: PlatformSpecification) -> PluginEntry:
        if entry.outcome != PluginOutcome.KEPT:
            return entry
        platforms = self._platforms(entry.description)
        if platform in platforms:
            return entry
        return PluginEntry(entry.group, entry.entry_point, PluginOutcome.FILTERED, entry.description,
                           f"It is for {', '.join(str(p) for p in platforms)}, not for {platform}.")


class _HookGroup(PluginGroup):

    def _invalid_fields(self, description: DeploymentHookDescription) -> str:
        # Capabilities and types are opaque strings: only their form as lists of strings is checked
        for field in ("service_types", "capabilities"):
            value = getattr(description, field)
            if isinstance(value, str) or not isinstance(value, (list, tuple)) or \
                    not all(isinstance(v, str) for v in value):
                return f"Its {field} must be a list of strings, not {value!r}."
        if description.own_settings is not None:
            if not isinstance(description.own_settings, dict):
                return f"Its own_settings must be a JSON Schema document or None, not {description.own_settings!r}."
            try:
                Draft202012Validator.check_schema(description.own_settings)
            except SchemaError as e:
                return f"Its own_settings is not a well-formed JSON Schema (2020-12): {e.message}"
        return ""


class _ExtensionGroup(PluginGroup):

    def checked_together(self, entries: List[PluginEntry]) -> List[PluginEntry]:
        # Metadata extensions are checked as they would be registered
        registry = MetadataExtensionRegistry()
        result = []
        for entry in entries:
            if entry.outcome == PluginOutcome.KEPT:
                try:
                    registry.register(entry.description)
                except (TypeError, ValueError) as e:
                    entry = PluginEntry(entry.group, entry.entry_point, PluginOutcome.REFUSED, entry.description,
                                        str(e))
            result.append(entry)
        return result


# The plugin groups, by their names
GROUPS: Dict[str, PluginGroup] = {group.name: group for group in [
    PluginGroup("cyst.platforms", PlatformDescription),
    PluginGroup("cyst.data_stores", DataStoreDescription),
    PluginGroup("cyst.metadata_providers", MetadataProviderDescription),
    _ExtensionGroup("cyst.metadata_extensions", MetadataExtensionDescription),
    _ServiceGroup("cyst.services", ActiveServiceDescription),
    _ModelGroup("cyst.models", BehavioralModelDescription),
    _HookGroup("cyst.deployment_hooks", DeploymentHookDescription),
    PluginGroup("cyst.translators", TranslatorDescription),
    PluginGroup("cyst.resources", ResourceDescription),
]}

class LivePlugins:
    """
    The plugin objects that live as long as an environment, one for each plugin, by group and key, with the records
    they were created from: platforms, data stores, metadata providers, behavioral models and deployment hooks. Active
    services and translators are not here: they are created for each placement or lookup.
    """

    def __init__(self) -> None:
        self._instances: Dict[str, Dict[str, Plugin]] = {group: {} for group in GROUPS}
        self._descriptions: Dict[str, Dict[str, Optional[PluginDescription]]] = {group: {} for group in GROUPS}

    def add(self, group: str, key: str, instance: Plugin, description: Optional[PluginDescription] = None) -> None:
        """Adds the object of a plugin. The record is None only for objects added outside the resolution, e.g., in
        tests."""
        if key in self._instances[group]:
            raise ConfigurationError(f"The plugin '{key}' ({group}) is already created.")
        self._instances[group][key] = instance
        self._descriptions[group][key] = description

    def of(self, group: str) -> Dict[str, Plugin]:
        """The objects of a group, by key. It is the registry's own mapping, not a copy."""
        return self._instances[group]

    def description(self, group: str, key: str) -> Optional[PluginDescription]:
        """The record an object was created from."""
        return self._descriptions[group].get(key)

    def all(self) -> List[Tuple[str, str, Plugin]]:
        """Every object: its group, its key, and the object."""
        return [(group, key, instance) for group, instances in self._instances.items()
                for key, instance in instances.items()]


def kept_by_key(report: PluginReport, group: str) -> Dict[str, Any]:
    """The records of the kept plugins of a group, by key."""
    return {description.key: description for description in kept(report, group)}


# Fields that a plugin must declare explicitly, with what to declare
_MANDATORY = {
    "version": "the version of the plugin's own code, not of the package that distributes it",
    "required_capabilities": "the capabilities the service requires from the infrastructure, an empty frozenset() if "
                             "it requires nothing",
}

DEFAULT_PLATFORM = PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST")

_log = logging.getLogger("system")


def resolve_plugins(platform: Optional[Union[str, PlatformSpecification]] = None) -> PluginReport:
    """The installed plugins, resolved for a platform. Nothing is constructed."""
    candidates = {group: _load(group) for group in GROUPS}

    # The platform is needed to filter the behavioral models, and a platform given by its provider alone is found
    # among the platforms
    platforms = [entry.description.specification for entry in _checked("cyst.platforms", candidates["cyst.platforms"])
                 if entry.outcome == PluginOutcome.KEPT]
    specification = platform_specification(platform, platforms) if platform else None

    entries = {group: _checked(group, candidates[group], specification) for group in GROUPS}
    report = PluginReport(specification, entries)

    for group_entries in entries.values():
        for entry in group_entries:
            if entry.outcome == PluginOutcome.REFUSED:
                _log.error(f"A plugin is refused: {entry.entry_point} ({entry.group}). {entry.reason}")
            elif entry.outcome == PluginOutcome.FILTERED:
                _log.debug(f"A plugin is not used: {entry.entry_point} ({entry.group}). {entry.reason}")

    return report


def refusals(report: PluginReport) -> Optional[PluginResolutionError]:
    """An error listing every refused plugin, or None if no plugin was refused."""
    refused = [entry for group_entries in report.entries.values() for entry in group_entries
               if entry.outcome == PluginOutcome.REFUSED]
    if not refused:
        return None
    lines = "\n".join(f"- {entry.entry_point} ({entry.group}): {entry.reason}" for entry in refused)
    return PluginResolutionError(f"The environment can't be created, some plugins are refused:\n{lines}", report)


def kept(report: PluginReport, group: str) -> List[Any]:
    """The records of the kept plugins of a group."""
    return [entry.description for entry in report.entries[group] if entry.outcome == PluginOutcome.KEPT]


def platform_specification(platform: Union[str, PlatformSpecification],
                           platforms: Iterable[PlatformSpecification]) -> PlatformSpecification:
    """The full specification of a platform, which may be given by its provider alone."""
    platforms = list(platforms)
    if isinstance(platform, str):
        matching = [p for p in (PlatformSpecification(PlatformType.SIMULATED_TIME, platform),
                                PlatformSpecification(PlatformType.REAL_TIME, platform)) if p in platforms]
        if len(matching) > 1:
            raise ConfigurationError(f"Platform {platform} exists both as a simulation and realtime environment. "
                                     f"Please, provide a full PlatformSpecification.")
        platform = matching[0] if matching else platform

    if platform not in platforms:
        raise ConfigurationError(f"Platform {platform} is not registered into the system. Cannot continue.")
    return platform


def _load(group: str) -> List[PluginEntry]:
    """The entry points of a group, loaded. An entry point that can't be loaded is refused."""
    loaded = []
    seen = set()
    for entry_point in entry_points(group=group):
        name = f"{entry_point.name} = {entry_point.value}"
        if name in seen:
            continue
        seen.add(name)
        try:
            loaded.append(PluginEntry(group, name, PluginOutcome.KEPT, entry_point.load()))
        except Exception as e:
            loaded.append(PluginEntry(group, name, PluginOutcome.REFUSED, None, _load_failure(group, e)))
    return loaded


def _load_failure(group: str, error: Exception) -> str:
    # A plugin written for a record without a mandatory field fails when its module constructs the record.
    record = GROUPS[group].record
    if isinstance(error, TypeError):
        for field, what in _MANDATORY.items():
            if f"'{field}'" in str(error) and field in record.__dataclass_fields__:
                return (f"Its {record.__name__} doesn't declare '{field}', which is mandatory from cyst 0.7.0 on. "
                        f"Declare it explicitly: {what}. ({error})")
    return f"It can't be loaded: {error!r}"


def _checked(group: str, candidates: List[PluginEntry],
             platform: Optional[PlatformSpecification] = None) -> List[PluginEntry]:
    """The loaded entry points of a group, checked: records, the platform, duplicates, and the group's own checks."""
    handler = GROUPS[group]

    entries: List[PluginEntry] = []
    for entry in candidates:
        if entry.outcome == PluginOutcome.KEPT:
            # The same record from two entry points is one plugin
            if any(other.description is entry.description for other in entries):
                continue
            reason = handler.invalid(entry.description)
            if reason:
                entry = PluginEntry(group, entry.entry_point, PluginOutcome.REFUSED, entry.description, reason)
        entries.append(entry)

    # Plugins for other platforms don't take part
    if platform:
        entries = [handler.for_platform(entry, platform) for entry in entries]

    # Two different records with the same key are both refused: the order of loading must not decide
    by_key: Dict[Any, List[int]] = {}
    for i, entry in enumerate(entries):
        if entry.outcome == PluginOutcome.KEPT:
            for key in handler.keys(entry.description):
                by_key.setdefault(key, []).append(i)
    clashes: Dict[int, List[int]] = {}
    for indices in by_key.values():
        if len(indices) > 1:
            for i in indices:
                clashes.setdefault(i, []).extend(j for j in indices if j != i and j not in clashes.get(i, []))
    for i, others in clashes.items():
        names = ", ".join(entries[j].entry_point for j in others)
        entries[i] = PluginEntry(group, entries[i].entry_point, PluginOutcome.REFUSED, entries[i].description,
                                 f"Its key '{entries[i].description.key}' is also registered by {names}.")

    return handler.checked_together(entries)
