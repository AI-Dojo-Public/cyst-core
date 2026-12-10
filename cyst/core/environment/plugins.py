import logging

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

from importlib.metadata import entry_points, EntryPoint
from typing import Any, Dict, Iterable, List, Optional, Tuple, Type, Union

from cyst.api.environment.metadata_provider import MetadataProviderDescription
from cyst.api.environment.platform import PlatformDescription
from cyst.api.environment.platform_specification import PlatformSpecification, PlatformType
from cyst.api.environment.plugins import PluginEntry, PluginOutcome, PluginReport, PluginResolutionError
from cyst.api.environment.stores import DataStoreDescription
from cyst.api.host.deployment import DeploymentHookDescription
from cyst.api.host.service import ActiveServiceDescription
from cyst.api.host.translator import TranslatorDescription
from cyst.api.logic.behavioral_model import BehavioralModelDescription
from cyst.api.logic.metadata import MetadataExtensionDescription

from cyst.core.logic.metadata import MetadataExtensionRegistry


# The plugin groups: the record each entry point must give, and the field that is its key, unique within the group
GROUPS: Dict[str, Tuple[Type, str]] = {
    "cyst.platforms": (PlatformDescription, "specification"),
    "cyst.data_stores": (DataStoreDescription, "backend"),
    "cyst.metadata_providers": (MetadataProviderDescription, "namespace"),
    "cyst.metadata_extensions": (MetadataExtensionDescription, "name"),
    "cyst.services": (ActiveServiceDescription, "name"),
    "cyst.models": (BehavioralModelDescription, "namespace"),
    "cyst.deployment_hooks": (DeploymentHookDescription, "name"),
    "cyst.translators": (TranslatorDescription, "name"),
}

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
            raise RuntimeError(f"Platform {platform} exists both as a simulation and realtime environment. Please, "
                               f"provide a full PlatformSpecification.")
        platform = matching[0] if matching else platform

    if platform not in platforms:
        raise RuntimeError(f"Platform {platform} is not registered into the system. Cannot continue.")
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
    record, _ = GROUPS[group]
    if isinstance(error, TypeError):
        for field, what in _MANDATORY.items():
            if f"'{field}'" in str(error) and field in record.__dataclass_fields__:
                return (f"Its {record.__name__} doesn't declare '{field}', which is mandatory from cyst 0.7.0 on. "
                        f"Declare it explicitly: {what}. ({error})")
    return f"It can't be loaded: {error!r}"


def _checked(group: str, candidates: List[PluginEntry],
             platform: Optional[PlatformSpecification] = None) -> List[PluginEntry]:
    """The loaded entry points of a group, checked: records, duplicates, and the platform for behavioral models."""
    record, key_field = GROUPS[group]

    entries: List[PluginEntry] = []
    for entry in candidates:
        if entry.outcome == PluginOutcome.KEPT:
            # The same record from two entry points is one plugin
            if any(other.description is entry.description for other in entries):
                continue
            reason = _invalid(record, entry.description)
            if reason:
                entry = PluginEntry(group, entry.entry_point, PluginOutcome.REFUSED, entry.description, reason)
        entries.append(entry)

    # Behavioral models for other platforms don't take part
    if group == "cyst.models" and platform:
        entries = [_for_platform(entry, platform) for entry in entries]

    # Two different records with the same key are both refused: the order of loading must not decide
    by_key: Dict[Any, List[int]] = {}
    for i, entry in enumerate(entries):
        if entry.outcome == PluginOutcome.KEPT:
            for key in _keys(entry.description, key_field):
                by_key.setdefault(key, []).append(i)
    clashes: Dict[int, List[int]] = {}
    for indices in by_key.values():
        if len(indices) > 1:
            for i in indices:
                clashes.setdefault(i, []).extend(j for j in indices if j != i and j not in clashes.get(i, []))
    for i, others in clashes.items():
        key = getattr(entries[i].description, key_field)
        names = ", ".join(entries[j].entry_point for j in others)
        entries[i] = PluginEntry(group, entries[i].entry_point, PluginOutcome.REFUSED, entries[i].description,
                                 f"Its {key_field} '{key}' is also registered by {names}.")

    if group == "cyst.metadata_extensions":
        entries = _checked_extensions(entries)

    return entries


def _keys(description: Any, key_field: str) -> List[Any]:
    # A behavioral model's namespace is unique for each platform: models for different platforms can share it
    key = getattr(description, key_field)
    if isinstance(description, BehavioralModelDescription):
        platforms = description.platform if isinstance(description.platform, list) else [description.platform]
        return [(key, p) for p in platforms]
    return [key]


def _invalid(record: Type, description: Any) -> str:
    """Why a loaded record is invalid, or an empty string."""
    if not isinstance(description, record):
        return f"It is a {type(description).__name__}, not a {record.__name__}."
    if not isinstance(description.version, str) or not description.version:
        return f"Its version must be a non-empty string, not {description.version!r}."
    if record is ActiveServiceDescription:
        capabilities = description.required_capabilities
        if not isinstance(capabilities, frozenset) or not all(isinstance(c, str) for c in capabilities):
            return f"Its required_capabilities must be a frozenset of strings, not {capabilities!r}."
    if record is DeploymentHookDescription:
        return _invalid_hook(description)
    return ""


def _invalid_hook(description: DeploymentHookDescription) -> str:
    # Capabilities and types are opaque strings: only their form as lists of strings is checked
    for field in ("service_types", "capabilities"):
        value = getattr(description, field)
        if isinstance(value, str) or not isinstance(value, (list, tuple)) or not all(isinstance(v, str) for v in value):
            return f"Its {field} must be a list of strings, not {value!r}."
    if description.own_settings is not None:
        if not isinstance(description.own_settings, dict):
            return f"Its own_settings must be a JSON Schema document or None, not {description.own_settings!r}."
        try:
            Draft202012Validator.check_schema(description.own_settings)
        except SchemaError as e:
            return f"Its own_settings is not a well-formed JSON Schema (2020-12): {e.message}"
    return ""


def _checked_extensions(entries: List[PluginEntry]) -> List[PluginEntry]:
    # Metadata extensions are checked as they would be registered
    registry = MetadataExtensionRegistry()
    result = []
    for entry in entries:
        if entry.outcome == PluginOutcome.KEPT:
            try:
                registry.register(entry.description)
            except (TypeError, ValueError) as e:
                entry = PluginEntry(entry.group, entry.entry_point, PluginOutcome.REFUSED, entry.description, str(e))
        result.append(entry)
    return result


def _for_platform(entry: PluginEntry, platform: PlatformSpecification) -> PluginEntry:
    if entry.outcome != PluginOutcome.KEPT:
        return entry
    platforms = entry.description.platform
    if not isinstance(platforms, list):
        platforms = [platforms]
    if platform in platforms:
        return entry
    return PluginEntry(entry.group, entry.entry_point, PluginOutcome.FILTERED, entry.description,
                       f"It is for {', '.join(str(p) for p in platforms)}, not for {platform}.")
