from copy import deepcopy
from typing import Any, Dict, List, Mapping, Optional, Set, Type, Union

from cyst.api.configuration.logic.metadata import MetadataExtensionConfig
from cyst.api.environment.message import Message, MessageType
from cyst.api.environment.platform_interface import PlatformMetadata
from cyst.api.logic.metadata import Depth, ExtensionInfo, FlowMetadata, Inheritance, Metadata, Protection, \
    MetadataExtensionDescription, T, Visibility


# ----------------------------------------------------------------------------------------------------------------------
# Built-in extensions, registered through the `cyst.metadata_extensions` entry points in pyproject.toml
# ----------------------------------------------------------------------------------------------------------------------
flow_metadata_description = MetadataExtensionDescription(
    name="cyst:flow",
    version="1.0.0",
    description="Network-level observations of a message: addresses, destination service and flows.",
    schema=FlowMetadata,
    enabled_by_default=True,
    # It names the destination service
    depth=Depth.TRANSPORT
)

protection_metadata_description = MetadataExtensionDescription(
    name="cyst:protection",
    version="1.0.0",
    description="That a message travels in a protected session, e.g., SSH or a VPN, set by the platform.",
    schema=Protection,
    enabled_by_default=True,
    # Seen on the wire, as a TLS handshake is, without reading what it protects
    depth=Depth.TRANSPORT
)


# ----------------------------------------------------------------------------------------------------------------------
class MetadataExtensionRegistry:
    """
    Registered metadata extensions and whether they are enabled in the current run. It decides which extensions
    metadata carry and what child messages inherit. It is internal to the core.

    Whether an extension is enabled is decided by three layers, the first that has a say wins: the environment
    variable (it can only enable), the run's configuration, and the default from the extension's description.
    """
    def __init__(self) -> None:
        self._descriptions: Dict[str, MetadataExtensionDescription] = {}
        self._by_schema: Dict[Type, MetadataExtensionDescription] = {}
        self._defaults: Dict[str, bool] = {}
        self._configured: Dict[str, bool] = {}
        self._enabled_by_environment: Set[str] = set()

    def register(self, description: MetadataExtensionDescription, enabled: Optional[bool] = None) -> None:
        """
        Registers an extension. `enabled`, if given, replaces the description's `enabled_by_default`.
        """
        if description.name in self._descriptions:
            raise ValueError(f"Metadata extension '{description.name}' is already registered.")

        if not isinstance(description.schema, type):
            raise TypeError(f"Schema of the metadata extension '{description.name}' is not a type.")

        if description.schema in self._by_schema:
            raise ValueError(f"Metadata extensions '{description.name}' and '{self._by_schema[description.schema].name}' "
                             f"share the schema {description.schema.__name__}. Schemas must be unique.")

        if Inheritance.COMPUTE in description.inheritance.values() and not description.inherit:
            raise ValueError(f"Metadata extension '{description.name}' inherits by computation, but does not provide "
                             f"an inherit function.")

        self._descriptions[description.name] = description
        self._by_schema[description.schema] = description
        self._defaults[description.name] = description.enabled_by_default if enabled is None else enabled

    def configure(self, extensions: List[MetadataExtensionConfig]) -> None:
        """
        Applies a run's configuration. Enabling an extension that is not registered fails, disabling one is ignored.
        Nothing is applied if anything fails.
        """
        missing = [cfg.extension for cfg in extensions if cfg.enabled and cfg.extension not in self._descriptions]
        if missing:
            raise ValueError(f"Configuration enables metadata extensions that are not installed: {', '.join(missing)}.")

        for cfg in extensions:
            if cfg.extension in self._descriptions:
                self._configured[cfg.extension] = cfg.enabled

    def enable_from_environment(self, extensions: List[str]) -> None:
        """
        Enables extensions regardless of the configuration and the defaults. All of them must be registered.
        """
        missing = [name for name in extensions if name not in self._descriptions]
        if missing:
            raise ValueError(f"Environment variable enables metadata extensions that are not installed: "
                             f"{', '.join(missing)}.")

        self._enabled_by_environment.update(extensions)

    def _is_enabled(self, name: str) -> bool:
        if name in self._enabled_by_environment:
            return True
        if name in self._configured:
            return self._configured[name]
        return self._defaults[name]

    def description(self, extension: Union[str, Type]) -> Optional[MetadataExtensionDescription]:
        if isinstance(extension, str):
            return self._descriptions.get(extension)
        return self._by_schema.get(extension)

    def enabled_description(self, extension: Union[str, Type]) -> Optional[MetadataExtensionDescription]:
        description = self.description(extension)
        if description and self._is_enabled(description.name):
            return description
        return None

    def any_enabled(self, extensions: List[str]) -> bool:
        return any(self.enabled_description(name) for name in extensions)

    def enabled_extensions(self) -> List[ExtensionInfo]:
        return [ExtensionInfo(name, description.visibility, description.depth)
                for name, description in self._descriptions.items() if self._is_enabled(name)]

    def create(self, parent: Optional[Message] = None, message_type: Optional[MessageType] = None) -> 'MetadataImpl':
        metadata = MetadataImpl(self)

        if parent is None:
            return metadata

        if message_type is None:
            raise ValueError("Creating metadata with a parent requires the message type of the new message. It selects "
                             "the inheritance rule.")

        parent_metadata = PlatformMetadata.cast_from(parent.metadata)
        for name, value in parent_metadata.values().items():
            description = self.enabled_description(name)
            if not description:
                continue

            inheritance = description.inheritance.get(message_type, Inheritance.NONE)
            if inheritance == Inheritance.COPY:
                metadata.set_any(name, value)    # set_any stores a copy
            elif inheritance == Inheritance.COMPUTE:
                metadata.set_any(name, description.inherit(value, message_type))

        return metadata


# ----------------------------------------------------------------------------------------------------------------------
class MetadataImpl(PlatformMetadata):

    def __init__(self, registry: MetadataExtensionRegistry) -> None:
        self._registry = registry
        self._values: Dict[str, Any] = {}
        self._sealed = False

    def extensions(self) -> List[ExtensionInfo]:
        return self._registry.enabled_extensions()

    def has(self, extension: Union[str, Type[T]]) -> bool:
        return self._registry.enabled_description(extension) is not None

    def name_of(self, extension: Union[str, Type[T]]) -> Optional[str]:
        description = self._registry.enabled_description(extension)
        return description.name if description else None

    def depth_of(self, extension: Union[str, Type[T]]) -> Optional[Depth]:
        description = self._registry.enabled_description(extension)
        return description.depth if description and description.visibility == Visibility.OBSERVABLE else None

    def get(self, extension: Union[str, Type[T]]) -> Optional[T]:
        description = self._registry.enabled_description(extension)
        if not description or description.visibility == Visibility.HIDDEN:
            return None
        return self._values.get(description.name)

    def set(self, extension: Union[str, Type[T]], value: Optional[T]) -> None:
        if self._sealed:
            raise RuntimeError(f"The metadata of a sent message are sealed; the extension '{extension}' can't be set. "
                               f"Traffic processors set observable values through their TrafficControl.")
        # Visibility restricts reading only.
        self.set_any(extension, value)

    def seal(self) -> None:
        self._sealed = True

    def set_observable(self, extension: Union[str, Type[T]], value: Optional[T]) -> None:
        description = self._registry.enabled_description(extension)
        if not description:
            return
        if description.visibility == Visibility.HIDDEN:
            raise RuntimeError(f"The metadata extension '{description.name}' is hidden; components on the path of a "
                               f"message can set only observable ones.")
        if description.name.startswith("cyst:"):
            raise RuntimeError(f"The metadata extension '{description.name}' is kept by the platform; components on "
                               f"the path of a message can't set it.")
        self.set_any(description.name, value)

    def get_any(self, extension: Union[str, Type[T]]) -> Optional[T]:
        description = self._registry.enabled_description(extension)
        if not description:
            return None
        return self._values.get(description.name)

    def set_any(self, extension: Union[str, Type[T]], value: Optional[T]) -> None:
        description = self._registry.enabled_description(extension)
        if not description:
            return

        if value is None:
            self._values.pop(description.name, None)
            return

        if not isinstance(value, description.schema):
            raise TypeError(f"Value of the metadata extension '{description.name}' must be of type "
                            f"{description.schema.__name__}, not {type(value).__name__}.")

        # A copy, so that a writer reusing its object (e.g., one label for several actions) doesn't change values
        # already set. Reads are by reference, for cost.
        self._values[description.name] = deepcopy(value)

    def values(self) -> Mapping[str, Any]:
        return dict(self._values)

    def __deepcopy__(self, memodict):
        # Messages are deep-copied, e.g., when stored. The values are copied, the registry is shared.
        result = MetadataImpl(self._registry)
        memodict[id(self)] = result
        result._values = deepcopy(self._values, memodict)
        result._sealed = self._sealed
        return result

    def __str__(self) -> str:
        # Messages end up in logs, so hidden values must stay out of the string form.
        observable = {name: value for name, value in self._values.items() if self.get(name) is not None}
        return f"Metadata: {observable}"


# ----------------------------------------------------------------------------------------------------------------------
class ProviderMetadata(Metadata):
    """
    The view of a message's metadata a metadata provider gets: agent-level reading, setting restricted to the
    extensions the provider declared, and merging with values that are already set.
    """
    def __init__(self, metadata: PlatformMetadata, registry: MetadataExtensionRegistry, provider_namespace: str,
                 provides: List[str]) -> None:
        self._metadata = metadata
        self._registry = registry
        self._provider_namespace = provider_namespace
        self._provides = set(provides)

    def extensions(self) -> List[ExtensionInfo]:
        return self._metadata.extensions()

    def has(self, extension: Union[str, Type[T]]) -> bool:
        return self._metadata.has(extension)

    def get(self, extension: Union[str, Type[T]]) -> Optional[T]:
        return self._metadata.get(extension)

    def set(self, extension: Union[str, Type[T]], value: Optional[T]) -> None:
        description = self._registry.description(extension)
        if not description:
            return

        if description.name not in self._provides:
            raise ValueError(f"Metadata provider of namespace '{self._provider_namespace}' sets the extension "
                             f"'{description.name}', which it does not declare in `provides`.")

        if value is not None and description.merge:
            existing = self._metadata.get_any(description.name)
            if existing is not None:
                value = description.merge(existing, value)

        self._metadata.set_any(description.name, value)
