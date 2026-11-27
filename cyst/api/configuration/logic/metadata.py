from dataclasses import dataclass, field
from typing import List
from uuid import uuid4
from serde import serialize, coerce

from cyst.api.configuration.configuration import ConfigItem


@serialize(type_check=coerce)
@dataclass
class MetadataExtensionConfig(ConfigItem):
    """ Configuration of one metadata extension for a run.

    :param extension: The name of the extension, as given in its
        :class:`cyst.api.logic.metadata.MetadataExtensionDescription`.
    :type extension: str

    :param enabled: Whether the extension is enabled in the run. Enabling an extension that is not installed is an
        error. Disabling one is ignored, so that a scenario can switch off an optional extension without requiring it.
    :type enabled: bool
    """
    extension: str
    enabled: bool = True
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__metadata_extension"
    id: str = ""


@serialize(type_check=coerce)
@dataclass
class MetadataConfig(ConfigItem):
    """ Configuration of the metadata extensions enabled in a run.

    Extensions not mentioned keep their default, which is set by their description: the built-in extensions are
    enabled, plugin extensions are not. The environment variable `CYST_METADATA_EXTENSIONS`, a comma-separated list of
    extension names, enables extensions regardless of this configuration.

    Example:

    .. code-block:: python

        MetadataConfig(extensions=[
            MetadataExtensionConfig(extension="fr:truth"),
            MetadataExtensionConfig(extension="cyst:flow", enabled=False)
        ])

    :param extensions: Per-extension configurations.
    :type extensions: List[MetadataExtensionConfig]
    """
    extensions: List[MetadataExtensionConfig]
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__metadata"
    id: str = ""
