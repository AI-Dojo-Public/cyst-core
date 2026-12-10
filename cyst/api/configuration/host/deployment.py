from dataclasses import dataclass, field
from deprecated.sphinx import versionadded
from typing import Any, Dict, List, Optional, Union
from uuid import uuid4

from serde import serialize, coerce

from cyst.api.configuration.configuration import ConfigItem


@versionadded(version="0.7.0")
@serialize(type_check=coerce)
@dataclass
class DeploymentHookConfiguration(ConfigItem):
    """ A deployment hook to use, with its settings.

    A configured active service names its hook through it (see
    :class:`cyst.api.configuration.host.service.ActiveServiceConfig`): inline, or by its ref, so that several services
    can share it. For services created during the run, the run's settings for each hook are given in
    :class:`DeploymentHookRunConfig`.

    :param hook_name: The name of the hook (see :class:`cyst.api.host.deployment.DeploymentHookDescription`).
    :type hook_name: str

    :param settings: The settings passed to the hook's deploy() as they are, e.g., an image reference, resource limits
        or cluster access. None if there are none.
    :type settings: Optional[Dict[str, Any]]

    :param service_types: For services created during the run: the types of services these settings apply to, as
        exact names or patterns where `*` matches any number of characters and `?` exactly one. None means all
        types the hook covers. Unused for a configured service.
    :type service_types: Optional[List[str]]
    """
    hook_name: str
    settings: Optional[Dict[str, Any]] = None
    service_types: Optional[List[str]] = None
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__deployment_hook"
    id: str = ""


@versionadded(version="0.7.0")
@serialize(type_check=coerce)
@dataclass
class DeploymentHookRunConfig(ConfigItem):
    """ How deployment hooks are selected for the services created during the run. At most one can be configured.

    A service created during the run gets the most specific hook among those that cover its type and provide every
    capability it requires: an exact type is more specific than a pattern, a pattern with more literal characters
    is more specific, and with equally many, one with fewer wildcards. Hooks equally specific are narrowed by the
    capability preference. If more than one remains, the service can't be deployed.

    :param configurations: The settings for the hooks, each a DeploymentHookConfiguration or its ref. A service gets
        the settings of the entry that names its hook and covers its type, or None if no entry does. Two entries
        covering the service are an error. The entries never decide which hook is selected.
    :type configurations: List[Union[str, DeploymentHookConfiguration]]

    :param capability_preference: Capabilities, the most preferred first, that decide between equally specific
        hooks: for each, the hooks providing it are kept, if there are any.
    :type capability_preference: List[str]

    :param disabled_hooks: The names of hooks not to select for services created during the run. A configured
        service that names a disabled hook can't be deployed.
    :type disabled_hooks: List[str]
    """
    configurations: List[Union[str, DeploymentHookConfiguration]] = field(default_factory=list)
    capability_preference: List[str] = field(default_factory=list)
    disabled_hooks: List[str] = field(default_factory=list)
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__deployment_run"
    id: str = ""
