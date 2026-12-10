"""
The environment's general configuration: the processed configuration items and the objects created from them.
"""
import jsonpickle

from typing import Any, List, Optional, Tuple, Type

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.configuration.host.deployment import DeploymentHookRunConfig
from cyst.api.configuration.host.service import ActiveServiceConfig
from cyst.api.environment.configuration import GeneralConfiguration, ObjectType, ConfigurationObjectType
from cyst.api.environment.environment import Environment

from cyst.core.environment.configuration.configurator import Configurator


class GeneralConfigurationImpl(GeneralConfiguration):

    def __init__(self, env: Environment) -> None:
        self._configurator = Configurator(env)
        self._env = env

    def preprocess(self, parameters: dict[str, Any], *config) -> None:
        self._configurator.preprocess(parameters, *config)

    def configure(self) -> None:
        self._configurator.configure()

    def deployment_run_config(self) -> DeploymentHookRunConfig:
        return self._configurator.deployment_run_config()

    def configured_services(self) -> List[Tuple[ActiveServiceConfig, str]]:
        return self._configurator.configured_services()

    def get_configuration(self) -> List[ConfigItem]:
        return self._configurator.get_configuration()

    def save_configuration(self, indent: Optional[int]) -> str:
        return jsonpickle.encode(self._configurator.get_configuration(), make_refs=False, indent=indent)

    def load_configuration(self, config: str) -> List[ConfigItem]:
        return jsonpickle.decode(config)

    def get_configuration_by_ref(self, ref: str,
                                 configuration_type: Type[ConfigurationObjectType]) -> ConfigurationObjectType:
        item = self._configurator.get_configuration_by_ref(ref)
        if not isinstance(item, configuration_type):
            raise TypeError(f"The configuration item with the ref '{ref}' is a {type(item).__name__}, not a "
                            f"{configuration_type.__name__}.")
        return item

    def get_object_by_id(self, id: str, object_type: Type[ObjectType]) -> ObjectType:
        if self._env.platform:
            return self._env.platform.configuration.general.get_object_by_id(id, object_type)

    def get_object_id(self, obj: Any) -> str:
        if not self._env.platform:
            raise RuntimeError("Objects have IDs only after the platform is created.")
        return self._env.platform.configuration.general.get_object_id(obj)

    @staticmethod
    def cast_from(o: GeneralConfiguration) -> 'GeneralConfigurationImpl':
        if isinstance(o, GeneralConfigurationImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the GeneralConfiguration interface")
