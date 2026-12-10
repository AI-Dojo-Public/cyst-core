from typing import Type, Any, List, Optional

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.environment.configuration import GeneralConfiguration, ObjectType, ConfigurationObjectType
from cyst.api.environment.platform import Platform
from cyst.api.environment.errors import ConfigurationError

from cyst.platform.environment.configurator import Configurator

# ----------------------------------------------------------------------------------------------------------------------
class GeneralConfigurationImpl(GeneralConfiguration):

    def __init__(self, platform: Platform, env_general_configuration: GeneralConfiguration) -> None:
        self._configurator = Configurator(platform)
        self._env_general_configuration = env_general_configuration

    # ------------------------------------------------------------------------------------------------------------------
    # Proxy methods back to the environment
    def get_configuration(self) -> List[ConfigItem]:
        return self._env_general_configuration.get_configuration()

    def save_configuration(self, indent: Optional[int]) -> str:
        return self._env_general_configuration.save_configuration(indent)

    def load_configuration(self, config: str) -> List[ConfigItem]:
        return self._env_general_configuration.load_configuration(config)

    def get_configuration_by_ref(self, ref: str,
                                 configuration_type: Type[ConfigurationObjectType]) -> ConfigurationObjectType:
        return self._env_general_configuration.get_configuration_by_ref(ref, configuration_type)

    # ------------------------------------------------------------------------------------------------------------------
    # Local methods
    def get_object_by_id(self, id: str, object_type: Type[ObjectType]) -> ObjectType:
        return self._configurator.get_object_by_id(id, object_type)

    def get_object_id(self, obj: Any) -> str:
        id = getattr(obj, "id", None)
        if not isinstance(id, str) or not id:
            raise ValueError(f"The object of type {type(obj).__name__} does not have an ID.")
        return id

    def add_object(self, id: str, obj: Any) -> None:
        self._configurator.add_object(id, obj)

    def ensure_free(self, id: str) -> None:
        """Fails if an object of the run already has the ID: before the object is constructed."""
        if self._configurator.has_object(id):
            raise ConfigurationError(f"The ID '{id}' is already used in the run. IDs must be unique in a run.")

    def has_object(self, id: str) -> bool:
        return self._configurator.has_object(id)

    # Not fancying type removal, but it is unimportant here and only pollutes the code
    def configure(self, *configs) -> None:
        self._configurator.configure(*configs)

    @staticmethod
    def cast_from(o: GeneralConfiguration) -> 'GeneralConfigurationImpl':
        if isinstance(o, GeneralConfigurationImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the GeneralConfiguration interface")
