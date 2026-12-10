from abc import ABC, abstractmethod
from dataclasses import dataclass
from deprecated.sphinx import versionadded
from typing import Any, Callable, Dict, Optional

from cyst.api.environment.message import Message
from cyst.api.environment.plugins import Plugin, PluginDescription


@versionadded(version="0.7.0")
class Translator(Plugin, ABC):
    """
    A translator converts a message into an observation, e.g., the representation an agent's model expects. It works in
    one direction only: what an agent sends back is the service's own business.

    A service gets a translator by its type from the translator store (see
    :class:`cyst.api.environment.stores.TranslatorStore`) and calls it itself; the environment never translates
    anything on its own. Each lookup gives a new instance, which can keep a state across calls, e.g., a stack of frames.
    """

    @abstractmethod
    def translate(self, message: Message) -> Any:
        """
        Converts a message into an observation.

        :param message: The message to convert.
        :type message: Message

        :return: The observation. Its form is up to the translator.
        """


@versionadded(version="0.7.0")
@dataclass
class TranslatorDescription(PluginDescription):
    """
    A description of a translator. It is used to register a new translator into the system.

    :param name: The type of the translator, the one a service asks the translator store for. It has to be unique among
        other registered translators.
    :type name: str

    :param version: The version of the plugin's own code, not of the package that distributes it. It changes only
        when the plugin's code does. It is an opaque string: it is compared, never interpreted.
    :type version: str

    :param description: A short description of the translator's purpose and function.
    :type description: str

    :param creation_fn: A function that creates instances of the translator, given a configuration dictionary.
    :type creation_fn: Callable[[Optional[Dict[str, Any]]], Translator]
    """

    name: str
    version: str
    description: str
    creation_fn: Callable[[Optional[Dict[str, Any]]], Translator]

    @property
    @versionadded(version="0.7.0")
    def key(self) -> str:
        """
        The key of the plugin, unique within its plugin group: its name, i.e., the type of the translator. See
        :class:`cyst.api.environment.plugins.PluginDescription`.

        :return: The key.
        """
        return self.name


