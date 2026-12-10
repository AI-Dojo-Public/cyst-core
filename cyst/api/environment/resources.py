from abc import ABC, abstractmethod
from deprecated.sphinx import versionadded

from cyst.api.environment.external import ExternalResources
from cyst.api.environment.stores import ActionStore, ExploitStore, TranslatorStore
from cyst.api.environment.clock import Clock


class EnvironmentResources(ABC):
    """
    This interface provides access to resources that can be used by services within the simulation.
    """

    @property
    @abstractmethod
    def action_store(self) -> ActionStore:
        """
        Through action store, services access actions that are available to them in the simulation.

        :rtype: ActionStore
        """

    @property
    @abstractmethod
    def exploit_store(self) -> ExploitStore:
        """
        Through exploit store, services access exploits that can be tied to actions.

        :rtype: ExploitStore
        """

    @property
    @abstractmethod
    def clock(self) -> Clock:
        """
        Clock provides a mean to track simulation and hybrid time.

        :rtype: Clock
        """

    @property
    @abstractmethod
    def external(self) -> ExternalResources:
        """
        External resources enable to interface simulation with data and services outside.

        :rtype: ExternalResources
        """

    @property
    @versionadded(version="0.7.0")
    @abstractmethod
    def translator_store(self) -> TranslatorStore:
        """
        Through translator store, services get the translators that are registered into the system.

        :return: The translator store.
        """
