from abc import ABC, abstractmethod
from deprecated.sphinx import versionadded

from cyst.api.environment.configuration import RuntimeConfiguration
from cyst.api.environment.plugins import PluginReport
from cyst.api.environment.stats import Statistics
from cyst.api.environment.stores import ServiceStore, DataStore, Tracking


class EnvironmentInfrastructure(ABC):
    """
    This interface provides access to environment resources that are aimed at behavioral models and to applications
    utilizing CYST.
    """

    @property
    @abstractmethod
    def statistics(self) -> Statistics:
        """
        Statistics track basic information about the simulation runs.

        :rtype: Statistics
        """

    @property
    @abstractmethod
    def data_store(self) -> DataStore:
        """
        Data store provides access to storing run-related data for later analysis.

        :rtype: DataStore
        """

    @property
    @abstractmethod
    def tracking(self) -> Tracking:
        """
        Tracking provides recording of what is happening in the simulated world, and reading it back.

        :return: The tracking interface.
        """

    @property
    @abstractmethod
    def service_store(self) -> ServiceStore:
        """
        Provides access to creation and querying of active services.

        :rtype: ServiceStore
        """

    @property
    @abstractmethod
    def runtime_configuration(self) -> RuntimeConfiguration:
        """
        Provides access to parameters that were set either through a command line or through environmental variables.

        :rtype: RuntimeConfiguration
        """

    @versionadded(version="0.7.0")
    @property
    @abstractmethod
    def plugins(self) -> PluginReport:
        """
        The plugins the environment was created with: what was kept, filtered out by platform, or refused.

        :return: The report of the resolution of plugins.
        """
