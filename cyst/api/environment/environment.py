from abc import ABC, abstractmethod
from deprecated.sphinx import versionadded, versionchanged
from enum import Enum, auto
from typing import Optional, Union, Dict, Any

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.environment.configuration import EnvironmentConfiguration
from cyst.api.environment.control import EnvironmentControl
from cyst.api.environment.infrastructure import EnvironmentInfrastructure
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.environment.platform import PlatformSpecification, Platform
from cyst.api.environment.platform_interface import PlatformInterface
from cyst.api.environment.plugins import EnvironmentPlugins


class Environment(ABC):
    """
    The Environment provides a highest-level interface to controlling the simulation. It consists of a number of
    lower-level interfaces that provide a specific functionality.
    """
    @property
    @abstractmethod
    def configuration(self) -> EnvironmentConfiguration:
        """
        This interface is a collection of configuration interfaces for the environment, that are split according to
        their general functionality.

        :rtype: EnvironmentConfiguration
        """

    @property
    @abstractmethod
    def control(self) -> EnvironmentControl:
        """
        This interface provides mechanisms to control the execution of actions within the simulation environment.

        :rtype: EnvironmentControl
        """

    @property
    @abstractmethod
    def messaging(self) -> EnvironmentMessaging:
        """
        This interface enables creating and sending of messages within simulation.

        :rtype: EnvironmentMessaging
        """

    @property
    @abstractmethod
    def resources(self) -> EnvironmentResources:
        """
        This interface gives access to resources, such as actions or exploits.

        :rtype: EnvironmentResources
        """

    @property
    @abstractmethod
    def platform_interface(self) -> PlatformInterface:
        """
        This interface provides means for execution platforms to execute actions and to notify the results of actions.

        :rtype: PlatformInterface
        """

    @property
    @abstractmethod
    def infrastructure(self) -> EnvironmentInfrastructure:
        """
        This interface provides access to environment resources that are aimed at behavioral models and to applications
        utilizing CYST.

        :rtype: EnvironmentInfrastructure
        """

    @versionadded(version="0.7.0")
    @property
    @abstractmethod
    def plugins(self) -> EnvironmentPlugins:
        """
        This interface tells which plugins the environment uses, and whether what they depend on is ready.

        :return: The plugins interface.
        """

    @property
    @abstractmethod
    def platform(self) -> Platform:
        """
        Returns the underlying execution platform, which is CYST running on.

        :rtype: Platform
        """

    @versionchanged(version="0.7.0", reason="The given configuration items are not modified. Invalid configuration "
                                            "raises ConfigurationError. It can be called only once.")
    @abstractmethod
    def configure(self, *config_item: ConfigItem, parameters: Dict[str, Any] | None = None) -> 'Environment':
        """
        Configures the environment, according to provided configuration items. The items are not modified: the
        environment processes a copy of them (parameters, names, IDs), which get_configuration() of the general
        configuration returns. It can be called only once, so a configuration is given at once; every later change in
        the environment setup is done through the
        :class:`cyst.api.environment.configuration.EnvironmentConfiguration` interface. A second call raises, also
        after a call that failed: that one may have created a part of the configuration already.

        :param config_item: One or more configuration items. The number of items can be arbitrary and it is not
            order-dependent.
        :type config_item: ConfigItem

        :param parameters: Name-value mapping for configuration that supports parametrization. If none is provided,
            despite parameterizable configuration, default values are used.
        :type parameters: Dict[str, Any] | None

        :return: The configured environment. Used this way for the shorthand form:

        .. code-block:: python

            e = Environment.create().configure(*config, parameters)

        :raises ConfigurationError: If the configuration is invalid, e.g., an ID is used twice, or an item refers to one
            that doesn't exist (see :class:`cyst.api.environment.errors.ConfigurationError`).
        :raises DeploymentHookError: If a deployment hook can't prepare the infrastructure of a configured service.
        :raises RuntimeError: If the environment was configured already.
        """

    @versionchanged(version="0.7.0", reason="What can't be created from its input raises ConfigurationError.")
    @classmethod
    def create(cls, platform: Optional[Union[str, PlatformSpecification]] = None, run_id: str = "") -> 'Environment':
        """
        Creates a new instance of the environment. A program using CYST can use multiple environments, however, each
        simulation run happens only in the context of one environment.

        :param platform: A specification of a platform to use as a backend for CYST run. By default, a CYST simulation
            using a simulated time is used.
        :type platform: Optional[Union[str, PlatformSpecification]

        :param run_id: The unique id of the current run. If a non-unique id is selected, it may produce unwanted
            results when saving the data to a data store. A non-empty value takes precedence over the run ID given on
            the command line or in the CYST_RUN_ID environment variable. Without any, an ID is generated.
        :type run_id: str

        :return: An environment instance.

        :raises ConfigurationError: If the environment can't be created from what it is given: a plugin is refused
            (:class:`cyst.api.environment.plugins.PluginResolutionError`), the platform or the data store backend is
            not installed, or a runtime setting is invalid.
        """
        import cyst.core.environment.environment
        return cyst.core.environment.environment.create_environment(platform, run_id)
