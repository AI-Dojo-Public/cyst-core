from abc import ABC, abstractmethod
from dataclasses import dataclass
from deprecated.sphinx import versionadded, versionchanged
from enum import Enum
from typing import Callable, List, Tuple, Union

from cyst.api.environment.infrastructure import EnvironmentInfrastructure
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.environment.configuration import EnvironmentConfiguration
from cyst.api.environment.platform_specification import PlatformSpecification, PlatformType
from cyst.api.environment.message import ModelRequest, Request, Response
from cyst.api.logic.action import Action
from cyst.api.logic.composite_action import CompositeActionManager
from cyst.api.network.node import Node
from cyst.api.utils.duration import Duration
from cyst.api.environment.plugins import Plugin, PluginDescription


class BehavioralModel(Plugin, ABC):

    @versionchanged(version="0.7.0", reason="Gets a ModelRequest.")
    @abstractmethod
    async def action_flow(self, message: ModelRequest) -> Tuple[Duration, Response]:
        """
        Evaluates a composite action, as its flow of component actions.

        :param message: The request, as the model sees it.
        :type message: ModelRequest

        :return: How long the flow took, and the response.
        """

    @versionchanged(version="0.7.0", reason="Gets a ModelRequest.")
    @abstractmethod
    async def action_effect(self, message: ModelRequest, node: Node) -> Tuple[Duration, Response]:
        """
        Evaluates the effect of a direct action at the request's destination.

        :param message: The request, as the model sees it.
        :type message: ModelRequest

        :param node: The node the request arrived at.
        :type node: Node

        :return: How long the effect took, and the response.
        """

    @versionchanged(version="0.7.0", reason="Asynchronous. Gets a ModelRequest for a request.")
    @abstractmethod
    async def action_components(self, message: Union[ModelRequest, Response]) -> List[Action]:
        """
        The component actions of a direct action, from which the message's metadata are derived.

        :param message: The message carrying the action.
        :type message: Union[ModelRequest, Response]

        :return: The component actions, possibly none.
        """


@versionchanged(version="0.6.0", reason="Added platform specification")
@versionchanged(version="0.7.0", reason="Mandatory version.")
@dataclass
class BehavioralModelDescription(PluginDescription):
    """
    TODO: Add text

    :param namespace: A namespace in which all interpreted actions belong to. An arbitrary namespace nesting is
        supported through the dot notation (e.g., "a.b.c" namespaces and actions of the form "a.b.c.action_n").
    :type namespace: str

    :param version: The version of the plugin's own code, not of the package that distributes it. It changes only
        when the plugin's code does. It is an opaque string: it is compared, never interpreted.
    :type version: str

    :param description: A textual description of the behavioral model. It should introduce the model, so that the
        users can decide whether to use it or not.
    :type description: str

    :param creation_fn: A factory function that can create the behavioral model.
    :type creation_fn: Callable[[EnvironmentConfiguration, EnvironmentResources, EnvironmentMessaging, EnvironmentInfrastructure, CompositeActionManager], BehavioralModel]

    :param platform: A platform or platforms for which this behavioral model is constructed. Different modules can
        support one namespace for different platforms.
    :type platform: Union[PlatformSpecification, List[PlatformSpecification]]

    """
    namespace: str
    version: str
    description: str
    creation_fn: Callable[[EnvironmentConfiguration, EnvironmentResources, EnvironmentMessaging, EnvironmentInfrastructure, CompositeActionManager], BehavioralModel]
    platform: Union[PlatformSpecification, List[PlatformSpecification]] = PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST")

    @property
    @versionadded(version="0.7.0")
    def key(self) -> str:
        """
        The key of the plugin, unique within its plugin group: its namespace. Models for different platforms can
        share it. See :class:`cyst.api.environment.plugins.PluginDescription`.

        :return: The key.
        """
        return self.namespace


