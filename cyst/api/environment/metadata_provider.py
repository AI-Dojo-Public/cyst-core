from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from deprecated.sphinx import versionadded, versionchanged
from typing import Callable, List

from cyst.api.environment.configuration import ActionConfiguration
from cyst.api.environment.stores import ActionStore
from cyst.api.environment.message import Message
from cyst.api.logic.action import Action
from cyst.api.logic.metadata import Metadata
from cyst.api.environment.plugins import Plugin, PluginDescription


class MetadataProvider(Plugin, ABC):
    """
    Metadata providers supply messages with observables that an action of their namespace would produce in real life,
    such as flow information. Conclusions drawn from observing traffic, such as IDS alerts, are not metadata (see
    :class:`cyst.api.logic.metadata.Metadata`).
    """
    @versionchanged(version="0.7.0", reason="Asynchronous.")
    @abstractmethod
    async def set_metadata(self, action: Action, message: Message, metadata: Metadata) -> None:
        """
        Sets the values of metadata extensions that correspond to the given message. Metadata are collected for a
        whole message at the time of sending. Several providers can act on one message, and each of them writes into
        the same metadata.

        It is awaited before the message departs, so it can await, e.g., a lookup in an external database through
        :class:`cyst.api.environment.external.ExternalResources`. An operation with a duration delays the departure by
        it; without one, the message departs at the time it was sent.

        The provider gets the metadata with the same access as agents: hidden values can be set but not read. It can
        set only the extensions declared in its description's `provides`; setting another one raises ValueError. If the
        extension already has a value, the extension's merge function combines it with the new one.

        :param action: The action for which the metadata should be provided. Given that a message can carry multiple
            actions, a metadata provider must adhere to this parameter and not try to extract it from the message
            itself.
        :type action: Action

        :param message: An instance of the message. The message should be used to provide additional information
            necessary to supply correct metadata, such as message type, message status, etc.
        :type message: Message

        :param metadata: The metadata of the message to set the values in.
        :type metadata: Metadata
        """


@versionchanged(version="0.7.0", reason="Mandatory version.")
@dataclass
class MetadataProviderDescription(PluginDescription):
    """ A description of a metadata provider which should be registered into the system.

    :param namespace: A namespace of actions that this provider works with.
    :type namespace: str

    :param version: The version of the plugin's own code, not of the package that distributes it. It changes only
        when the plugin's code does. It is an opaque string: it is compared, never interpreted.
    :type version: str

    :param description: A short description of the provider.
    :type description: str

    :param creation_fn: A factory function that creates instances of the metadata provider.
    :type creation_fn: Callable[[], MetadataProvider]

    :param provides: Names of the metadata extensions the provider sets. The provider is called only if at least one
        of them is enabled in the run, and setting any other extension fails. When a provider sets an extension that
        already has a value, e.g., from another provider, the extension's merge function combines the two.
    :type provides: List[str]
    """
    namespace: str
    version: str
    description: str
    creation_fn: Callable[[], MetadataProvider]
    provides: List[str] = field(default_factory=list)

    @property
    @versionadded(version="0.7.0")
    def key(self) -> str:
        """
        The key of the plugin, unique within its plugin group: its namespace. See
        :class:`cyst.api.environment.plugins.PluginDescription`.

        :return: The key.
        """
        return self.namespace


