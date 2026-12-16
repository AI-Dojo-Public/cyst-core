from abc import ABC, abstractmethod
from dataclasses import dataclass
from deprecated.sphinx import versionchanged, versionadded
from typing import List, Optional, Tuple, Union, Dict, Any, Callable

from cyst.api.environment.data_model import ActionModel
from cyst.api.environment.message import Message, Signal
from cyst.api.environment.stats import Statistics
from cyst.api.host.service import ActiveService, ActiveServiceDescription
from cyst.api.host.translator import Translator
from cyst.api.logic.access import AccessLevel
from cyst.api.logic.action import Action, ActionDescription
from cyst.api.logic.exploit import Exploit, ExploitCategory
from cyst.api.network.node import Node
from cyst.api.environment.plugins import Plugin, PluginDescription


class ActionStore(ABC):
    """
    Action store provides access to actions that are available to services.
    """

    @abstractmethod
    def get(self, id: str = "") -> Optional[Action]:
        """
        Returns an action with given ID. This function makes a copy of the object, which is present in the store. This
        is a preferred variant, because any parameters set on that action would propagate to the store.

        :param id: A unique ID of the action.
        :type id: str

        :return: An action, if there is one with such ID and for such execution environment.
        """

    @abstractmethod
    def get_ref(self, id: str = "") -> Optional[Action]:
        """
        Return an action with give ID. This function returns a reference to the object stored in the store and any
        parameter alterations will propagate to all subsequent queries for this action.

        :param id: A unique ID of the action.
        :type id: str

        :return: An action, if there is one with such ID and for such execution environment.
        """

    @abstractmethod
    def get_prefixed(self, prefix: str = "") -> List[Action]:
        """
        Gets a list of actions, whose ID starts with a given string. This is usually done to get access to the entire
        namespace of a particular behavioral model.

        The list will contain copies of actions present in the store. Getting multiple references in one call is not
        supported.

        :param prefix: The prefix all actions IDs must share.
        :type prefix: str

        :return: A list of actions with the same prefix.
        """

    @abstractmethod
    def add(self, action: ActionDescription) -> None:
        """
        Adds a new action to the store. This function should be used in two cases:

        * Adding new action for a behavioral model. Such action must have a processing function mapped to the
          action ID.

        * Adding new action for intra-agent communication. There is no requirement on the action form, however
          an exception will be thrown, if this action is directed to a passive service, as the system will have
          no idea how to process it.

        :param action: A description of the action to add.
        :type action: ActionDescription

        :return: None
        """


class ExploitStore(ABC):
    """
    Exploit store provides access to exploits that can be used together with actions. Unlike the action store,
    runtime definition of exploits by services is not permitted. This must be done through the
    :class:`cyst.api.environment.configuration.ExploitConfiguration` interface.
    """

    @abstractmethod
    def get_exploit(self, id: str = "", service: str = "", category: ExploitCategory = ExploitCategory.NONE) -> Optional[List[Exploit]]:
        """
        Gets an exploit, which satisfy all the parameters.

        :param id: An explicit ID of an exploit.
        :type id: str

        :param service: An ID of a service the exploit can be used at.
        :type service: str

        :param category: A category that the exploit should have. If the ExploitCategory.NONE is set, then the category
            is not considered when retrieving the exploits.
        :type category: ExploitCategory

        :return: A list of exploits satisfying the parameters.
        """

    @abstractmethod
    def evaluate_exploit(self, exploit: Union[str, Exploit], message: Message, node: Node) -> Tuple[bool, str]:
        """
        Evaluates, whether the provided exploit is applicable, given the message which carries the relevant action and
        a concrete node. TODO: This interface is cumbersome. While this is best fit for the data that interpreters
        receive, it is confusing at best.

        :param exploit: The ID of the exploit or its instance.
        :type exploit: Union[str, Exploit]

        :param message: An instance of the message which carried the exploit.
        :type message: Message

        :param node: An instance of the node, where the exploit is being applied.
        :type node: Node

        :return: (True, _) if exploit is applicable, (False, reason) otherwise.
        """


@versionadded(version="0.6.0")
class ServiceStore(ABC):
    """
    Service store provides a unified interface for creating active services. Due to centrality of this concept to all
    CYST, regardless of the platform it uses, all services must be instantiated through this store.
    """

    @versionchanged(version="0.7.0", reason="IDs are unique in a run; an empty one is derived from the node and the name.")
    @abstractmethod
    def create_active_service(self, type: str, owner: str, name: str, node: Node,
                              service_access_level: AccessLevel = AccessLevel.LIMITED,
                              configuration: Optional[Dict[str, Any]] = None, id: str = "") -> Optional[ActiveService]:
        """
        Creates an active service instance.

        :param type: The type of the service: the name its ActiveServiceDescription is registered under.
        :param owner: The identity of user, under whose identity this service should be running.
        :param name: The name of the service on the node, unique there. Messages are addressed to it, together with
            the node's IP address.
        :param node: The node at which the service should be instantiated.
        :param service_access_level: The level of access the service has on the system.
        :param id: The ID of the service, unique among all objects of the run. If empty, it is derived as
            `<node ID>.<name>`. A name starting with "__" is numbered first, e.g., "__agent" becomes "agent_0", so that
            the derived ID is unique.
        :param configuration: A dictionary with arbitrary configuration items.

        :return: The instantiated active service or None if there was an error.

        :raises ValueError: If the ID is already used in the run. The service is not constructed then.
        """

    @abstractmethod
    def get_active_service(self, id) -> Optional[ActiveService]:
        """
        Returns an already instantiated active service, given its full id (that is, not just a name).

        :param id:
        :return:
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def get_active_service_description(self, type: str) -> Optional[ActiveServiceDescription]:
        """
        Returns the registration record of an active service type, the one create_active_service() uses for that type.
        It constructs no service, e.g., to read the capabilities the type requires.

        :param type: The name under which the active service is registered. It must match exactly.
        :type type: str

        :return: The registration record, or None if no active service is registered under the name.
        """

    @versionadded(version="0.7.0")
    @abstractmethod
    def wrap_active_service(self, wrapper: ActiveService, service: ActiveService) -> None:
        """
        Joins a wrapper to an active service, see :class:`cyst.api.host.service.ActiveServiceWrapper`. Both must be
        created by this store on the same node, and neither may have started yet. The services start once the run
        loop takes them up, so they are joined without waiting in between, i.e., without an await between their
        creation and this call.

        :param wrapper: The wrapper. It implements :class:`cyst.api.host.service.ActiveServiceWrapper`.
        :type wrapper: ActiveService

        :param service: The service to wrap.
        :type service: ActiveService

        :return: None

        :raises TypeError: If the wrapper doesn't implement the wrapper interface.
        :raises ValueError: If a service isn't created by this store, the two aren't on the same node, the wrapper
            and the service are the same, or either is already joined to another.
        :raises RuntimeError: If either service has already started.
        """


@versionadded(version="0.7.0")
class TranslatorStore(ABC):
    """
    Translator store gives services the translators registered into the system, see
    :class:`cyst.api.host.translator.Translator`.
    """

    @abstractmethod
    def get(self, type: str, configuration: Optional[Dict[str, Any]] = None) -> Optional[Translator]:
        """
        Creates a new instance of a translator.

        :param type: The name under which the translator is registered. It must match exactly.
        :type type: str

        :param configuration: A configuration passed to the translator's creation function.
        :type configuration: Optional[Dict[str, Any]]

        :return: A new translator, or None if no translator is registered under the name.
        """


@dataclass
class TrackedEntry:
    """
    An entry tracked by the simulation, see :class:`Tracking`.

    :param category: The category of the entry, namespaced, e.g., "fr:evidence".
    :type category: str

    :param time: The platform's time when the entry was tracked.
    :type time: float

    :param entry: The entry as it was tracked.
    :type entry: Any

    :param message_id: The ID of the message the entry is linked to, if any.
    :type message_id: Optional[int]

    :param metadata: Values of metadata extensions of the linked message, of any visibility, keyed by the extension
        name. Only the extensions requested at tracking and having a value are present.
    :type metadata: Dict[str, Any]
    """
    category: str
    time: float
    entry: Any
    message_id: Optional[int]
    metadata: Dict[str, Any]


class Tracking(ABC):
    """
    Tracking lets behavioral models, and applications utilizing CYST, record what is happening in the simulated world,
    e.g., evidence being created or destroyed, and read it back. The entries are kept in the data store.
    """

    @abstractmethod
    def track(self, category: str, entry: Any, message: Optional[Message] = None,
              metadata: Optional[List[str]] = None) -> None:
        """
        Tracks an entry. The entry is stored as a copy, together with the platform's current time.

        An entry should be plain data, e.g., a dataclass, so that a data store backend can store it.

        :param category: The category of the entry, namespaced like actions, e.g., "fr:evidence".
        :type category: str

        :param entry: The entry.
        :type entry: Any

        :param message: A message the entry is linked to.
        :type message: Optional[Message]

        :param metadata: Names of metadata extensions, whose values are copied from the linked message into the tracked
            entry, regardless of their visibility. Extensions that are not enabled or have no value are skipped.
        :type metadata: Optional[List[str]]

        :raises ValueError: If metadata extensions are named without a linked message.
        """

    @abstractmethod
    def tracked(self, category: str) -> List[TrackedEntry]:
        """
        Gets the entries tracked in a category, in the order they were tracked.

        :param category: The category of the entries.
        :type category: str

        :return: The tracked entries. They are the stored objects, to be treated as read-only.
        """


@versionadded(version="0.6.0")
class DataStore(Plugin, ABC):
    """
    Data store receives two kinds of information. The first is the record of the run made by the core: actions,
    messages, signals, and statistics. It can be turned off selectively, and it is write-only. The second is tracking by
    the simulation itself (see :class:`Tracking`), which can be both written and read.
    """

    @abstractmethod
    def add_action(self, *action: ActionModel) -> None:
        """
        Store information about a resolved action, i.e., after completing the request-response cycle.

        :param action: An action(s) description

        :return: None
        """

    @abstractmethod
    def add_message(self, *message: Message) -> None:
        """
        Store information about a message. While in general, the message information is available only at the point of
        dispatching the message, platforms that have more control over the message passing process (e.g., simulation
        platform of CYST) may report the same message multiple times during the message passing. Additional information
        is then in the platform's data of the message's envelope (see
        :class:`cyst.api.environment.platform_interface.Envelope`), which services and traffic processors don't see.

        :param message: The message(s) to store

        :return: None
        """

    @abstractmethod
    def add_statistics(self, statistics: Statistics) -> None:
        """
        Store statistics related to one run.

        :param statistics: The statistics to store.

        :return: None
        """

    @abstractmethod
    def add_signal(self, *signal: Signal) -> None:
        """
        Store a signal.

        :param signal: The signal(s) to store.

        :return: None
        """

    @abstractmethod
    def add_tracked(self, *entry: TrackedEntry) -> None:
        """
        Store tracked entries. The entries are complete and are stored as given. Tracking itself is done through
        :class:`Tracking`.

        :param entry: The entries to store.

        :return: None
        """

    @abstractmethod
    def tracked(self, category: str) -> List[TrackedEntry]:
        """
        Get the stored entries of a category, in the order they were stored.

        :param category: The category of the entries.
        :type category: str

        :return: The stored entries.
        """


@versionadded(version="0.6.0")
@versionchanged(version="0.7.0", reason="Mandatory version.")
@dataclass
class DataStoreDescription(PluginDescription):
    """
    Entry point for an implementation of a data store backend.

    :param backend: The name of the backend the data store uses. This name has to be unique within the system.
    :type backend: str

    :param version: The version of the plugin's own code, not of the package that distributes it. It changes only
        when the plugin's code does. It is an opaque string: it is compared, never interpreted.
    :type version: str

    :param description: A textual description of the data store backend.
    :type description: str

    :param creation_fn: A factory function that can create the data store backend. Its parameters are the run_id and
        backend-specific key-value pairs.
    :type creation_fn: Callable[[str, Dict[str, str]], DataStore]
    """
    backend: str
    version: str
    description: str
    creation_fn: Callable[[str, Dict[str, str]], DataStore]

    @property
    @versionadded(version="0.7.0")
    def key(self) -> str:
        """
        The key of the plugin, unique within its plugin group: its backend. See
        :class:`cyst.api.environment.plugins.PluginDescription`.

        :return: The key.
        """
        return self.backend


