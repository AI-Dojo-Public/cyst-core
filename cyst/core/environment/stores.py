import builtins

from copy import deepcopy
from typing import List, Optional, Dict, Union, Tuple, Any, Callable

from cyst.api.environment.configuration import RuntimeConfiguration
from cyst.api.environment.environment import EnvironmentMessaging
from cyst.api.environment.message import Message
from cyst.api.environment.platform_interface import Sender
from cyst.api.environment.stores import ActionStore, ExploitStore, ServiceStore, TranslatorStore
from cyst.api.environment.platform_specification import PlatformSpecification, PlatformType
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.logic.access import AccessLevel
from cyst.api.logic.action import ActionDescription, Action
from cyst.api.logic.exploit import Exploit, ExploitCategory, ExploitLocality
from cyst.api.host.service import PassiveService, ActiveServiceDescription, ActiveService, ActiveServiceWrapper
from cyst.api.host.translator import Translator, TranslatorDescription
from cyst.api.network.node import Node
from cyst.api.utils.counter import Counter
from cyst.api.environment.errors import ConfigurationError

from cyst.core.environment.environment_messaging import ServiceMessaging
from cyst.core.logic.action import ActionImpl


class ServiceStoreImpl(ServiceStore):

    def __init__(self, messaging: EnvironmentMessaging, resources: EnvironmentResources,
                 runtime_configuration: RuntimeConfiguration, object_id: Callable[[Any], str]):
        self._services = {}
        # The ID of a node, for deriving the IDs of services
        self._object_id = object_id
        self._messaging = messaging
        self._resources = resources
        self._runtime_configuration = runtime_configuration

        self._service_instances = {}
        self._service_instance_ids = {}
        self._service_instance_types: Dict[str, str] = {}
        # Services created, whose run() the environment hasn't started yet
        self._unstarted: List[ActiveService] = []
        # The node each service is created on, and the pairs of wrapped services and their wrappers, by builtins.id()
        self._service_instance_nodes: Dict[str, str] = {}
        self._wrappers: Dict[int, ActiveService] = {}
        self._wrapped: Dict[int, ActiveService] = {}

    def add_service(self, description: ActiveServiceDescription) -> None:
        # The same description twice is one service; two different ones can't share a name
        registered = self._services.get(description.name)
        if registered is description:
            return
        if registered:
            raise ValueError(f"An active service with the name '{description.name}' is already registered.")
        self._services[description.name] = description

    def get_active_service_description(self, type: str) -> Optional[ActiveServiceDescription]:
        return self._services.get(type)

    def create_active_service(self, type: str, owner: str, name: str, node: Node,
                              service_access_level: AccessLevel = AccessLevel.LIMITED,
                              configuration: Optional[Dict[str, Any]] = None, id: str = "") -> Optional[ActiveService]:
        if not type in self._services:
            raise ConfigurationError(f"Attempting to create nonexistent service {type}.")
        service_description: ActiveServiceDescription = self._services[type]

        # An ID derived from the node and the name; a name starting with "__" is numbered, so that the ID is unique
        node_id = self._object_id(node)
        if not id:
            if name.startswith("__"):
                name = name.removeprefix("__")
                name = f"{name}_{Counter().get_free(node_id + '.' + name, self._service_instances.__contains__)}"
            id = node_id + "." + name
        if id in self._service_instances:
            raise ConfigurationError(f"The ID '{id}' is already used in the run. IDs must be unique in a run.")

        # Configuration is extended by parameters that are passed through the runtime configuration mechanism.
        # The runtime configuration takes precedence over what is inside the configuration file.
        if not configuration:
            configuration = {}

        configuration.update(self._runtime_configuration.other_params)

        # Each service gets its own messaging, which sends its requests as from it
        service = service_description.creation_fn(ServiceMessaging(self._messaging, Sender(id, node_id, name)),
                                                  self._resources, id, configuration)

        # service is stored according to its in-engine ID as well as its address to help with message sending
        self._service_instances[id] = service
        self._service_instance_ids[builtins.id(service)] = id
        self._service_instance_types[id] = type
        self._service_instance_nodes[id] = node_id
        self._unstarted.append(service)

        return service

    def get_active_service(self, id) -> Optional[ActiveService]:
        return self._service_instances.get(id)


    def get_active_services(self) -> List[ActiveService]:
        return list(self._service_instances.values())

    def get_active_service_id(self, address: str) -> str:
        return self._service_instance_ids[address]

    def identify(self, service: ActiveService) -> Tuple[str, str]:
        """The ID and the type of a service."""
        id = self._service_instance_ids[builtins.id(service)]
        return id, self._service_instance_types[id]

    def wrap_active_service(self, wrapper: ActiveService, service: ActiveService) -> None:
        if not isinstance(wrapper, ActiveServiceWrapper):
            raise TypeError(f"The service '{self._name_of(wrapper)}' can't be a wrapper, it doesn't implement "
                            f"ActiveServiceWrapper.")
        for s in (wrapper, service):
            if builtins.id(s) not in self._service_instance_ids:
                raise ValueError(f"The service {s!r} is not an active service created in this run.")
        if wrapper is service:
            raise ValueError(f"The service '{self._name_of(service)}' can't wrap itself.")
        wrapper_id, service_id = self._name_of(wrapper), self._name_of(service)
        if self._service_instance_nodes[wrapper_id] != self._service_instance_nodes[service_id]:
            raise ValueError(f"The wrapper '{wrapper_id}' and the service '{service_id}' are not on the same node.")
        for s in (wrapper, service):
            if builtins.id(s) in self._wrappers or builtins.id(s) in self._wrapped:
                raise ValueError(f"The service '{self._name_of(s)}' is already joined to a wrapper or a wrapped "
                                 f"service, and wrapping is only one level deep.")
        for s in (wrapper, service):
            if not any(u is s for u in self._unstarted):
                raise RuntimeError(f"The service '{self._name_of(s)}' has already started, it can't be joined to a "
                                   f"wrapper or a wrapped service.")
        self._wrappers[builtins.id(service)] = wrapper
        self._wrapped[builtins.id(wrapper)] = service

    def wrapper_of(self, service: ActiveService) -> Optional[ActiveService]:
        """The wrapper of a service, or None if it has none."""
        return self._wrappers.get(builtins.id(service))

    def wrapped_by(self, wrapper: ActiveService) -> Optional[ActiveService]:
        """The service a wrapper wraps, or None if the service is not a wrapper."""
        return self._wrapped.get(builtins.id(wrapper))

    def _name_of(self, service: ActiveService) -> str:
        return self._service_instance_ids.get(builtins.id(service), repr(service))

    def take_unstarted(self) -> List[ActiveService]:
        """The services created since the last call, for the environment to start their run()."""
        unstarted, self._unstarted = self._unstarted, []
        return unstarted

class TranslatorStoreImpl(TranslatorStore):

    def __init__(self, descriptions: List[TranslatorDescription]):
        self._translators = {description.name: description for description in descriptions}

    def get(self, type: str, configuration: Optional[Dict[str, Any]] = None) -> Optional[Translator]:
        description = self._translators.get(type)
        return description.creation_fn(configuration) if description else None


class ActionStoreImpl(ActionStore):

    def __init__(self, platform: Optional[PlatformSpecification] = None):
        self._actions = {}
        if platform:
            self._platform = platform
        else:
            self._platform = PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST")

    def get(self, id: str = "") -> Optional[Action]:
        if id in self._actions:
            return deepcopy(self._actions[id])
        return None

    def get_ref(self, id: str = "") -> Optional[Action]:
        if id in self._actions:
            return self._actions[id]
        return None

    def get_prefixed(self, prefix: str = "") -> List[Action]:
        result = []
        for id, value in self._actions.items():
            if id.startswith(prefix):
                result.append(deepcopy(value))
        return result

    def add(self, action: ActionDescription) -> None:
        action_platform = action.platform

        if not action_platform:
            action_platform = PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST")

        if type(action_platform) != list:
            action_platform = [action_platform]

        if not self._platform in action_platform:
            return

        if action.id in self._actions:
            raise RuntimeError(f"Attempting to add action with ID that is already present for platform {self._platform}: {action.id}")
        self._actions[action.id] = ActionImpl(action)


class ExploitStoreImpl(ExploitStore):
    def __init__(self):
        # Nested lists here are to allow easier conversion to sets and to do the intersection
        # TODO: revise the data structure logic here
        self._by_id: Dict[str, List[Exploit]] = {}
        self._by_service: Dict[str, List[Exploit]] = {}
        self._by_category: Dict[ExploitCategory, List[Exploit]] = {}

    def clear(self) -> None:
        self._by_id.clear()
        self._by_service.clear()
        self._by_category.clear()

    def add_exploit(self, *exploits: Exploit) -> None:
        for exploit in exploits:
            # Exploit already in store, do nothing
            if exploit.id in self._by_id:
                return

            self._by_id[exploit.id] = [exploit]

            for service in exploit.services.values():
                if service.id not in self._by_service:
                    self._by_service[service.id] = []

                self._by_service[service.id].append(exploit)

            if exploit.category not in self._by_category:
                self._by_category[exploit.category] = []

            self._by_category[exploit.category].append(exploit)

    def get_exploit(self, id: str = "", service: str = "", category: ExploitCategory = ExploitCategory.NONE) -> Optional[List[Exploit]]:
        candidate_sets = []

        if id:
            candidate_sets.append(set(self._by_id.get(id, [])))

        if service:
            candidate_sets.append(set(self._by_service.get(service, [])))

        if category != ExploitCategory.NONE:
            candidate_sets.append(set(self._by_category.get(category, [])))

        if not candidate_sets:
            result = []
            for exploit_list in self._by_id.values():
                result.extend(exploit_list)
            return result
        else:
            return list(set.intersection(*candidate_sets))

    def evaluate_exploit(self, exploit: Union[str, Exploit], message: Message, node: Node) -> Tuple[bool, str]:
        if isinstance(exploit, str):
            exploits = self.get_exploit(exploit)
            if not exploits:
                return False, "Could not find exploit by id"
            else:
                # Gah!
                exploit = exploits[0]

        # For exploit to be applicable, a number of conditions must be satisfied.
        # 1) Local exploits can only be used at the session end
        if exploit.locality == ExploitLocality.LOCAL:
            if not message.session:
                return False, "Local exploits can only be used from within an existing session"
            elif not message.session.end[0] in [iface.ip for iface in node.interfaces]:
                return False, "Local exploits can only be used at session endpoint."

        # 2) Exploits must be applicable on given service_id
        exploit_service = exploit.services.get(message.dst_service, None)
        if not exploit_service:
            return False, "Attempting to use exploit on a service it does not apply to"

        # 3) service_id must exist on node
        node_service = node.services.get(message.dst_service, None)
        if not node_service:
            return False, "The exploit is not fit for any of the services on the node"

        # 4) Versions must match
        if isinstance(node_service, PassiveService) and not exploit_service.min_version <= node_service.version <= exploit_service.max_version:
            return False, "The exploit is not applicable on the current version of a service"

        # 5) TODO There will also be tags to evaluate, but that is a future endeavour

        return True, ""

    @staticmethod
    def cast_from(o: ExploitStore) -> 'ExploitStoreImpl':
        if isinstance(o, ExploitStoreImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the ExploitStore interface")
