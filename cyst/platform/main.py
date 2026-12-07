import logging
import asyncio
import math
import time

from datetime import datetime
from heapq import heappop
from typing import List, Tuple, Union, Optional, Any, Callable, Dict

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.environment.clock import Clock
from cyst.api.environment.configuration import EnvironmentConfiguration, GeneralConfiguration, NodeConfiguration, \
    ServiceConfiguration, NetworkConfiguration, ExploitConfiguration, AccessConfiguration, ActionConfiguration, \
    PhysicalConfiguration, DataConfiguration
from cyst.api.environment.infrastructure import EnvironmentInfrastructure
from cyst.api.environment.message import Message, MessageType, Timeout
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.platform import Platform, PlatformDescription
from cyst.api.environment.platform_interface import PlatformInterface
from cyst.api.environment.platform_specification import PlatformSpecification, PlatformType
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import ActiveService
from cyst.api.network.node import Node
from cyst.api.network.session import Session

from cyst.platform.host.service import Service, ServiceImpl
from cyst.platform.environment.configuration_access import AccessConfigurationImpl
from cyst.platform.environment.configuration_data import DataConfigurationImpl
from cyst.platform.environment.configuration_general import GeneralConfigurationImpl
from cyst.platform.environment.configuration_network import NetworkConfigurationImpl
from cyst.platform.environment.configuration_node import NodeConfigurationImpl
from cyst.platform.environment.configuration_service import ServiceConfigurationImpl
from cyst.platform.environment.configurator import Configurator
from cyst.platform.environment.message import TimeoutImpl
from cyst.platform.environment.environment_messaging import EnvironmentMessagingImpl
from cyst.platform.network.network import Network
from cyst.platform.network.session import SessionImpl


class CYSTPlatform(Platform, EnvironmentConfiguration, Clock):
    def __init__(self, platform_interface: PlatformInterface, general_configuration: GeneralConfiguration,
                 resources: EnvironmentResources, action_configuration: ActionConfiguration,
                 exploit_configuration: ExploitConfiguration, infrastructure: EnvironmentInfrastructure,
                 physical_configuration: PhysicalConfiguration, platform_type: PlatformType):
        self._platform_interface = platform_interface
        self._resources = resources
        self._action_configuration = action_configuration
        self._exploit_configuration = exploit_configuration
        self._physical_configuration = physical_configuration
        self._infrastructure = infrastructure
        self._platform_type = platform_type
        self._real_time_wait_factor = 0.1

        self._message_log = logging.getLogger("messaging")

        self._time = 0.0
        self._init_time = 0.0

        # Messages departing from a node, and timeouts
        self._message_queue: List[Tuple[int, int, Message]] = []
        # Messages arriving at a node (or leaving the node they were sent from)
        self._arrival_queue: List[Tuple[int, int, Message]] = []

        self._messages_processing = 0
        # The Service object of each active service the platform created: what execute_task needs to deliver a timeout
        # to it
        self._service_object_of: Dict[ActiveService, Service] = {}
        self._message_storage = True
        if "platform_disable_message_storage" in self._infrastructure.runtime_configuration.other_params:
            self._message_storage = False

        self._general_configuration = GeneralConfigurationImpl(self, general_configuration)
        self._access_configuration = AccessConfigurationImpl(self)
        self._network_configuration = NetworkConfigurationImpl(self)
        self._node_configuration = NodeConfigurationImpl(self)
        self._service_configuration = ServiceConfigurationImpl(self)
        self._data_configuration = DataConfigurationImpl(self)

        self._network = Network(self._general_configuration)
        self._sessions_to_add: List[Tuple[str, List[Union[str, Node]], Optional[str], Optional[str], Optional[Session], bool, Optional[str]]] = []

        self._environment_messaging = EnvironmentMessagingImpl(self)

    def init(self) -> bool:
        for session in self._sessions_to_add:
            owner = session[0]
            waypoints = session[1]
            src_service = session[2]
            dst_service = session[3]
            parent = session[4]
            reverse = session[5]
            id = session[6]
            kind = session[7]

            s: SessionImpl = SessionImpl.cast_from(self._network.create_session(owner, waypoints, src_service, dst_service, parent, reverse, id, kind))

            # Add sessions to services
            # If there is a dot in the service name, we assume it is a fully qualified name
            if "." in src_service:
                src_service_id = src_service
            else:
                src_service_id = f"{s.startpoint.id}.{src_service}"

            if "." in dst_service:
                dst_service_id = dst_service
            else:
                dst_service_id = f"{s.endpoint.id}.{dst_service}"

            src_service = ServiceImpl.cast_from(self._general_configuration.get_object_by_id(src_service_id, Service))
            dst_service = ServiceImpl.cast_from(self._general_configuration.get_object_by_id(dst_service_id, Service))

            src_service.sessions[s.id] = s
            dst_service.sessions[s.id] = s

        self._init_time = time.time()
        return True

    def terminate(self) -> bool:
        pass

    def configure(self, *config_item: ConfigItem) -> 'Platform':
        self._general_configuration.configure(*config_item)
        return self

    # ------------------------------------------------------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------------------------------------------------------
    @property
    def configuration(self) -> EnvironmentConfiguration:
        return self

    @property
    def general(self) -> GeneralConfiguration:
        return self._general_configuration

    @property
    def node(self) -> NodeConfiguration:
        return self._node_configuration

    @property
    def service(self) -> ServiceConfiguration:
        return self._service_configuration

    @property
    def network(self) -> NetworkConfiguration:
        return self._network_configuration

    @property
    def exploit(self) -> ExploitConfiguration:
        return self._exploit_configuration

    @property
    def action(self) -> ActionConfiguration:
        return self._action_configuration

    @property
    def access(self) -> AccessConfiguration:
        return self._access_configuration

    @property
    def physical(self) -> PhysicalConfiguration:
        return self._physical_configuration

    @property
    def data(self) -> DataConfiguration:
        return self._data_configuration

    # ------------------------------------------------------------------------------------------------------------------
    @property
    def messaging(self) -> EnvironmentMessaging:
        return self._environment_messaging

    @property
    def clock(self) -> Clock:
        return self

    # ------------------------------------------------------------------------------------------------------------------
    # Clock interface
    def current_time(self) -> float:
        if self._platform_type == PlatformType.REAL_TIME:
            self._time = time.time()

        return self._time

    def real_time(self) -> datetime:
        if self._platform_type == PlatformType.REAL_TIME:
            self._time = time.time()
            return datetime.fromtimestamp(self._time)
        else:
            return datetime.fromtimestamp(self._init_time + self._time)

    def timeout(self, callback: Union[ActiveService, Callable[[Timeout], None]], delay: float, parameter: Any = None) -> None:
        timeout = TimeoutImpl(callback, self.current_time(), delay, parameter,
                              metadata=self._platform_interface.create_metadata())
        self._environment_messaging.send_message(timeout, int(delay))

    # ------------------------------------------------------------------------------------------------------------------
    def _finish_message_processing(self, task: asyncio.Task):
        self._messages_processing -= 1

        # An exception in processing a message, e.g., from a traffic processor, terminates the run, as exceptions in
        # behavioral models do. Otherwise, it would be lost with the task.
        if not task.cancelled() and task.exception():
            task.get_loop().call_exception_handler({
                "message": "Exception when processing a message",
                "exception": task.exception(),
                "future": task
            })

    # ------------------------------------------------------------------------------------------------------------------
    async def process(self, time_advance: float) -> bool:
        # Everything due now is processed; then, if none of its message processing is in progress, the platform may
        # advance time by at most time_advance (0: not at all) to its next event.
        if self._platform_type == PlatformType.REAL_TIME:
            self._time = time.time()

        self._process_due()

        if time_advance > 0 and self._messages_processing == 0:
            next_events = [queue[0][0] for queue in (self._message_queue, self._arrival_queue) if queue]
            target = self._time + time_advance
            if next_events:
                target = min(target, min(next_events))

            if self._platform_type == PlatformType.SIMULATED_TIME:
                if target != math.inf and target > self._time:
                    self._time = target
                    self._process_due()
            else:
                # Real time runs by itself: wait, without blocking the event loop, at most the wait factor.
                wait = min(target - self._time, self._real_time_wait_factor)
                if wait > 0:
                    await asyncio.sleep(wait)
                self._time = time.time()
                self._process_due()

        # Yield processing to the event loop if there are messages being processed
        if self._messages_processing > 0:
            await asyncio.sleep(0)

        return bool(self._message_queue) or bool(self._arrival_queue) or self._messages_processing > 0

    def _process_due(self) -> None:
        """Starts processing of every message and execution due at the current time."""
        messages_to_process = []
        while self._message_queue and self._message_queue[0][0] <= self._time:
            messages_to_process.append(heappop(self._message_queue)[2])

        for message in messages_to_process:
            if message.type == MessageType.TIMEOUT:
                # Yay!
                timeout = TimeoutImpl.cast_from(message.cast_to(Timeout))  # type:ignore #MYPY: Probably an issue with mypy, requires creation of helper class
                if timeout.service:
                    # An active service gets its timeout as any other message, through the environment's delivery
                    self._platform_interface.execute_task(timeout, self._service_object_of[timeout.service])
                else:
                    timeout.callback(timeout)
            else:
                t: asyncio.Task = asyncio.get_running_loop().create_task(self._environment_messaging.message_depart(message))
                t.add_done_callback(self._finish_message_processing)
                self._messages_processing += 1

        arrivals = []
        while self._arrival_queue and self._arrival_queue[0][0] <= self._time:
            arrivals.append(heappop(self._arrival_queue)[2])

        for message in arrivals:
            t: asyncio.Task = asyncio.get_running_loop().create_task(self._environment_messaging.message_arrive(message))
            t.add_done_callback(self._finish_message_processing)
            self._messages_processing += 1


def create_simulated_time_platform(platform_interface: PlatformInterface, general_configuration: GeneralConfiguration,
                                   resources: EnvironmentResources, action_configuration: ActionConfiguration,
                                   exploit_configuration: ExploitConfiguration, physical_configuration: PhysicalConfiguration,
                                   infrastructure: EnvironmentInfrastructure) -> CYSTPlatform:
    p = CYSTPlatform(platform_interface, general_configuration, resources, action_configuration, exploit_configuration,
                     infrastructure, physical_configuration, PlatformType.SIMULATED_TIME)
    return p

def create_real_time_platform(platform_interface: PlatformInterface, general_configuration: GeneralConfiguration,
                              resources: EnvironmentResources, action_configuration: ActionConfiguration,
                              exploit_configuration: ExploitConfiguration, physical_configuration: PhysicalConfiguration,
                              infrastructure: EnvironmentInfrastructure) -> CYSTPlatform:
    p = CYSTPlatform(platform_interface, general_configuration, resources, action_configuration, exploit_configuration,
                     infrastructure, physical_configuration, PlatformType.REAL_TIME)
    return p


simulated_time_platform_description = PlatformDescription(
    specification=PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST"),
    description="A platform implementation for the CYST simulation engine, which is using simulated discrete time.",
    creation_fn=create_simulated_time_platform
)

real_time_platform_description = PlatformDescription(
    specification=PlatformSpecification(PlatformType.REAL_TIME, "CYST"),
    description="A platform implementation for the CYST simulation engine, which is using real time.",
    creation_fn=create_real_time_platform
)
