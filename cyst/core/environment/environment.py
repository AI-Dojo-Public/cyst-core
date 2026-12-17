import argparse
import asyncio
import atexit
import functools
import logging
import math
import os
import signal
import threading
import time
import traceback

from heapq import heappush, heappop
from typing import Tuple, List, Union, Optional, Any, Dict, Set, Callable
from threading import Condition

from cyst.api.environment.environment import Environment
from cyst.api.environment.plugins import EnvironmentPlugins
from cyst.api.environment.control import EnvironmentState, EnvironmentControl
from cyst.api.environment.configuration import EnvironmentConfiguration, GeneralConfiguration, RuntimeConfiguration
from cyst.api.environment.data_model import ActionModel
from cyst.core.environment import views
from cyst.core.environment.action_records import record_response
from cyst.api.environment.infrastructure import EnvironmentInfrastructure
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.metadata_provider import MetadataProviderDescription
from cyst.api.logic.metadata import MetadataExtensionDescription
from cyst.api.environment.platform import Platform
from cyst.api.environment.platform_interface import MessageRecord, PlatformInterface, PlatformMetadata
from cyst.api.environment.platform_specification import PlatformSpecification, PlatformType
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.environment.stores import DataStore
from cyst.api.environment.message import Message, MessageType, Request, Response
from cyst.api.logic.behavioral_model import BehavioralModel
from cyst.api.network.node import Node
from cyst.api.network.traffic import TrafficProcessor
from cyst.api.host.service import Service, ActiveService
from cyst.api.configuration.configuration import ConfigItem
from cyst.api.utils.counter import Counter
from cyst.api.utils.duration import Duration, secs
from cyst.api.environment.errors import ConfigurationError

from cyst.core.environment.configuration import GeneralConfigurationImpl
from cyst.core.environment.configuration_action import ActionConfigurationImpl
from cyst.core.environment.configuration_exploit import ExploitConfigurationImpl
from cyst.core.environment.configuration_physical import PhysicalConfigurationImpl
from cyst.core.environment.environment_configuration import EnvironmentConfigurationImpl
from cyst.core.environment.environment_control import EnvironmentControlImpl
from cyst.core.environment.environment_messaging import EnvironmentMessagingImpl
from cyst.core.environment.environment_resources import EnvironmentResourcesImpl
from cyst.core.environment.infrastructure import EnvironmentInfrastructureImpl
from cyst.core.environment.stats import StatisticsImpl
from cyst.core.environment.run_loop import Stop, StopKind, Tasks, SignalReceived

from cyst.core.environment.deployment import Deployments, Decision
from cyst.core.environment.plugins import resolve_plugins, refusals, kept, kept_by_key, DEFAULT_PLATFORM, \
    LivePlugins
from cyst.core.environment.environment_plugins import EnvironmentPluginsImpl
from cyst.core.environment.stores import ServiceStoreImpl
from cyst.core.environment.external_resources import ExternalResourcesImpl
from cyst.core.logic.composite_action import CompositeActionManagerImpl
from cyst.core.logic.metadata import MetadataExtensionRegistry


# Environment is unlike other core implementation given an underscore-prefixed name to let python complain about
# it being private if instantiated otherwise than via the create_environment()
class _Environment(Environment, PlatformInterface):

    def __init__(self, platform: Optional[Union[str, PlatformSpecification]] = None, run_id: str = "") -> None:
        self._executables: List[Tuple[float, int, Message, Optional[Service], Optional[Node]]] = []
        self._initialized = False
        self._state = EnvironmentState.CREATED

        # The run loop: the requested stop, the run's first fault, and the services' run()
        self._stop: Optional[Stop] = None
        self._fault: Optional[Stop] = None
        self._ending = False
        # The run's outcome is decided: nothing changes it any more
        self._ended = False
        # A forced cleanup cancelled the run; a run() still in progress ends without delivering the end signal
        self._forced = False
        # The external resources of the run were released
        self._released = False
        # A run() call is in progress, possibly before its loop runs. The lock makes its start and a forced cleanup
        # from another thread exclusive.
        self._in_run = False
        self._lifecycle_lock = threading.RLock()
        # configure() was called
        self._configured = False
        # Real time spent in run(), for max_real_time: the time of the run() in progress, and before it
        self._run_started: Optional[float] = None
        self._real_time_used = 0.0
        self._loop_thread: Optional[int] = None
        self._clock_origin = 0.0
        self._returned_services: Set[int] = set()
        # Deliveries to services whose run() hasn't returned, by id(active service)
        self._held: Dict[int, List[Tuple[float, int, Message, Optional[Service], Optional[Node]]]] = {}

        self._loop = asyncio.new_event_loop()
        self._loop.set_exception_handler(self.loop_exception_handler)
        self._tasks = Tasks(self._loop)

        self._run_id = run_id

        self._pause_on_request: List[str] = []
        self._pause_on_response: List[str] = []

        # Top-level actions, for the action limits: for each actor, all together, and the actors that exceeded their
        # limit, while the run goes on
        self._action_counts: Dict[str, int] = {}
        self._action_total = 0
        self._actors_out: Set[str] = set()
        self._active_actions: Dict[int, ActionModel] = {}

        # Interface implementations
        self._environment_control = EnvironmentControlImpl(self)
        self._environment_messaging = EnvironmentMessagingImpl(self)
        self._environment_resources = EnvironmentResourcesImpl(self)

        # The plugin objects living as long as the environment, by group and key. The behavioral models are read
        # often, so they have a name of their own; it is the registry's mapping, not a copy.
        self._live = LivePlugins()
        self._behavioral_models: Dict[str, BehavioralModel] = self._live.of("cyst.models")
        self._metadata_extensions = MetadataExtensionRegistry()

        self._general_configuration = GeneralConfigurationImpl(self)
        self._action_configuration = ActionConfigurationImpl()
        self._exploit_configuration = ExploitConfigurationImpl(self)
        self._physical_configuration = PhysicalConfigurationImpl(self)
        self._runtime_configuration = RuntimeConfiguration()

        self._platform = None
        self._platform_spec = None
        self._platform_notifier = Condition()

        try:
            self._configure_runtime()
        except Exception:
            # An invalid setting: the environment won't exist, nor will anything close its loop.
            self._loop.close()
            raise
        # A run_id passed to create() takes precedence over the command line and the environment variable
        if self._run_id:
            self._runtime_configuration.run_id = self._run_id
        self._run_id = self._runtime_configuration.run_id

        # The plugins are resolved for the platform, the default one if none is requested. A plugin that is refused
        # stops the creation; nothing is constructed before that.
        try:
            self._plugins = resolve_plugins(platform or DEFAULT_PLATFORM)
            error = refusals(self._plugins)
            if error:
                raise error
        except Exception:
            self._loop.close()
            raise
        self._platform_spec = self._plugins.platform

        # One instance of each deployment hook, for the environment's whole life
        try:
            self._deployments = Deployments(kept(self._plugins, "cyst.deployment_hooks"), self._live)
        except Exception:
            self._loop.close()
            raise

        for provider_description in kept(self._plugins, "cyst.metadata_providers"):
            self._register_metadata_provider(provider_description)

        # When platform specification is finalized, create components dependent on the platform specification and
        # components the platform depends on
        self._environment_resources = EnvironmentResourcesImpl(self, self._platform_spec,
                                                               kept(self._plugins, "cyst.translators"),
                                                               kept(self._plugins, "cyst.resources"))
        self._service_store = ServiceStoreImpl(self._environment_messaging, self._environment_resources,
                                               self._runtime_configuration, self._general_configuration.get_object_id)
        self._statistics = StatisticsImpl(self._run_id)

        # With batch storage, the run's data goes to the memory store, and the configured one gets it at the end
        backend = self._runtime_configuration.data_backend
        self._data_store_batch: Optional[DataStore] = None
        if self._runtime_configuration.data_batch_storage and backend != "memory":
            self._data_store_batch = self._create_data_store(backend, self._runtime_configuration.data_backend_params)
            self._data_store = self._create_data_store("memory", {})
        else:
            self._data_store = self._create_data_store(backend, self._runtime_configuration.data_backend_params)

        self._infrastructure = EnvironmentInfrastructureImpl(self._runtime_configuration, self._data_store,
                                                             self._service_store, self._statistics,
                                                             self._environment_resources)
        self._environment_plugins = EnvironmentPluginsImpl(self._plugins, self._live.all, self._check_loop)

        self._platform = self._create_platform(self._platform_spec)

        # If only there was a way to make it more sane, without needing to create a completely new interface
        self._environment_resources.init_resources(self._loop, self._platform.clock)

        # When platform is initialized, create a combined configuration for behavioral models
        self._environment_configuration = EnvironmentConfigurationImpl(self._general_configuration, self._platform.configuration,
                                                                       self._action_configuration, self._exploit_configuration,
                                                                       self._physical_configuration)

        self._cam = CompositeActionManagerImpl(self._tasks, self._spawn, self._behavioral_models,
                                               self._environment_messaging,
                                               self._environment_resources, self._general_configuration,
                                               self.execute_task)
        ExternalResourcesImpl.cast_from(self._environment_resources.external).attach(self._tasks)

        # Services and behavioral models depend on the platform being initialized
        for service_description in kept(self._plugins, "cyst.services"):
            self._service_store.add_service(service_description)
        for model_description in kept(self._plugins, "cyst.models"):
            model = model_description.creation_fn(self._environment_configuration, self._environment_resources,
                                                  self._environment_messaging, self._infrastructure, self._cam)
            self._live.add("cyst.models", model_description.key, model, model_description)
        for extension_description in kept(self._plugins, "cyst.metadata_extensions"):
            self._metadata_extensions.register(extension_description)
        enabled = os.environ.get("CYST_METADATA_EXTENSIONS", "")
        self._metadata_extensions.enable_from_environment([name.strip() for name in enabled.split(",") if name.strip()])

        # Logs
        self._message_log = logging.getLogger("messaging")
        self._system_log = logging.getLogger("system")

        # The application owns the process's signals, unless it lets the environment handle them
        if self._runtime_configuration.install_signal_handlers:
            for signum in (signal.SIGINT, signal.SIGTERM):
                signal.signal(signum, self._signal_handler)
        atexit.register(self._exit_backstop)

    def _exit_backstop(self) -> None:
        """At the interpreter's exit: a forced cleanup, then the event loop is closed."""
        try:
            self._environment_control.cleanup(force=True)
        finally:
            if not self._loop.is_closed() and not self._loop.is_running():
                self._loop.close()

    def _signal_handler(self, signum, frame) -> None:
        exception = SignalReceived(signum)
        self.request_stop(Stop(StopKind.FAULT, str(exception), exception))

    def loop_exception_handler(self, loop: asyncio.AbstractEventLoop, context: Dict[str, Any]) -> None:
        exception = context.get("exception")
        if exception is None:
            exception = RuntimeError(context.get("message", "Unknown error in the event loop"))

        exception_text = str(exception) + "\nCall stack: \n"
        if "future" in context:
            for frame in context["future"].get_stack():
                exception_text += f"{frame.f_code.co_filename}:{frame.f_lineno} :: {frame.f_code.co_qualname}\n"
        else:
            trace = traceback.StackSummary.extract(traceback.walk_tb(exception.__traceback__))
            for frame in trace:
                exception_text += f"{frame.filename}:{frame.line} :: {frame.name}\n"

        error = f"Unhandled exception in event loop. Exception: {exception_text}."
        print(error)
        # A task reported only when it is destroyed may have failed long before
        future = context.get("future")
        before_stop = self._tasks.failed_before_stop(future) if future is not None else None
        self._record_stop(Stop(StopKind.FAULT, error, exception), before_stop)

    # ------------------------------------------------------------------------------------------------------------------
    # Stops
    def request_stop(self, stop: Stop) -> None:
        """Requests a stop from anywhere. It is recorded in the event loop's thread."""
        if self._loop.is_running() and self._loop_thread is not None and threading.get_ident() != self._loop_thread:
            self._loop.call_soon_threadsafe(self._record_stop, stop)
        else:
            self._record_stop(stop)

    def _record_stop(self, stop: Stop, before_stop: Optional[bool] = None) -> None:
        """
        Records a stop in the event loop's thread. The pump sees it at its next check; nothing is interrupted here.

        :param before_stop: For a fault, whether it happened before the run's terminal stop, if known otherwise than by
            the time it is recorded.
        """
        if self._ending or self._ended:
            # After the run's outcome is decided, a fault changes nothing; it is only logged.
            if stop.kind == StopKind.FAULT:
                self._system_log.error(f"A fault after the run's end, not changing its outcome: {stop.reason}")
            return

        if stop.kind == StopKind.FAULT:
            # A fault after the terminal stop doesn't change the outcome. The first fault before it decides the outcome,
            # whatever the stop; later ones are only logged.
            if before_stop is None:
                before_stop = not (self._stop and self._stop.terminal and self._stop.kind != StopKind.FAULT)
            if not before_stop:
                self._system_log.error(f"A fault after the run's stop, not changing its outcome: {stop.reason}")
                return
            if self._fault is None:
                self._fault = stop
            else:
                self._system_log.error(f"A further fault in the run: {stop.reason}")

        # Terminal stops are first-wins and override a pause.
        if self._stop is None or (not self._stop.terminal and stop.terminal):
            self._stop = stop
            if stop.terminal:
                # Tasks failing from now on failed after the stop
                self._tasks.stopped = True
        self._tasks.activity()

    # Runtime parameters can be passed via command-line, configuration file, or through environment variables
    # In case of multiple definitions of one parameter, the order is, from the most important to least:
    #                                                            command line, configuration file, environment variables
    def _configure_runtime(self) -> None:
        rc = self._runtime_configuration

        # Settings read the same way: the field, its environment variable, its command-line option, how its value is
        # parsed, and the help text. A value given on the command line wins over the environment variable.
        settings = [
            ("data_backend", "CYST_DATA_BACKEND", ("-b", "--data_backend"), str,
             "The type of a backend to use. Currently supported are: memory, sqlite"),
            ("run_id", "CYST_RUN_ID", ("-r", "--run_id"), str,
             "A unique identifier of a simulation run. If not specified, a UUID will be generated instead."),
            ("config_id", "CYST_CONFIG_ID", ("-i", "--config_id"), str,
             "A unique identifier of simulation run configuration, which can be obtained from the data store."),
            ("config_filename", "CYST_CONFIG_FILENAME", ("-c", "--config_file"), str,
             "Path to a file storing the configuration. Commandline overrides the items in configuration file."),
            ("max_running_time", "CYST_MAX_RUNNING_TIME", ("-t", "--max_running_time"), _non_negative(float),
             "An upper limit on the platform's time of a run, in seconds."),
            ("max_real_time", "CYST_MAX_REAL_TIME", ("--max_real_time",), _non_negative(float),
             "An upper limit on the real time spent in a run, in seconds."),
            ("max_action_count", "CYST_MAX_ACTION_COUNT", ("-a", "--max_action_count"), _non_negative(int),
             "An upper limit on the number of actions of all actors together."),
            ("max_action_count_per_actor", "CYST_MAX_ACTION_COUNT_PER_ACTOR", ("--max_action_count_per_actor",),
             _non_negative(int), "An upper limit on the number of actions of each actor."),
            ("per_actor_limit_exceeded_ends_run", "CYST_PER_ACTOR_LIMIT_EXCEEDED_ENDS_RUN",
             ("--per_actor_limit_exceeded_ends_run",), _boolean,
             "Whether an actor exceeding a limit for each actor ends the run (true), or only stops the actor (false)."),
            ("cleanup_timeout", "CYST_CLEANUP_TIMEOUT", ("--cleanup_timeout",), _finite_positive,
             "How long a release of the run's external resources may wait for them, in seconds."),
            ("install_signal_handlers", "CYST_INSTALL_SIGNAL_HANDLERS", ("--install_signal_handlers",), _boolean,
             "Whether the environment installs its own handlers of SIGINT and SIGTERM."),
        ]
        # Flags that are set by the mere presence of their environment variable
        flags = [
            ("data_batch_storage", "CYST_DATA_BATCH_STORAGE", ("-g", "--data_batch_storage"),
             "Store data in memory and move them to other backend on termination."),
            ("run_id_log_suffix", "CYST_RUN_ID_LOG_SUFFIX", ("-s", "--run_id_log_suffix"),
             "Set to true if you want log file names to have the run id as a suffix."),
        ]

        # Command line (only parsing)
        cmdline_parser = argparse.ArgumentParser(description="CYST runtime configuration")
        for name, _, options, parse, text in settings:
            cmdline_parser.add_argument(*options, dest=name, type=str, help=text)
        for name, _, options, text in flags:
            cmdline_parser.add_argument(*options, dest=name, type=bool, help=text)
        cmdline_parser.add_argument("-p", "--data_backend_parameter", action="append", nargs=2, type=str,
                                    metavar=('NAME', 'VALUE'), help="Parameters to be passed to data backend.")
        cmdline_parser.add_argument("-o", "--other_param", action="append", nargs=2, type=str, metavar=('NAME', 'VALUE'),
                                    help="Other parameters that are passed to CYST components, agents, etc.")
        args, _ = cmdline_parser.parse_known_args()

        for name, variable, _, parse, _ in settings:
            value = getattr(args, name) or os.environ.get(variable)
            if value:
                try:
                    setattr(rc, name, parse(value))
                except ValueError as e:
                    raise ConfigurationError(f"Invalid value of the runtime setting {name}: '{value}'. {e}") from None

        for name, variable, _, _ in flags:
            if getattr(args, name) or variable in os.environ:
                setattr(rc, name, True)

        # Data backend parameters are given in the form "param1_name","param1_value","param2_name","param2_value",...
        if args.data_backend_parameter:
            rc.data_backend_params = dict(tuple(x) for x in args.data_backend_parameter)
        elif rc.data_backend and os.environ.get('CYST_DATA_BACKEND_PARAMS'):
            items = [x.strip() for x in os.environ['CYST_DATA_BACKEND_PARAMS'].split(",")]
            rc.data_backend_params = dict((items[i], items[i + 1]) for i in range(0, len(items), 2))

        # All the unknown, CYST-related params
        known = {variable for _, variable, _, _, _ in settings} | {variable for _, variable, _, _ in flags} | \
                {"CYST_DATA_BACKEND_PARAMS"}
        for k, v in os.environ.items():
            if k.startswith("CYST_") and k not in known:
                rc.other_params[k[5:].lower()] = v
        if args.other_param:
            for x in args.other_param:
                rc.other_params[x[0].lower()] = x[1]

        # Config file TODO
        if rc.config_filename:
            pass

    def configure(self, *config_item: ConfigItem, parameters: dict[str, Any] | None = None) -> Environment:
        # Once only: a configuration isn't replaced. A call that failed counts too, it may have created a part of the
        # configuration already.
        if self._configured:
            raise RuntimeError("The environment can be configured only once, and it was configured already. Later "
                               "changes go through EnvironmentConfiguration.")
        self._configured = True

        # Preprocess all configuration items for easier platform management
        self._general_configuration.preprocess(parameters, *config_item)
        # Configure general stuff
        self._general_configuration.configure()
        # The deployment hooks of configured services are decided before anything is created or deployed
        decisions = self._resolve_configured_services()
        # Process the rest in platform
        self._platform.configure(*self._general_configuration.get_configuration())
        self._check_traffic_processors()
        # Then their infrastructure is prepared, before their run() is called
        self._deploy_configured_services(decisions)

        return self

    def _check_traffic_processors(self) -> None:
        """Every metadata extension a traffic processor reads must be enabled, and someone must be able to set it: a
        metadata provider or a traffic processor that declares it."""
        processors = [s for s in self._service_store.get_active_services() if isinstance(s, TrafficProcessor)]
        provided = set(name for p in processors for name in getattr(p, "provides", frozenset()))
        for namespace in self._live.of("cyst.metadata_providers"):
            provided |= set(self._live.description("cyst.metadata_providers", namespace).provides)
        for processor in processors:
            for name in getattr(processor, "requires", frozenset()):
                kind = type(processor).__name__
                if not self._metadata_extensions.enabled_description(name):
                    raise ConfigurationError(f"The traffic processor {kind} reads the metadata extension '{name}', "
                                             f"which isn't enabled in the run.")
                if name not in provided:
                    raise ConfigurationError(f"The traffic processor {kind} reads the metadata extension '{name}', "
                                             f"which no metadata provider or traffic processor sets.")

    def _resolve_configured_services(self) -> List[Tuple[str, Decision]]:
        """The deployment hook of each configured service. A service that can't have one raises."""
        run_config = self._general_configuration.deployment_run_config()
        decisions = []
        for service_cfg, service_id in self._general_configuration.configured_services():
            description = self._service_store.get_active_service_description(service_cfg.type)
            # An unknown type fails when the service is created
            if description is None:
                continue
            decision = self._deployments.resolve_configured(service_id, service_cfg.type,
                                                            description.required_capabilities,
                                                            service_cfg.deployment_hook, run_config)
            decisions.append((service_id, decision))
        return decisions

    def _deploy_configured_services(self, decisions: List[Tuple[str, Decision]]) -> None:
        """Deploys the configured services, all at once. The first failure, in the configuration's order, raises; what
        was deployed is released by cleanup()."""
        for service_id, _ in decisions:
            if self._service_store.get_active_service(service_id) is None:
                raise RuntimeError(f"The configured service '{service_id}' was not created under its ID.")
        run_id = self._runtime_configuration.run_id

        async def deploy_all():
            return await asyncio.gather(*(self._deployments.deploy(decision, run_id, service_id)
                                          for service_id, decision in decisions), return_exceptions=True)

        for result in self._loop.run_until_complete(deploy_all()):
            if isinstance(result, BaseException):
                raise result

    # ------------------------------------------------------------------------------------------------------------------
    # Environment interfaces
    # ------------------------------------------------------------------------------------------------------------------
    @property
    def general(self) -> GeneralConfiguration:
        return self._general_configuration

    @property
    def configuration(self) -> EnvironmentConfiguration:
        return self._platform.configuration

    @property
    def control(self) -> EnvironmentControl:
        return self._environment_control

    @property
    def messaging(self) -> EnvironmentMessaging:
        return self._environment_messaging

    @property
    def platform_interface(self) -> PlatformInterface:
        return self

    @property
    def plugins(self) -> EnvironmentPlugins:
        return self._environment_plugins

    @property
    def platform(self) -> Platform:
        return self._platform

    @property
    def resources(self) -> EnvironmentResources:
        return self._environment_resources

    @property
    def infrastructure(self) -> EnvironmentInfrastructure:
        return self._infrastructure

    # ------------------------------------------------------------------------------------------------------------------
    # An interface between the environment and a platform
    def execute_task(self, task: Union[MessageRecord, Message], service: Optional[Service] = None,
                     node: Optional[Node] = None, delay: Duration = secs(0)) -> None:
        heappush(self._executables, (self._platform.clock.current_time() + delay.to_float(), Counter().get("msg"), task,
                                     service, node))
        self._tasks.activity()

    def process_response(self, response: MessageRecord, delay: Duration = secs(0)) -> None:
        self.messaging.send_message(response, delay)

    def record_of(self, message: Union[Message, MessageRecord]) -> MessageRecord:
        return views.record_of(message)

    def create_metadata(self, parent: Optional[Union[MessageRecord, Message]] = None,
                        message_type: Optional[MessageType] = None) -> PlatformMetadata:
        return self._metadata_extensions.create(parent, message_type)

    # ------------------------------------------------------------------------------------------------------------------
    # Internal functions: the run loop
    def _spawn(self, coro, on_done: Optional[Callable[[asyncio.Task], None]] = None,
               eager: bool = False) -> asyncio.Task:
        """Spawns an environment task. Without a done callback, an exception it ends with is a fault."""
        return self._tasks.spawn(coro, on_done or self._retrieve_fault, eager)

    def _retrieve_fault(self, task: asyncio.Task) -> Optional[BaseException]:
        """Retrieves the exception of a finished environment task, and records it as a fault."""
        if task.cancelled():
            return None
        exception = task.exception()
        if exception is not None:
            self._record_stop(Stop(StopKind.FAULT, f"There was an exception when running a task: {repr(exception)}.",
                                   exception))
        return exception

    def _log_end_fault(self, task: asyncio.Task) -> None:
        """A reaction to the end signal that raised: logged, the run's outcome is already decided."""
        if not task.cancelled() and task.exception() is not None:
            self._system_log.error(f"An exception in a reaction to the end of the run: {repr(task.exception())}.")

    def _process_finalized_task(self, task: asyncio.Task) -> None:
        # A behavioral model's action_effect
        if task.cancelled() or self._retrieve_fault(task):
            return
        delay, response = task.result()
        self.process_response(views.record_of(response), delay)

    def _finalize_process_message(self, message: Message, caller_id: str, task: asyncio.Task) -> None:
        if task.cancelled() or self._retrieve_fault(task):
            return

        if message.type == MessageType.RESPONSE:
            if message.id in self._active_actions:
                active_action = self._active_actions[message.id]
                record_response(active_action, message)
                self._data_store.add_action(active_action)
                del self._active_actions[message.id]

            if caller_id in self._pause_on_response:
                self._record_stop(Stop(StopKind.PAUSE, f"Paused on a response for {caller_id}."))

    def _start_services(self) -> None:
        """Spawns run() of every active service that hasn't been started yet, including ones created mid-run. A wrapper
        starts together with the service it wraps."""
        for service in self._service_store.take_unstarted():
            if self._service_store.wrapped_by(service):
                continue
            wrapper = self._service_store.wrapper_of(service)
            keys = [id(service)] + ([id(wrapper)] if wrapper else [])
            self._spawn(self._activate(service, wrapper), functools.partial(self._service_run_done, keys))

    async def _activate(self, service: ActiveService, wrapper: Optional[ActiveService] = None) -> None:
        """A service's run(), after its infrastructure is prepared. With a wrapper, both are deployed and joined, and
        the wrapper's run() goes first."""
        # Both deployments finish before a failure of either is raised
        results = await asyncio.gather(*(self._deploy_spawned(s) for s in (service, wrapper) if s),
                                       return_exceptions=True)
        for result in results:
            if isinstance(result, BaseException):
                raise result
        if wrapper:
            wrapper.wrap(service)
            await wrapper.run()
        await service.run()

    async def _deploy_spawned(self, service: ActiveService) -> None:
        """A service created during the run gets its deployment hook when it starts; a failure to decide or deploy it is
        a fault of the run. A configured service has been deployed already."""
        service_id, service_type = self._service_store.identify(service)
        if service_id not in self._deployments.decided:
            description = self._service_store.get_active_service_description(service_type)
            decision = self._deployments.resolve_spawned(service_id, service_type, description.required_capabilities,
                                                         self._general_configuration.deployment_run_config())
            await self._deployments.deploy(decision, self._runtime_configuration.run_id, service_id)

    def _service_run_done(self, keys: List[int], task: asyncio.Task) -> None:
        """A service's run() returned, its wrapper's too: from now on, they get their messages, including those held so
        far."""
        if task.cancelled() or self._retrieve_fault(task):
            # A run() that raised holds the messages for good.
            return
        # Messages held until run() returned are due now.
        now = self._platform.clock.current_time()
        for key in keys:
            self._returned_services.add(key)
            for held in self._held.pop(key, []):
                heappush(self._executables, (now, held[1], held[2], held[3], held[4]))
        self._tasks.activity()

    def _deliver_due(self) -> bool:
        """Delivers the environment's own work that is due: executables and external resource results."""
        now = self._platform.clock.current_time()
        delivered = False

        while self._executables and self._executables[0][0] <= now:
            entry = heappop(self._executables)
            _, _, message, service, node = entry

            # Messages for a wrapped service go to its wrapper, except for a timeout, which the service set for itself.
            # A response to a composite action's step goes to the composite flow, not to the service.
            composite = self._cam.is_composite(message.id) and message.type == MessageType.RESPONSE
            target = None
            if service and service.active_service and not composite:
                target = service.active_service
                if message.type != MessageType.TIMEOUT:
                    target = self._service_store.wrapper_of(target) or target

            # Messages for a service are held until its run() has returned
            if target:
                key = id(target)
                if key not in self._returned_services:
                    self._held.setdefault(key, []).append(entry)
                    continue

            delivered = True
            if composite:
                self._cam.incoming_message(message)
            elif target:
                # The service a response goes back to, for pausing on it
                sender = message.envelope.sender if message.type == MessageType.RESPONSE else None
                caller_id = sender.service_id if sender else ""
                # The service gets its view of a request or a response; a timeout or a signal as it is
                self._spawn(target.process_message(views.view_of(message)),
                            functools.partial(self._finalize_process_message, message, caller_id))
            else:
                # The model at the request's destination gets its view, with the request's true origin
                self._spawn(self._behavioral_models[message.action.namespace].action_effect(
                    views.view_of(message, model=True), node), self._process_finalized_task)

        if ExternalResourcesImpl.cast_from(self._environment_resources.external).collect_at(now):
            delivered = True

        return delivered

    def _next_event(self) -> Optional[float]:
        """The time of the environment's own next event: an executable, or an external operation's deadline."""
        times = []
        if self._executables:
            times.append(self._executables[0][0])
        deadline = ExternalResourcesImpl.cast_from(self._environment_resources.external).next_deadline()
        if deadline is not None:
            times.append(deadline)
        return min(times) if times else None

    def _check_real_time_limit(self) -> None:
        limit = self._runtime_configuration.max_real_time
        if limit > 0 and self._run_started is not None:
            if self._real_time_used + (time.monotonic() - self._run_started) >= limit:
                self._record_stop(Stop(StopKind.LIMIT, f"Exceeded the real time limit of {limit} seconds.",
                                       limit="max_real_time"))

    async def _pump(self) -> None:
        """
        Runs until a stop. One pass at a time: the environment delivers its due work, then lets the platform process
        and, if nothing is in progress, advance time up to the environment's next event.
        """
        simulated = self._platform_spec.type == PlatformType.SIMULATED_TIME
        external = ExternalResourcesImpl.cast_from(self._environment_resources.external)
        limit = self._runtime_configuration.max_running_time
        clock = self._platform.clock

        while True:
            if self._stop:
                return

            # Whatever happens from here on is activity a wait at the end of this pass won't miss.
            since = self._tasks.generation

            self._start_services()
            delivered = self._deliver_due()
            await self._cam.process()
            self._check_real_time_limit()
            if self._stop:
                return
            # Deliveries spawned tasks; let them start before deciding anything about time, then look again.
            if delivered:
                await asyncio.sleep(0)
                continue

            now = clock.current_time()
            in_progress = self._tasks.in_progress()

            # The clock doesn't move past the time limit. At the limit, the platform still processes what is due at
            # this instant, and the run stops once nothing is in progress.
            if limit > 0 and now - self._clock_origin >= limit:
                await self._platform.process(0)
                if not self._tasks.in_progress() and not self._cam.has_work():
                    self._record_stop(Stop(StopKind.LIMIT, f"Exceeded the time limit of {limit} virtual seconds.",
                                           limit="max_running_time"))
                else:
                    await self._tasks.wait_for_activity(since)
                continue

            # How far the platform may advance time: not at all while something is in progress (in simulated time),
            # otherwise up to the environment's next event, capped by the time limit.
            next_event = self._next_event()
            if self._cam.has_work() or (simulated and (in_progress or external.in_flight_deadline_reached(now))):
                max_advance = 0.0
            else:
                max_advance = next_event - now if next_event is not None else math.inf
                if limit > 0:
                    max_advance = min(max_advance, limit - (now - self._clock_origin))

            platform_pending = await self._platform.process(max_advance)
            if self._stop:
                return
            # Time moved: the environment may have work due at the new time.
            if clock.current_time() != now and simulated:
                continue

            # Nothing in progress, nothing scheduled anywhere: the run is complete.
            if not (platform_pending or self._tasks.in_progress() or next_event is not None or external.active() or
                    self._cam.has_work()):
                self._record_stop(Stop(StopKind.FINISH, "No activity pending in the run."))
                return

            # Time couldn't move because something is in progress: wait until something happens. In real time, the
            # platform already waited in process(); just let the other tasks run.
            if simulated:
                await self._tasks.wait_for_activity(since)
            else:
                await asyncio.sleep(0)

    def _check_loop(self) -> asyncio.AbstractEventLoop:
        """The event loop for the checks of plugins, which run only outside run()."""
        with self._lifecycle_lock:
            if self._in_run or self._loop.is_running():
                raise RuntimeError("Plugins can't be checked during run().")
            if self._loop.is_closed():
                raise RuntimeError("Plugins can't be checked after the environment was cleaned up.")
        return self._loop

    def _register_metadata_provider(self, provider_description: MetadataProviderDescription) -> None:
        # Also used directly by tests, to register providers outside entry points
        self._live.add("cyst.metadata_providers", provider_description.key, provider_description.creation_fn(),
                       provider_description)

    def _register_metadata_extension(self, description: MetadataExtensionDescription, enabled: bool) -> None:
        # Registration outside entry points, for tests. `enabled` replaces the description's default.
        self._metadata_extensions.register(description, enabled)

    def _create_platform(self, specification: PlatformSpecification) -> Platform:
        description = kept_by_key(self._plugins, "cyst.platforms").get(str(specification))
        if description is None:
            raise ConfigurationError(f"Attempting to create a platform that is not registered: {specification}")

        platform = description.creation_fn(self.platform_interface, self._general_configuration, self.resources,
                                           self._action_configuration, self._exploit_configuration,
                                           self._physical_configuration, self._infrastructure)
        self._live.add("cyst.platforms", description.key, platform, description)
        return platform

    def _create_data_store(self, backend: str, params: Dict[str, str]) -> DataStore:
        description = kept_by_key(self._plugins, "cyst.data_stores").get(backend)
        if description is None:
            raise ConfigurationError(f"Required data store backend '{backend}' not installed. Cannot continue.")

        data_store = description.creation_fn(self._run_id, params)
        self._live.add("cyst.data_stores", description.key, data_store, description)
        return data_store


def create_environment(platform: Optional[Union[str, PlatformSpecification]] = None, run_id: str = "") -> Environment:
    e = _Environment(platform, run_id)
    return e


# ----------------------------------------------------------------------------------------------------------------------
# Parsers of runtime settings
def _non_negative(kind: Callable[[str], Any]) -> Callable[[str], Any]:
    def parse(value: str) -> Any:
        result = kind(value)
        if not math.isfinite(result) or result < 0:
            raise ValueError("It must be a finite, non-negative number; 0 means no limit.")
        return result
    return parse


def _finite_positive(value: str) -> float:
    result = float(value)
    if not math.isfinite(result) or result <= 0:
        raise ValueError("It must be a finite, positive number.")
    return result


def _boolean(value: str) -> bool:
    lowered = value.strip().lower()
    if lowered in ("1", "true", "yes", "on"):
        return True
    if lowered in ("0", "false", "no", "off"):
        return False
    raise ValueError("It must be one of true, false, 1, 0, yes, no, on, off.")
