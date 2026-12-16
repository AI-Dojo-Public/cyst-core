"""
Tests for extensible message metadata.

Step 1:
- the agent-facing view (`Metadata`): hidden extensions are write-only,
- the platform-facing view (`PlatformMetadata`): full read and write,
- `PlatformInterface.create_metadata` and inheritance from a parent message,
- every message carries metadata, wherever the platform creates it,
- the built-in `cyst:flow` extension, which replaces the former fixed fields.

Step 2:
- loading extensions from the `cyst.metadata_extensions` entry points,
- enabling them through `MetadataConfig` and the `CYST_METADATA_EXTENSIONS` environment variable.

Step 3:
- metadata providers declare the extensions they write (`provides`) and are called only if one of them is enabled,
- they write through the agent-level view, restricted to the declared extensions,
- values written to an extension that already has one are combined by the extension's `merge`.

Sealing:
- metadata are sealed once a message is sent: after the providers, `Metadata.set` fails for requests and responses
  alike, wherever they were created, so that nobody on the path can change values, hidden ones included,
- the platform and the core keep writing through `PlatformMetadata`; traffic processors write observable values through
  their `TrafficControl` (test_traffic_processing.py).

Most tests register extensions through a private hook on the environment, so that they don't depend on what is
installed. The step 2 tests replace the entry-point lookup instead.
"""
import asyncio
import os
import tempfile
import unittest

from pathlib import Path
from dataclasses import dataclass, field, fields
from importlib.metadata import entry_points
from typing import Any, Dict, List, Optional, Tuple, Union
from unittest import mock

from netaddr import IPAddress, IPNetwork

from cyst.api.environment.plugins import PluginResolutionError
from cyst.api.configuration import NodeConfig, PassiveServiceConfig, AccessLevel, ActiveServiceConfig, RouterConfig, \
    InterfaceConfig, ConnectionConfig, FirewallConfig, FirewallChainConfig, MetadataConfig, MetadataExtensionConfig
from cyst.api.environment.environment import Environment
from cyst.api.environment.control import EnvironmentState
from cyst.api.environment.message import Message, MessageType, StatusOrigin, StatusValue, ComponentState
from cyst.api.environment.messaging import EnvironmentMessaging
from cyst.api.environment.metadata_provider import MetadataProvider, MetadataProviderDescription
from cyst.api.environment.platform_interface import PlatformMetadata
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.host.service import Service
from cyst.api.logic.metadata import Depth, Metadata, MetadataExtensionDescription, ExtensionInfo, Visibility, \
    Inheritance, \
    FlowMetadata
from cyst.api.network.firewall import FirewallPolicy, FirewallChainType
from cyst.api.utils.duration import secs

from cyst_services.scripted_actor.main import ScriptedActorControl


# ----------------------------------------------------------------------------------------------------------------------
# Test extensions
# ----------------------------------------------------------------------------------------------------------------------
@dataclass
class ObservedNote:
    text: str = ""


@dataclass
class TruthLabel:
    actor: str = ""
    step: str = ""


@dataclass
class RequestOnly:
    value: int = 0


@dataclass
class HopCount:
    hops: int = 0


@dataclass
class NeverEnabled:
    x: int = 0


def _inherit_hops(value: HopCount, message_type: MessageType) -> HopCount:
    # Distinct increments, so the tests can tell which child message type the core passed.
    return HopCount(hops=value.hops + (1 if message_type == MessageType.REQUEST else 100))


# Observable, a response copies it, a request with a parent doesn't get it.
observed_description = MetadataExtensionDescription(
    name="test:observed", version="1.0.0", description="An observable note", schema=ObservedNote,
    inheritance={MessageType.RESPONSE: Inheritance.COPY}
)

# Hidden, inherited by every child: the ground-truth use case.
truth_description = MetadataExtensionDescription(
    name="test:truth", version="1.0.0", description="A hidden ground-truth label", schema=TruthLabel,
    visibility=Visibility.HIDDEN,
    inheritance={MessageType.RESPONSE: Inheritance.COPY, MessageType.REQUEST: Inheritance.COPY}
)

# Observable, default inheritance: never inherited.
request_only_description = MetadataExtensionDescription(
    name="test:request_only", version="1.0.0", description="Never inherited", schema=RequestOnly
)

# Observable, computed by the extension for every child.
hops_description = MetadataExtensionDescription(
    name="test:hops", version="1.0.0", description="Computed for every child", schema=HopCount,
    inheritance={MessageType.RESPONSE: Inheritance.COMPUTE, MessageType.REQUEST: Inheritance.COMPUTE},
    inherit=_inherit_hops
)

# Registered, but not enabled in the run.
never_description = MetadataExtensionDescription(
    name="test:never", version="1.0.0", description="Registered but disabled", schema=NeverEnabled
)

BUILTIN_EXTENSIONS = {
    ExtensionInfo("cyst:flow", Visibility.OBSERVABLE, Depth.TRANSPORT),
    ExtensionInfo("cyst:protection", Visibility.OBSERVABLE, Depth.TRANSPORT),
}

ENABLED_EXTENSIONS = BUILTIN_EXTENSIONS | {
    ExtensionInfo("test:observed", Visibility.OBSERVABLE),
    ExtensionInfo("test:truth", Visibility.HIDDEN),
    ExtensionInfo("test:request_only", Visibility.OBSERVABLE),
    ExtensionInfo("test:hops", Visibility.OBSERVABLE),
}


# ----------------------------------------------------------------------------------------------------------------------
# Environment
# ----------------------------------------------------------------------------------------------------------------------
TARGET_IP = "192.168.0.2"
UNROUTABLE_IP = "10.10.10.10"


def create_configuration() -> List:
    """A target and an attacker behind one router. Fresh objects for every environment."""
    target = NodeConfig(
        active_services=[],
        passive_services=[
            PassiveServiceConfig(name="bash", owner="root", version="5.1.0", access_level=AccessLevel.LIMITED,
                                 local=True),
            PassiveServiceConfig(name="lighttpd", owner="www", version="1.4.62", access_level=AccessLevel.LIMITED,
                                 local=False),
        ],
        shell="bash",
        traffic_processors=[],
        interfaces=[],
        name="target",
    )

    attacker = NodeConfig(
        active_services=[
            ActiveServiceConfig(type="scripted_actor", name="attacker", owner="attacker",
                                access_level=AccessLevel.LIMITED)
        ],
        passive_services=[],
        interfaces=[],
        shell="",
        traffic_processors=[],
        name="attacker_node",
    )

    router = RouterConfig(
        interfaces=[
            InterfaceConfig(ip=IPAddress("192.168.0.1"), net=IPNetwork("192.168.0.1/24"), index=0),
            InterfaceConfig(ip=IPAddress("192.168.0.1"), net=IPNetwork("192.168.0.1/24"), index=1),
        ],
        traffic_processors=[
            FirewallConfig(
                default_policy=FirewallPolicy.ALLOW,
                chains=[FirewallChainConfig(type=FirewallChainType.FORWARD, policy=FirewallPolicy.ALLOW, rules=[])]
            )
        ],
        id="router",
    )

    return [
        target, attacker, router,
        ConnectionConfig(src_ref=target.ref, src_port=-1, dst_ref=router.ref, dst_port=0),
        ConnectionConfig(src_ref=attacker.ref, src_port=-1, dst_ref=router.ref, dst_port=1),
    ]


def create_environment(register_test_extensions: bool = True) -> Environment:
    env = Environment.create()
    if register_test_extensions:
        # Bypassing private guards, like test_composite_actions.py does for behavioral models. Registration from entry
        # points and enabling through configuration come in a later step.
        for description in (observed_description, truth_description, request_only_description, hops_description):
            env._register_metadata_extension(description, enabled=True)
        env._register_metadata_extension(never_description, enabled=False)
    env.configure(*create_configuration())
    return env


class EnvironmentTestCase(unittest.TestCase):

    register_test_extensions = True

    def setUp(self) -> None:
        self._env = create_environment(self.register_test_extensions)
        self._env.control.init()
        self._echo = self._env.resources.action_store.get("cyst:test:echo_success")

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def new_request_metadata(self) -> Metadata:
        return self._env.messaging.create_request(TARGET_IP, "lighttpd", self._echo).metadata

    def departed(self) -> None:
        """Lets messages sent outside a run depart: the departure, with the metadata providers, is a task."""
        departed(self._env)


def departed(env: Environment) -> None:
    """Lets messages sent outside a run depart: the departure, with the metadata providers, is a task."""
    env._loop.run_until_complete(asyncio.sleep(0))


# ----------------------------------------------------------------------------------------------------------------------
# Agent-facing view
# ----------------------------------------------------------------------------------------------------------------------
class MetadataAgentViewTest(EnvironmentTestCase):

    def setUp(self) -> None:
        super().setUp()
        self.md = self.new_request_metadata()

    def test_0000_metadata_types_are_abstract(self):
        # Nobody but core constructs metadata. Platforms get it from PlatformInterface.create_metadata.
        with self.assertRaises(TypeError):
            Metadata()
        with self.assertRaises(TypeError):
            PlatformMetadata()

    def test_0001_message_carries_metadata(self):
        self.assertIsInstance(self.md, Metadata)

    def test_0002_extensions_lists_enabled_extensions_with_visibility(self):
        extensions = self.md.extensions()

        self.assertEqual(set(extensions), ENABLED_EXTENSIONS)
        for info in extensions:
            self.assertIsInstance(info, ExtensionInfo)
            name, visibility, depth = info
            self.assertEqual(info.name, name)
            self.assertEqual(info.visibility, visibility)
            self.assertEqual(info.depth, depth)

    def test_0003_has_means_enabled_regardless_of_visibility(self):
        self.assertTrue(self.md.has("test:observed"))
        self.assertTrue(self.md.has(ObservedNote))
        self.assertTrue(self.md.has("test:truth"))
        self.assertTrue(self.md.has(TruthLabel))

        self.assertFalse(self.md.has("test:never"))
        self.assertFalse(self.md.has(NeverEnabled))
        self.assertFalse(self.md.has("test:unknown"))

    def test_0004_observable_round_trip_by_type_and_by_name(self):
        self.md.set(ObservedNote, ObservedNote("hello"))

        self.assertEqual(self.md.get(ObservedNote), ObservedNote("hello"))
        self.assertEqual(self.md.get("test:observed"), ObservedNote("hello"))

        self.md.set("test:observed", ObservedNote("by name"))
        self.assertEqual(self.md.get(ObservedNote), ObservedNote("by name"))

    def test_0005_unset_observable_is_none(self):
        self.assertIsNone(self.md.get(ObservedNote))

    def test_0006_hidden_extension_is_write_only(self):
        self.md.set(TruthLabel, TruthLabel("attacker", "R1"))

        self.assertIsNone(self.md.get(TruthLabel))
        self.assertIsNone(self.md.get("test:truth"))
        self.assertTrue(self.md.has(TruthLabel))

    def test_0007_setting_a_hidden_extension_is_not_observable(self):
        labelled = self.md
        labelled.set(TruthLabel, TruthLabel("attacker", "R1"))
        unlabelled = self.new_request_metadata()

        self.assertEqual(labelled.get(TruthLabel), unlabelled.get(TruthLabel))
        self.assertEqual(labelled.has(TruthLabel), unlabelled.has(TruthLabel))
        self.assertEqual(set(labelled.extensions()), set(unlabelled.extensions()))

    def test_0008_writing_a_disabled_extension_is_a_noop(self):
        self.md.set(NeverEnabled, NeverEnabled(5))

        self.assertIsNone(self.md.get(NeverEnabled))
        self.assertIsNone(PlatformMetadata.cast_from(self.md).get_any(NeverEnabled))

    def test_0009_unknown_extension_is_a_noop(self):
        self.md.set("test:unknown", ObservedNote("lost"))

        self.assertIsNone(self.md.get("test:unknown"))

    def test_0010_value_must_match_the_extension_schema(self):
        # A value of the wrong type is a programming error, so it raises.
        with self.assertRaises(TypeError):
            self.md.set("test:observed", TruthLabel("attacker", "R1"))

    def test_0011_setting_none_removes_an_observable_value(self):
        self.md.set(ObservedNote, ObservedNote("hello"))
        self.md.set(ObservedNote, None)

        self.assertIsNone(self.md.get(ObservedNote))
        self.assertNotIn("test:observed", PlatformMetadata.cast_from(self.md).values())

    def test_0012_setting_none_removes_a_hidden_value(self):
        # Clearing is a write, so the write-only rule allows it for hidden extensions too.
        self.md.set(TruthLabel, TruthLabel("attacker", "R1"))
        self.md.set(TruthLabel, None)

        self.assertIsNone(PlatformMetadata.cast_from(self.md).get_any(TruthLabel))

    def test_0013_setting_none_on_a_disabled_or_unknown_extension_is_a_noop(self):
        self.md.set(NeverEnabled, None)
        self.md.set("test:unknown", None)

        self.assertIsNone(self.md.get(NeverEnabled))
        self.assertIsNone(self.md.get("test:unknown"))

    def test_0014_set_stores_a_copy(self):
        # Changing the object after setting it must not change what the message carries.
        note = ObservedNote("original")
        self.md.set(ObservedNote, note)
        note.text = "changed later"

        self.assertEqual(self.md.get(ObservedNote), ObservedNote("original"))

    def test_0015_get_does_not_copy(self):
        # Reads are by reference, for cost. Values returned by get() are to be treated as read-only.
        self.md.set(ObservedNote, ObservedNote("original"))

        self.assertIs(self.md.get(ObservedNote), self.md.get(ObservedNote))


# ----------------------------------------------------------------------------------------------------------------------
# Platform-facing view
# ----------------------------------------------------------------------------------------------------------------------
class PlatformMetadataTest(EnvironmentTestCase):

    def setUp(self) -> None:
        super().setUp()
        self.md = self.new_request_metadata()
        self.pm = PlatformMetadata.cast_from(self.md)

    def test_0000_cast_returns_the_same_object(self):
        self.assertIsInstance(self.pm, PlatformMetadata)
        self.assertIs(self.pm, self.md)

    def test_0001_cast_of_foreign_object_fails(self):
        with self.assertRaises(ValueError):
            PlatformMetadata.cast_from(object())

    def test_0002_get_any_reads_hidden_value_written_by_agent(self):
        self.md.set(TruthLabel, TruthLabel("attacker", "R1"))

        self.assertEqual(self.pm.get_any(TruthLabel), TruthLabel("attacker", "R1"))
        self.assertEqual(self.pm.get_any("test:truth"), TruthLabel("attacker", "R1"))

    def test_0003_hidden_value_written_by_platform_stays_hidden_for_agents(self):
        self.pm.set_any(TruthLabel, TruthLabel("researcher_b", "benign-1"))

        self.assertEqual(self.pm.get_any(TruthLabel), TruthLabel("researcher_b", "benign-1"))
        self.assertIsNone(self.md.get(TruthLabel))

    def test_0004_get_any_reads_observable_too(self):
        self.md.set(ObservedNote, ObservedNote("hello"))

        self.assertEqual(self.pm.get_any(ObservedNote), ObservedNote("hello"))

    def test_0005_values_contains_set_values_of_both_visibilities(self):
        self.md.set(ObservedNote, ObservedNote("hello"))
        self.md.set(TruthLabel, TruthLabel("attacker", "R1"))

        values = self.pm.values()

        self.assertEqual(values["test:observed"], ObservedNote("hello"))
        self.assertEqual(values["test:truth"], TruthLabel("attacker", "R1"))
        self.assertNotIn("test:request_only", values)
        self.assertNotIn("test:never", values)

    def test_0006_set_any_on_disabled_extension_is_a_noop(self):
        self.pm.set_any(NeverEnabled, NeverEnabled(5))

        self.assertIsNone(self.pm.get_any(NeverEnabled))
        self.assertNotIn("test:never", self.pm.values())

    def test_0007_set_any_none_removes_the_value(self):
        self.pm.set_any(TruthLabel, TruthLabel("attacker", "R1"))
        self.pm.set_any(TruthLabel, None)

        self.assertIsNone(self.pm.get_any(TruthLabel))
        self.assertNotIn("test:truth", self.pm.values())

    def test_0008_set_any_stores_a_copy(self):
        label = TruthLabel("attacker", "R1")
        self.pm.set_any(TruthLabel, label)
        label.step = "R2"

        self.assertEqual(self.pm.get_any(TruthLabel), TruthLabel("attacker", "R1"))

    def test_0009_get_any_gives_full_control_over_the_stored_value(self):
        # The platform may change a stored value in place.
        self.pm.set_any(ObservedNote, ObservedNote("original"))
        self.pm.get_any(ObservedNote).text = "changed in place"

        self.assertEqual(self.md.get(ObservedNote), ObservedNote("changed in place"))


# ----------------------------------------------------------------------------------------------------------------------
# Registration of extensions
# ----------------------------------------------------------------------------------------------------------------------
class RegistrationTest(EnvironmentTestCase):
    """The environment already has the test extensions registered. Each invalid registration must fail as a whole and
    leave the set of extensions unchanged."""

    def assert_registration_fails(self, description: MetadataExtensionDescription, error: type) -> None:
        with self.assertRaises(error):
            self._env._register_metadata_extension(description, enabled=True)
        self.assertEqual(set(self.new_request_metadata().extensions()), ENABLED_EXTENSIONS)

    def test_0000_duplicate_name_fails(self):
        @dataclass
        class Other:
            x: int = 0

        self.assert_registration_fails(
            MetadataExtensionDescription(name="test:observed", version="2.0.0", description="Same name",
                                         schema=Other),
            ValueError)

    def test_0001_name_of_a_builtin_extension_fails(self):
        @dataclass
        class Other:
            x: int = 0

        self.assert_registration_fails(
            MetadataExtensionDescription(name="cyst:flow", version="1.0.0", description="Shadows a built-in",
                                         schema=Other),
            ValueError)

    def test_0002_schema_shared_with_another_extension_fails(self):
        # Extensions can be addressed by schema type, so the type must identify one extension.
        self.assert_registration_fails(
            MetadataExtensionDescription(name="test:other", version="1.0.0", description="Same schema",
                                         schema=ObservedNote),
            ValueError)

    def test_0003_schema_that_is_not_a_type_fails(self):
        self.assert_registration_fails(
            MetadataExtensionDescription(name="test:other", version="1.0.0", description="Schema is an instance",
                                         schema=ObservedNote("not a type")),
            TypeError)

    def test_0004_inheritance_by_computation_without_inherit_function_fails(self):
        @dataclass
        class Other:
            x: int = 0

        self.assert_registration_fails(
            MetadataExtensionDescription(name="test:other", version="1.0.0", description="COMPUTE, no function",
                                         schema=Other, inheritance={MessageType.RESPONSE: Inheritance.COMPUTE}),
            ValueError)

    def test_0005_valid_registration_after_a_failed_one_succeeds(self):
        @dataclass
        class Other:
            x: int = 0

        with self.assertRaises(ValueError):
            self._env._register_metadata_extension(
                MetadataExtensionDescription(name="test:other", version="1.0.0", description="COMPUTE, no function",
                                             schema=Other, inheritance={MessageType.REQUEST: Inheritance.COMPUTE}),
                enabled=True)

        self._env._register_metadata_extension(
            MetadataExtensionDescription(name="test:other", version="1.0.0", description="Now valid", schema=Other),
            enabled=True)

        self.assertTrue(self.new_request_metadata().has(Other))


# ----------------------------------------------------------------------------------------------------------------------
# PlatformInterface.create_metadata and inheritance
# ----------------------------------------------------------------------------------------------------------------------
class CreateMetadataTest(EnvironmentTestCase):

    def setUp(self) -> None:
        super().setUp()
        self.create_metadata = self._env.platform_interface.create_metadata

        self.parent = self._env.messaging.create_request(TARGET_IP, "lighttpd", self._echo)
        parent_md = PlatformMetadata.cast_from(self.parent.metadata)
        parent_md.set_any(ObservedNote, ObservedNote("parent"))
        parent_md.set_any(TruthLabel, TruthLabel("attacker", "R3"))
        parent_md.set_any(RequestOnly, RequestOnly(7))
        parent_md.set_any(HopCount, HopCount(1))

    def test_0000_fresh_metadata_has_the_enabled_extensions_and_no_values(self):
        md = self.create_metadata()

        self.assertIsInstance(md, PlatformMetadata)
        self.assertEqual(set(md.extensions()), ENABLED_EXTENSIONS)
        for schema in (ObservedNote, TruthLabel, RequestOnly, HopCount):
            self.assertIsNone(md.get_any(schema), schema.__name__)

    def test_0001_response_inherits_by_its_response_rule(self):
        md = self.create_metadata(self.parent, MessageType.RESPONSE)

        self.assertEqual(md.get_any(ObservedNote), ObservedNote("parent"))           # COPY
        self.assertEqual(md.get_any(TruthLabel), TruthLabel("attacker", "R3"))       # COPY
        self.assertIsNone(md.get_any(RequestOnly))                                   # NONE (default)
        self.assertEqual(md.get_any(HopCount), HopCount(101))                        # COMPUTE for a response

    def test_0002_request_with_a_parent_inherits_by_its_request_rule(self):
        md = self.create_metadata(self.parent, MessageType.REQUEST)

        self.assertIsNone(md.get_any(ObservedNote))                                  # NONE (not listed)
        self.assertEqual(md.get_any(TruthLabel), TruthLabel("attacker", "R3"))       # COPY
        self.assertIsNone(md.get_any(RequestOnly))                                   # NONE (default)
        self.assertEqual(md.get_any(HopCount), HopCount(2))                          # COMPUTE for a request

    def test_0003_copy_is_independent_of_the_parent(self):
        md = self.create_metadata(self.parent, MessageType.RESPONSE)
        parent_note = PlatformMetadata.cast_from(self.parent.metadata).get_any(ObservedNote)

        self.assertIsNot(md.get_any(ObservedNote), parent_note)
        parent_note.text = "changed later"
        self.assertEqual(md.get_any(ObservedNote), ObservedNote("parent"))

    def test_0004_platform_can_override_values_after_creation(self):
        md = self.create_metadata(self.parent, MessageType.RESPONSE)
        md.set_any(TruthLabel, TruthLabel("attacker", "R4"))

        self.assertEqual(md.get_any(TruthLabel), TruthLabel("attacker", "R4"))
        self.assertEqual(PlatformMetadata.cast_from(self.parent.metadata).get_any(TruthLabel),
                         TruthLabel("attacker", "R3"))

    def test_0006_a_parent_requires_the_message_type(self):
        # The child's message type selects the inheritance rule; without it, a request's child is ambiguous.
        with self.assertRaises(ValueError):
            self.create_metadata(self.parent)

    def test_0007_message_type_without_a_parent_changes_nothing(self):
        md = self.create_metadata(message_type=MessageType.SIGNAL)

        self.assertEqual(set(md.extensions()), ENABLED_EXTENSIONS)
        for schema in (ObservedNote, TruthLabel, RequestOnly, HopCount):
            self.assertIsNone(md.get_any(schema), schema.__name__)

    def test_0005_unset_parent_values_stay_unset(self):
        bare_parent = self._env.messaging.create_request(TARGET_IP, "lighttpd", self._echo)
        md = self.create_metadata(bare_parent, MessageType.RESPONSE)

        for schema in (ObservedNote, TruthLabel, RequestOnly, HopCount):
            self.assertIsNone(md.get_any(schema), schema.__name__)


# ----------------------------------------------------------------------------------------------------------------------
# Every message carries metadata, wherever the platform creates it
# ----------------------------------------------------------------------------------------------------------------------
class MessageLifecycleTest(EnvironmentTestCase):

    LABEL = TruthLabel("attacker", "step-1")

    def setUp(self) -> None:
        super().setUp()
        attacker_service = self._env.configuration.general.get_object_by_id("attacker_node.attacker", Service)
        self._attacker = self._env.configuration.service.get_service_interface(attacker_service.active_service,
                                                                              ScriptedActorControl)
        self._env.control.add_pause_on_response("attacker_node.attacker")
        self._sent = None

    def send_labelled_request(self, dst_ip: str, dst_service: str):
        """The agent labels its request through the agent-facing API, sends it, and the run ends at the response."""
        self._sent = self._attacker.execute_action(dst_ip, dst_service, self._echo, metadata={
            TruthLabel: self.LABEL,
            ObservedNote: ObservedNote("from agent"),
            RequestOnly: RequestOnly(7),
        })
        self._env.control.run()
        return self._attacker.get_last_response()

    def assert_truth_carried(self, message: Message) -> None:
        self.assertIsNotNone(message.metadata)
        self.assertEqual(PlatformMetadata.cast_from(message.metadata).get_any(TruthLabel), self.LABEL)

    def test_0000_response_from_a_service_carries_metadata(self):
        response = self.send_labelled_request(TARGET_IP, "lighttpd")

        self.assertEqual(response.status.value, StatusValue.SUCCESS)
        self.assert_truth_carried(response)
        self.assertEqual(response.metadata.get(ObservedNote), ObservedNote("from agent"))
        self.assertIsNone(response.metadata.get(RequestOnly))

    def test_0001_sending_keeps_the_metadata_the_agent_wrote(self):
        self.send_labelled_request(TARGET_IP, "lighttpd")

        self.assert_truth_carried(self._sent)
        self.assertEqual(self._sent.metadata.get(RequestOnly), RequestOnly(7))

    def test_0002_error_response_from_a_node_carries_metadata(self):
        response = self.send_labelled_request(TARGET_IP, "nonexistent")

        self.assertEqual(response.status.origin, StatusOrigin.NODE)
        self.assertEqual(response.status.value, StatusValue.ERROR)
        self.assert_truth_carried(response)

    def test_0003_failure_response_from_a_router_carries_metadata(self):
        response = self.send_labelled_request(UNROUTABLE_IP, "lighttpd")

        self.assertEqual(response.status.origin, StatusOrigin.NETWORK)
        self.assertEqual(response.status.value, StatusValue.FAILURE)
        self.assert_truth_carried(response)

    def test_0004_a_signal_carries_no_metadata(self):
        # Metadata are observables, and a signal has nothing observable
        signal = self._env.messaging.create_signal("test", ComponentState.RUNNING, "test")

        self.assertFalse(hasattr(signal, "metadata"))

    def test_0005_a_timeout_carries_no_metadata(self):
        received: List[Message] = []

        def on_timeout(message: Message) -> None:
            received.append(message)

        async def run(messaging: EnvironmentMessaging, resources: EnvironmentResources) -> None:
            resources.clock.timeout(on_timeout, secs(1))

        self._attacker.set_run_callback(run)
        self._env.control.run()

        self.assertEqual(len(received), 1)
        self.assertFalse(hasattr(received[0], "metadata"))

    def test_0006_reusing_a_label_object_does_not_relabel_earlier_requests(self):
        # The easy slip in a scenario script: one label object, updated between actions.
        label = TruthLabel("attacker", "R1")
        first = self._attacker.execute_action(TARGET_IP, "lighttpd", self._echo, metadata={TruthLabel: label})
        label.step = "R2"
        second = self._attacker.execute_action(TARGET_IP, "lighttpd", self._echo, metadata={TruthLabel: label})

        self.assertEqual(PlatformMetadata.cast_from(first.metadata).get_any(TruthLabel), TruthLabel("attacker", "R1"))
        self.assertEqual(PlatformMetadata.cast_from(second.metadata).get_any(TruthLabel), TruthLabel("attacker", "R2"))

    # Sealing
    def assert_sealed(self, message: Message) -> None:
        for extension, value in ((ObservedNote, ObservedNote("later")), (TruthLabel, TruthLabel("someone else")),
                                 (ObservedNote, None)):
            with self.subTest(extension=extension, value=value):
                with self.assertRaisesRegex(RuntimeError, "sealed"):
                    message.metadata.set(extension, value)

    def test_0007_a_request_is_sealed_once_sent(self):
        request = self._attacker.execute_action(TARGET_IP, "lighttpd", self._echo,
                                                metadata={ObservedNote: ObservedNote("from agent")})
        self.departed()

        self.assert_sealed(request)
        # Reading is unaffected, and so are the values.
        self.assertEqual(request.metadata.get(ObservedNote), ObservedNote("from agent"))

    def test_0008_an_unsent_request_is_not_sealed(self):
        request = self._env.messaging.create_request(TARGET_IP, "lighttpd", self._echo)
        request.metadata.set(ObservedNote, ObservedNote("before sending"))

        self.assertEqual(request.metadata.get(ObservedNote), ObservedNote("before sending"))

    def test_0009_a_response_of_a_service_is_sealed(self):
        response = self.send_labelled_request(TARGET_IP, "lighttpd")

        self.assertEqual(response.status.value, StatusValue.SUCCESS)
        self.assert_sealed(response)

    def test_0010_a_response_of_the_platform_is_sealed(self):
        for target, service in ((TARGET_IP, "nonexistent"), (UNROUTABLE_IP, "lighttpd")):
            with self.subTest(target=target, service=service):
                self.assert_sealed(self.send_labelled_request(target, service))

    def test_0011_the_platform_can_still_write(self):
        self.send_labelled_request(TARGET_IP, "lighttpd")
        metadata = PlatformMetadata.cast_from(self._sent.metadata)

        metadata.set_any(ObservedNote, ObservedNote("by the platform"))
        metadata.set_any(TruthLabel, TruthLabel("platform"))

        self.assertEqual(metadata.get(ObservedNote), ObservedNote("by the platform"))
        self.assertEqual(metadata.get_any(TruthLabel), TruthLabel("platform"))


# ----------------------------------------------------------------------------------------------------------------------
# The built-in extensions, which replace the former fixed fields
# ----------------------------------------------------------------------------------------------------------------------
class BuiltinExtensionsTest(EnvironmentTestCase):

    register_test_extensions = False

    def setUp(self) -> None:
        super().setUp()
        self.request = self._env.messaging.create_request(TARGET_IP, "lighttpd", self._echo)
        self.md = self.request.metadata

    def test_0000_builtins_are_enabled_without_any_registration(self):
        self.assertEqual(set(self.md.extensions()), BUILTIN_EXTENSIONS)

    def test_0001_flow_round_trip(self):
        flow = FlowMetadata(src_ip=IPAddress("10.0.0.1"), dst_ip=IPAddress("10.0.0.2"), dst_service="lighttpd",
                            flows=[])
        self.md.set(FlowMetadata, flow)

        self.assertEqual(self.md.get(FlowMetadata), flow)
        self.assertEqual(self.md.get("cyst:flow"), flow)

    def test_0002_flow_schema_has_the_network_fields(self):
        self.assertEqual({f.name for f in fields(FlowMetadata)}, {"src_ip", "dst_ip", "dst_service", "flows"})

    def test_0003_former_fixed_fields_are_gone(self):
        for name in ("src_ip", "dst_ip", "dst_service", "event", "flows"):
            with self.subTest(field=name):
                self.assertFalse(hasattr(self.md, name))

    def test_0004_metadata_cannot_be_replaced_through_the_api(self):
        # Replacing the container would discard hidden values. Platforms create messages with metadata already
        # attached; nobody swaps it afterwards.
        self.assertFalse(hasattr(Message, "set_metadata"))


# ----------------------------------------------------------------------------------------------------------------------
# Step 2: loading from entry points and enabling
# ----------------------------------------------------------------------------------------------------------------------
@dataclass
class DefaultOn:
    x: int = 0


# A plugin extension that asks to be enabled without configuration, like the built-ins do.
default_on_description = MetadataExtensionDescription(
    name="test:default_on", version="1.0.0", description="Enabled by default", schema=DefaultOn,
    enabled_by_default=True
)


@dataclass
class FakeEntryPoint:
    """Stands in for importlib.metadata.EntryPoint: the resolution reads its name and value, and calls load()."""
    name: str
    target: Any

    @property
    def value(self) -> str:
        return f"tests:{self.name}"

    def load(self) -> Any:
        return self.target


METADATA_EXTENSIONS_GROUP = "cyst.metadata_extensions"
ENV_VARIABLE = "CYST_METADATA_EXTENSIONS"


class ExtensionLoadingTestCase(unittest.TestCase):
    """Creates environments whose `cyst.metadata_extensions` entry points are replaced, so the tests don't depend on
    what is installed. Other entry-point groups are untouched."""

    def setUp(self) -> None:
        self._env: Optional[Environment] = None

    def tearDown(self) -> None:
        if self._env:
            self._env.control.cleanup(force=True)
            self._env.control.commit()

    @staticmethod
    def entry_points_with(extensions: List[FakeEntryPoint], keep_installed: bool):
        def lookup(group: str):
            if group != METADATA_EXTENSIONS_GROUP:
                return entry_points(group=group)
            installed = list(entry_points(group=group)) if keep_installed else []
            return installed + extensions
        return lookup

    def create(self, extensions: List[FakeEntryPoint], keep_installed: bool = True,
               env_variable: Optional[str] = None) -> Environment:
        variables = {ENV_VARIABLE: env_variable} if env_variable is not None else {}
        with mock.patch.dict(os.environ, variables), \
             mock.patch("cyst.core.environment.plugins.entry_points",
                        side_effect=self.entry_points_with(extensions, keep_installed)):
            return Environment.create()

    def start(self, env: Environment, *config) -> Metadata:
        """Configures and initializes the environment and returns the metadata of a fresh request."""
        env.configure(*create_configuration(), *config)
        self._env = env
        env.control.init()
        echo = env.resources.action_store.get("cyst:test:echo_success")
        return env.messaging.create_request(TARGET_IP, "lighttpd", echo).metadata


class EntryPointLoadingTest(ExtensionLoadingTestCase):

    def test_0000_extensions_are_loaded_from_entry_points(self):
        env = self.create([FakeEntryPoint("test_default_on", default_on_description)])
        md = self.start(env)

        self.assertIn(ExtensionInfo("test:default_on", Visibility.OBSERVABLE), md.extensions())

    def test_0001_builtins_are_registered_only_through_entry_points(self):
        # With nothing in the group, not even the built-ins exist: core doesn't hard-code them.
        env = self.create([], keep_installed=False)
        md = self.start(env)

        self.assertEqual(md.extensions(), [])
        self.assertFalse(md.has("cyst:flow"))

    def test_0002_plugin_extensions_are_disabled_by_default(self):
        env = self.create([FakeEntryPoint("test_observed", observed_description)])
        md = self.start(env)

        self.assertFalse(md.has("test:observed"))
        self.assertNotIn("test:observed", [info.name for info in md.extensions()])

    def test_0003_duplicate_name_across_entry_points_fails(self):
        @dataclass
        class Other:
            x: int = 0

        duplicate = MetadataExtensionDescription(name="test:observed", version="2.0.0", description="Same name",
                                                 schema=Other)
        with self.assertRaises(PluginResolutionError):
            self.create([FakeEntryPoint("test_observed", observed_description),
                         FakeEntryPoint("test_observed_again", duplicate)])

    def test_0004_entry_point_of_another_type_fails(self):
        with self.assertRaises(PluginResolutionError):
            self.create([FakeEntryPoint("test_broken", "not a description")])


class ConfigurationEnablingTest(ExtensionLoadingTestCase):

    def test_0000_configuration_enables_a_plugin_extension(self):
        env = self.create([FakeEntryPoint("test_observed", observed_description)])
        md = self.start(env, MetadataConfig(extensions=[MetadataExtensionConfig(extension="test:observed")]))

        self.assertTrue(md.has("test:observed"))

    def test_0001_configuration_disables_a_default_on_extension(self):
        env = self.create([FakeEntryPoint("test_default_on", default_on_description)])
        md = self.start(env, MetadataConfig(extensions=[
            MetadataExtensionConfig(extension="test:default_on", enabled=False)
        ]))

        self.assertFalse(md.has("test:default_on"))

    def test_0002_enabling_an_extension_that_is_not_installed_fails(self):
        env = self.create([])
        self._env = env

        with self.assertRaises(ValueError):
            env.configure(*create_configuration(),
                          MetadataConfig(extensions=[MetadataExtensionConfig(extension="test:missing")]))
        self._env = None    # not initialized, nothing to commit

    def test_0003_disabling_an_extension_that_is_not_installed_is_ignored(self):
        # A scenario can switch off an extension it knows of, without requiring it to be installed.
        env = self.create([])
        md = self.start(env, MetadataConfig(extensions=[MetadataExtensionConfig(extension="test:missing", enabled=False)]))

        self.assertFalse(md.has("test:missing"))


class EnvironmentVariableEnablingTest(ExtensionLoadingTestCase):

    def test_0000_variable_enables_the_listed_extensions(self):
        env = self.create([FakeEntryPoint("test_observed", observed_description),
                           FakeEntryPoint("test_truth", truth_description)],
                          env_variable="test:observed, test:truth")
        md = self.start(env)

        self.assertTrue(md.has("test:observed"))
        self.assertTrue(md.has("test:truth"))

    def test_0001_variable_takes_precedence_over_configuration(self):
        env = self.create([FakeEntryPoint("test_observed", observed_description)], env_variable="test:observed")
        md = self.start(env, MetadataConfig(extensions=[MetadataExtensionConfig(extension="test:observed", enabled=False)]))

        self.assertTrue(md.has("test:observed"))

    def test_0002_variable_naming_an_extension_that_is_not_installed_fails(self):
        with self.assertRaises(ValueError):
            self.create([], env_variable="test:missing")

    def test_0003_empty_variable_changes_nothing(self):
        env = self.create([FakeEntryPoint("test_observed", observed_description)], env_variable="")
        md = self.start(env)

        self.assertFalse(md.has("test:observed"))


# ----------------------------------------------------------------------------------------------------------------------
# Step 3: metadata providers
# ----------------------------------------------------------------------------------------------------------------------
@dataclass
class Accumulated:
    items: List[str] = field(default_factory=list)


# Observable, combines values instead of replacing them.
accumulated_description = MetadataExtensionDescription(
    name="test:accumulated", version="1.0.0", description="Merged across writers", schema=Accumulated,
    merge=lambda existing, new: Accumulated(existing.items + new.items)
)


class RecordingProvider(MetadataProvider):
    """Writes the given values and records what it was called with and what it could read."""

    def __init__(self, writes: Dict[Union[str, type], Any]) -> None:
        self.writes = writes
        self.calls: List[Tuple[str, MessageType]] = []
        self.read_truth: List[Optional[TruthLabel]] = []

    async def set_metadata(self, action, message, metadata) -> None:
        self.calls.append((action.id, message.type))
        self.read_truth.append(metadata.get(TruthLabel))
        for extension, value in self.writes.items():
            metadata.set(extension, value)


class MetadataProviderTest(EnvironmentTestCase):

    LABEL = TruthLabel("attacker", "step-1")

    def setUp(self) -> None:
        super().setUp()
        self._env._register_metadata_extension(accumulated_description, enabled=True)

        attacker_service = self._env.configuration.general.get_object_by_id("attacker_node.attacker", Service)
        self._attacker = self._env.configuration.service.get_service_interface(attacker_service.active_service,
                                                                              ScriptedActorControl)

    def add_provider(self, namespace: str, provides: List[str], writes: Dict[Union[str, type], Any]) \
            -> RecordingProvider:
        provider = RecordingProvider(writes)
        # Bypassing private guards, like the extensions above. Entry-point loading is tested separately below.
        self._env._register_metadata_provider(MetadataProviderDescription(
            namespace=namespace, version="0.7.0", description="Test provider", creation_fn=lambda: provider, provides=provides
        ))
        return provider

    def send(self, metadata: Optional[Dict[Union[str, type], Any]] = None) -> Metadata:
        """Sends the echo action from the attacker. Providers run when it departs; no simulation run is needed."""
        sent = self._attacker.execute_action(TARGET_IP, "lighttpd", self._echo, metadata=metadata).metadata
        self.departed()
        return sent

    def test_0000_provider_sets_values_on_the_sent_request(self):
        self.add_provider("cyst:test", ["test:observed"], {ObservedNote: ObservedNote("from provider")})

        md = self.send()

        self.assertEqual(md.get(ObservedNote), ObservedNote("from provider"))

    def test_0001_provider_receives_the_action_and_the_message(self):
        provider = self.add_provider("cyst:test", ["test:observed"], {})

        self.send()

        self.assertEqual(provider.calls, [("cyst:test:echo_success", MessageType.REQUEST)])

    def test_0002_provider_for_another_namespace_is_not_called(self):
        provider = self.add_provider("fr", ["test:observed"], {})

        self.send()

        self.assertEqual(provider.calls, [])

    def test_0003_provider_whose_extensions_are_all_disabled_is_not_called(self):
        provider = self.add_provider("cyst:test", ["test:never"], {})

        self.send()

        self.assertEqual(provider.calls, [])

    def test_0004_provider_with_one_enabled_extension_is_called(self):
        provider = self.add_provider("cyst:test", ["test:never", "test:observed"], {})

        self.send()

        self.assertEqual(len(provider.calls), 1)

    def test_0005_provider_declaring_only_unknown_extensions_is_not_called(self):
        # An extension that isn't installed counts as disabled: the provider's plugin can be present without it.
        provider = self.add_provider("cyst:test", ["test:missing"], {})

        self.send()

        self.assertEqual(provider.calls, [])

    def test_0006_provider_without_declared_extensions_is_not_called(self):
        provider = self.add_provider("cyst:test", [], {})

        self.send()

        self.assertEqual(provider.calls, [])

    def test_0007_writing_an_undeclared_extension_is_a_fault(self):
        # The provider runs in the message's departure, not in the agent's send_message(): its mistake ends the run
        self.add_provider("cyst:test", ["test:observed"], {RequestOnly: RequestOnly(1)})
        self._attacker.execute_action(TARGET_IP, "lighttpd", self._echo)

        _, state, info = self._env.control.run()

        self.assertEqual(state, EnvironmentState.TERMINATED)
        self.assertIsInstance(info.termination.exception, ValueError)

    def test_0008_provider_reads_hidden_extensions_as_none(self):
        # Providers model observations, so they get the agent-level view.
        provider = self.add_provider("cyst:test", ["test:observed"], {})

        self.send(metadata={TruthLabel: self.LABEL})

        self.assertEqual(provider.read_truth, [None])

    def test_0009_provider_can_write_a_declared_hidden_extension(self):
        self.add_provider("cyst:test", ["test:truth"], {TruthLabel: self.LABEL})

        md = self.send()

        self.assertEqual(PlatformMetadata.cast_from(md).get_any(TruthLabel), self.LABEL)

    def test_0010_merge_combines_the_values_of_two_providers(self):
        self.add_provider("cyst", ["test:accumulated"], {Accumulated: Accumulated(["first"])})
        self.add_provider("cyst:test", ["test:accumulated"], {Accumulated: Accumulated(["second"])})

        md = self.send()

        self.assertEqual(md.get(Accumulated), Accumulated(["first", "second"]))

    def test_0011_without_merge_the_later_provider_wins(self):
        self.add_provider("cyst", ["test:observed"], {ObservedNote: ObservedNote("first")})
        self.add_provider("cyst:test", ["test:observed"], {ObservedNote: ObservedNote("second")})

        md = self.send()

        self.assertEqual(md.get(ObservedNote), ObservedNote("second"))

    def test_0012_merge_includes_a_value_set_before_sending(self):
        self.add_provider("cyst:test", ["test:accumulated"], {Accumulated: Accumulated(["provider"])})

        md = self.send(metadata={Accumulated: Accumulated(["agent"])})

        self.assertEqual(md.get(Accumulated), Accumulated(["agent", "provider"]))

    def test_0013_agents_writing_directly_do_not_merge(self):
        # Merging is about several providers contributing to one message. An agent's own set() replaces.
        md = self.new_request_metadata()
        md.set(Accumulated, Accumulated(["first"]))
        md.set(Accumulated, Accumulated(["second"]))

        self.assertEqual(md.get(Accumulated), Accumulated(["second"]))


class WaitingProvider(MetadataProvider):
    """A provider that awaits something before it writes, e.g., a lookup in an external database."""

    def __init__(self, env: Environment, wait) -> None:
        self.env = env
        self.wait = wait
        self.times: List[Tuple[float, float]] = []

    async def set_metadata(self, action, message, metadata) -> None:
        before = self.env.resources.clock.current_time()
        await self.wait(self.env)
        self.times.append((before, self.env.resources.clock.current_time()))
        metadata.set(ObservedNote, ObservedNote("looked up"))


class AsyncProviderTest(EnvironmentTestCase):

    def run_with(self, wait) -> Tuple[WaitingProvider, Message]:
        provider = WaitingProvider(self._env, wait)
        self._env._register_metadata_provider(MetadataProviderDescription(
            namespace="cyst:test", version="0.7.0", description="Test provider", creation_fn=lambda: provider,
            provides=["test:observed"]))
        attacker_service = self._env.configuration.general.get_object_by_id("attacker_node.attacker", Service)
        attacker = self._env.configuration.service.get_service_interface(attacker_service.active_service,
                                                                        ScriptedActorControl)
        request = attacker.execute_action(TARGET_IP, "lighttpd", self._echo)
        self.assertEqual(self._env.control.run()[1], EnvironmentState.COMPLETED)
        return provider, request

    def test_0000_a_foreign_wait_keeps_the_time_of_sending(self):
        async def wait(env):
            await asyncio.sleep(0.05)

        provider, request = self.run_with(wait)

        # The request departs at once, at the time of sending; the response, which carries the same action, likewise
        self.assertEqual(provider.times[0], (0.0, 0.0))
        self.assertEqual(provider.times[1][0], provider.times[1][1])
        self.assertEqual(request.metadata.get(ObservedNote), ObservedNote("looked up"))

    def test_0001_an_operation_with_a_duration_delays_the_departure(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        table = Path(directory.name) / "mapping.txt"
        table.write_text("mapping")

        async def wait(env):
            await env.resources.external.fetch(table.as_uri(), duration=secs(2))

        provider, request = self.run_with(wait)

        # The request departs 2 later; so does the response
        self.assertEqual(provider.times[0], (0.0, 2.0))
        self.assertAlmostEqual(provider.times[1][1] - provider.times[1][0], 2.0)
        self.assertEqual(request.metadata.get(ObservedNote), ObservedNote("looked up"))


class MetadataProviderLoadingTest(unittest.TestCase):

    def test_0000_provider_from_an_entry_point_keeps_its_declared_extensions(self):
        provider = RecordingProvider({ObservedNote: ObservedNote("from entry point")})
        description = MetadataProviderDescription(namespace="cyst:test", version="0.7.0", description="Test provider",
                                                  creation_fn=lambda: provider, provides=["test:observed"])

        def lookup(group: str):
            if group == "cyst.metadata_providers":
                return [FakeEntryPoint("test_provider", description)]
            return entry_points(group=group)

        with mock.patch("cyst.core.environment.plugins.entry_points", side_effect=lookup):
            env = Environment.create()
        env._register_metadata_extension(observed_description, enabled=True)
        env.configure(*create_configuration())
        env.control.init()

        attacker_service = env.configuration.general.get_object_by_id("attacker_node.attacker", Service)
        attacker = env.configuration.service.get_service_interface(attacker_service.active_service,
                                                                   ScriptedActorControl)
        echo = env.resources.action_store.get("cyst:test:echo_success")
        md = attacker.execute_action(TARGET_IP, "lighttpd", echo).metadata
        departed(env)

        self.assertEqual(len(provider.calls), 1)
        self.assertEqual(md.get(ObservedNote), ObservedNote("from entry point"))

        env.control.cleanup(force=True)
        env.control.commit()


if __name__ == '__main__':
    unittest.main()
