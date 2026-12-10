"""
Tracking: the simulation's own records in the data store, as opposed to cyst-core's write-only record of the run.

- `EnvironmentInfrastructure.tracking` lets behavioral models (and applications using CYST) track entries and read
  them back,
- cyst-core adds the simulation time and, on request, copies values of metadata extensions of a linked message, hidden
  ones included, so that no one outside cyst-core reads hidden values during the run,
- the data store backends store the entries,
- serialization: `ip_field` and `flags_field` helpers for pyserde, and the built-in `cyst:flow` following them.
"""
import os
import tempfile
import unittest
from dataclasses import dataclass, field
from typing import List, Optional
from unittest import mock

from netaddr import IPAddress
from serde import serde, to_dict, from_dict

from cyst.api.configuration import NodeConfig, PassiveServiceConfig, AccessLevel, InterfaceConfig, IPNetwork
from cyst.api.environment.environment import Environment
from cyst.api.environment.message import Request
from cyst.api.environment.stores import TrackedEntry
from cyst.api.logic.metadata import MetadataExtensionDescription, Visibility, FlowMetadata, Flow, FlowDirection, \
    TCPFlags, Protocol
from cyst.api.utils.duration import secs
from cyst.api.utils.serialization import ip_field, flags_field

TARGET_IP = "10.0.0.2"


@serde
@dataclass
class EvidenceEvent:
    """A tracked entry, like a behavioral model would define one."""
    component: str
    observed_ip: Optional[IPAddress] = ip_field(default=None)
    lines: List[str] = field(default_factory=list)


@dataclass
class Truth:
    actor: str = ""


@dataclass
class NeverEnabled:
    x: int = 0


truth_description = MetadataExtensionDescription(
    name="test:truth", version="1.0.0", description="Hidden ground truth", schema=Truth, visibility=Visibility.HIDDEN
)

never_description = MetadataExtensionDescription(
    name="test:never", version="1.0.0", description="Registered but disabled", schema=NeverEnabled
)


def create_configuration() -> List:
    return [
        NodeConfig(
            active_services=[],
            passive_services=[
                PassiveServiceConfig(name="lighttpd", owner="www", version="1.4.62", access_level=AccessLevel.LIMITED,
                                     local=False),
            ],
            shell="",
            traffic_processors=[],
            interfaces=[InterfaceConfig(IPAddress(TARGET_IP), IPNetwork("10.0.0.0/24"))],
            name="target",
        )
    ]


class EnvironmentTestCase(unittest.TestCase):

    environment_variables = {}

    def setUp(self) -> None:
        with mock.patch.dict(os.environ, self.environment_variables):
            self._env = Environment.create()
        # Bypassing private guards, like test_metadata.py does.
        self._env._register_metadata_extension(truth_description, enabled=True)
        self._env._register_metadata_extension(never_description, enabled=False)
        self._env.configure(*create_configuration())
        self._env.control.init()
        self._committed = False

    def tearDown(self) -> None:
        if not self._committed:
            self._env.control.cleanup(force=True)
            self._env.control.commit()

    def labelled_request(self) -> Request:
        echo = self._env.resources.action_store.get("cyst:test:echo_success")
        request = self._env.messaging.create_request(TARGET_IP, "lighttpd", echo)
        request.metadata.set("test:truth", Truth(actor="attacker"))
        request.metadata.set("cyst:flow", FlowMetadata(src_ip=IPAddress("10.200.0.17")))
        return request


# ----------------------------------------------------------------------------------------------------------------------
# Tracking
# ----------------------------------------------------------------------------------------------------------------------
class TrackingTest(EnvironmentTestCase):

    def test_0000_nothing_is_tracked_at_start(self):
        self.assertEqual(self._env.infrastructure.tracking.tracked("test:evidence"), [])

    def test_0001_tracked_entries_are_read_back(self):
        tracking = self._env.infrastructure.tracking
        tracking.track("test:evidence", EvidenceEvent("kube_api"))
        tracking.track("test:evidence", EvidenceEvent("rancher"))

        entries = tracking.tracked("test:evidence")

        self.assertEqual([e.entry for e in entries], [EvidenceEvent("kube_api"), EvidenceEvent("rancher")])
        self.assertTrue(all(isinstance(e, TrackedEntry) for e in entries))
        self.assertTrue(all(e.category == "test:evidence" for e in entries))

    def test_0002_categories_are_separate(self):
        tracking = self._env.infrastructure.tracking
        tracking.track("test:evidence", EvidenceEvent("kube_api"))
        tracking.track("test:other", "something else")

        self.assertEqual([e.entry for e in tracking.tracked("test:evidence")], [EvidenceEvent("kube_api")])
        self.assertEqual([e.entry for e in tracking.tracked("test:other")], ["something else"])

    def test_0003_simulation_time_is_added(self):
        self._env.infrastructure.tracking.track("test:evidence", EvidenceEvent("kube_api"))

        entry = self._env.infrastructure.tracking.tracked("test:evidence")[0]
        self.assertEqual(entry.time, self._env.resources.clock.current_time())

    def test_0004_entry_is_a_copy(self):
        # Like metadata: tracking stores a snapshot, so later changes of the object don't rewrite history.
        event = EvidenceEvent("kube_api", lines=["first"])
        self._env.infrastructure.tracking.track("test:evidence", event)
        event.lines.append("second")

        self.assertEqual(self._env.infrastructure.tracking.tracked("test:evidence")[0].entry.lines, ["first"])

    def test_0005_entries_are_in_the_data_store(self):
        # Tracking adds time and metadata, the data store backend stores the result.
        self._env.infrastructure.tracking.track("test:evidence", EvidenceEvent("kube_api"))

        self.assertEqual(self._env.infrastructure.data_store.tracked("test:evidence"),
                         self._env.infrastructure.tracking.tracked("test:evidence"))


# ----------------------------------------------------------------------------------------------------------------------
# Linked messages and their metadata
# ----------------------------------------------------------------------------------------------------------------------
class LinkedMessageTest(EnvironmentTestCase):

    def test_0000_entry_without_a_message(self):
        self._env.infrastructure.tracking.track("test:evidence", EvidenceEvent("kube_api"))

        entry = self._env.infrastructure.tracking.tracked("test:evidence")[0]
        self.assertIsNone(entry.message_id)
        self.assertEqual(entry.metadata, {})

    def test_0001_linked_message_without_metadata(self):
        request = self.labelled_request()
        self._env.infrastructure.tracking.track("test:evidence", EvidenceEvent("kube_api"), message=request)

        entry = self._env.infrastructure.tracking.tracked("test:evidence")[0]
        self.assertEqual(entry.message_id, request.id)
        self.assertEqual(entry.metadata, {})

    def test_0002_named_extensions_are_copied_hidden_included(self):
        request = self.labelled_request()
        self._env.infrastructure.tracking.track("test:evidence", EvidenceEvent("kube_api"), message=request,
                                                metadata=["test:truth", "cyst:flow"])

        entry = self._env.infrastructure.tracking.tracked("test:evidence")[0]
        self.assertEqual(entry.metadata, {"test:truth": Truth(actor="attacker"),
                                          "cyst:flow": FlowMetadata(src_ip=IPAddress("10.200.0.17"))})

    def test_0003_only_named_extensions_are_copied(self):
        request = self.labelled_request()
        self._env.infrastructure.tracking.track("test:evidence", EvidenceEvent("kube_api"), message=request,
                                                metadata=["test:truth"])

        entry = self._env.infrastructure.tracking.tracked("test:evidence")[0]
        self.assertEqual(entry.metadata, {"test:truth": Truth(actor="attacker")})

    def test_0004_copied_values_are_copies(self):
        request = self.labelled_request()
        self._env.infrastructure.tracking.track("test:evidence", EvidenceEvent("kube_api"), message=request,
                                                metadata=["test:truth"])
        request.metadata.set("test:truth", Truth(actor="someone else"))

        entry = self._env.infrastructure.tracking.tracked("test:evidence")[0]
        self.assertEqual(entry.metadata["test:truth"], Truth(actor="attacker"))

    def test_0005_unset_disabled_and_unknown_extensions_are_skipped(self):
        # The same leniency as Metadata.set: a model can name extensions that a particular run doesn't have.
        echo = self._env.resources.action_store.get("cyst:test:echo_success")
        request = self._env.messaging.create_request(TARGET_IP, "lighttpd", echo)
        self._env.infrastructure.tracking.track("test:evidence", EvidenceEvent("kube_api"), message=request,
                                                metadata=["test:truth", "test:never", "test:not_installed"])

        entry = self._env.infrastructure.tracking.tracked("test:evidence")[0]
        self.assertEqual(entry.metadata, {})

    def test_0006_naming_extensions_without_a_message_fails(self):
        with self.assertRaises(ValueError):
            self._env.infrastructure.tracking.track("test:evidence", EvidenceEvent("kube_api"),
                                                    metadata=["test:truth"])


# ----------------------------------------------------------------------------------------------------------------------
# Backends
# ----------------------------------------------------------------------------------------------------------------------
class SqliteTestCase(EnvironmentTestCase):

    batch = False

    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.environment_variables = {
            "CYST_DATA_BACKEND": "sqlite",
            "CYST_DATA_BACKEND_PARAMS": "path," + os.path.join(self._dir.name, "cyst.db"),
        }
        if self.batch:
            self.environment_variables["CYST_DATA_BATCH_STORAGE"] = "1"
        super().setUp()

    def tearDown(self) -> None:
        super().tearDown()
        self._dir.cleanup()


class SqliteTrackingTest(SqliteTestCase):
    """SQLite keeps tracked entries only for the duration of the process, until storing them is designed."""

    def test_0000_tracked_entries_are_read_back(self):
        self._env.infrastructure.tracking.track("test:evidence", EvidenceEvent("kube_api"))

        self.assertEqual([e.entry for e in self._env.infrastructure.tracking.tracked("test:evidence")],
                         [EvidenceEvent("kube_api")])


class BatchTrackingTest(SqliteTestCase):
    """With batch storage, the run writes into memory and cyst-core copies it into the backend at commit."""

    batch = True

    def test_0000_tracked_entries_survive_commit(self):
        request = self.labelled_request()
        self._env.infrastructure.tracking.track("test:evidence", EvidenceEvent("kube_api"), message=request,
                                                metadata=["test:truth"])

        self._env.control.cleanup(force=True)
        self._env.control.commit()
        self._committed = True

        entry = self._env.infrastructure.tracking.tracked("test:evidence")[0]
        self.assertEqual(entry.entry, EvidenceEvent("kube_api"))
        self.assertEqual(entry.metadata, {"test:truth": Truth(actor="attacker")})


# ----------------------------------------------------------------------------------------------------------------------
# Serialization
# ----------------------------------------------------------------------------------------------------------------------
@serde
@dataclass
class WithHelpers:
    ip: Optional[IPAddress] = ip_field(default=None)
    flags: TCPFlags = flags_field(TCPFlags, default=TCPFlags.S)


class SerializationTest(unittest.TestCase):

    def test_0000_ip_field_round_trips(self):
        value = WithHelpers(ip=IPAddress("10.200.0.17"))

        self.assertEqual(to_dict(value)["ip"], "10.200.0.17")
        self.assertEqual(from_dict(WithHelpers, to_dict(value)), value)

    def test_0001_ip_field_keeps_none(self):
        self.assertEqual(from_dict(WithHelpers, to_dict(WithHelpers())), WithHelpers())

    def test_0002_flags_field_round_trips(self):
        value = WithHelpers(flags=TCPFlags.S | TCPFlags.A)

        self.assertEqual(from_dict(WithHelpers, to_dict(value)), value)

    def test_0003_tracked_entry_round_trips(self):
        event = EvidenceEvent("rancher_ingress", observed_ip=IPAddress("10.10.0.20"), lines=["GET /k8s/clusters"])

        self.assertEqual(from_dict(EvidenceEvent, to_dict(event)), event)

    def test_0004_flow_metadata_round_trips(self):
        # The built-in cyst:flow follows the guidance it gives to plugins.
        flow = FlowMetadata(src_ip=IPAddress("10.200.0.17"), dst_ip=IPAddress("10.20.0.10"), dst_service="kube_api",
                            flows=[Flow(id="1", direction=FlowDirection.REQUEST, packet_count=12, duration=secs(3),
                                        flags=TCPFlags.S | TCPFlags.A, protocol=Protocol.TCP)])

        self.assertEqual(from_dict(FlowMetadata, to_dict(flow)), flow)

    def test_0005_empty_flow_metadata_round_trips(self):
        self.assertEqual(from_dict(FlowMetadata, to_dict(FlowMetadata())), FlowMetadata())


if __name__ == '__main__':
    unittest.main()
