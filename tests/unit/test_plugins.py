"""
The resolution of plugins: which entry points are kept, filtered out by platform, or refused, both without an
environment (`EnvironmentPlugins.resolve()`) and as an environment is created. A refused plugin stops the creation.

The tests add fake entry points to the installed ones, so that they don't depend on what else is installed.
"""
import unittest

from dataclasses import dataclass
from importlib.metadata import entry_points
from pathlib import Path
from typing import Any, Callable, Dict, List
from unittest import mock

from cyst.api.environment.environment import Environment
from cyst.api.environment.platform_specification import PlatformSpecification, PlatformType
from cyst.api.environment.plugins import PluginOutcome, PluginReport, PluginResolutionError, EnvironmentPlugins, \
    PluginDescription
from cyst.api.host.service import ActiveServiceDescription
from cyst.api.logic.behavioral_model import BehavioralModelDescription
from cyst.api.environment.errors import ConfigurationError


SIMULATED = PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST")
REAL_TIME = PlatformSpecification(PlatformType.REAL_TIME, "CYST")


@dataclass
class FakeEntryPoint:
    """Stands in for importlib.metadata.EntryPoint. `load` builds the record, as importing a plugin's module does."""
    name: str
    build: Callable[[], Any]

    @property
    def value(self) -> str:
        return f"tests.plugins:{self.name}"

    def load(self) -> Any:
        return self.build()


def never_called(*args):
    raise AssertionError("Resolving plugins must not construct anything.")


def service(name: str, **fields) -> ActiveServiceDescription:
    record = dict(name=name, version="1.0.0", description="A test service", creation_fn=never_called,
                  required_capabilities=frozenset())
    record.update(fields)
    return ActiveServiceDescription(**record)


def model(namespace: str, platform) -> BehavioralModelDescription:
    return BehavioralModelDescription(namespace=namespace, version="1.0.0", description="A test model",
                                      creation_fn=never_called, platform=platform)


class PluginTestCase(unittest.TestCase):

    @staticmethod
    def added(extra: Dict[str, List[FakeEntryPoint]]):
        def lookup(group: str):
            return list(entry_points(group=group)) + extra.get(group, [])
        return mock.patch("cyst.core.environment.plugins.entry_points", side_effect=lookup)

    def resolve(self, extra: Dict[str, List[FakeEntryPoint]], platform=None) -> PluginReport:
        with self.added(extra):
            return EnvironmentPlugins.resolve(platform)

    def entry(self, report: PluginReport, group: str, name: str):
        [entry] = [e for e in report.entries[group] if e.entry_point.startswith(f"{name} = ")]
        return entry


class ResolutionTest(PluginTestCase):

    def test_0000_the_installed_plugins_are_kept(self):
        report = EnvironmentPlugins.resolve()

        self.assertIsNone(report.platform)
        self.assertEqual(set(report.entries), {"cyst.platforms", "cyst.data_stores", "cyst.metadata_providers",
                                               "cyst.metadata_extensions", "cyst.services", "cyst.models",
                                               "cyst.deployment_hooks", "cyst.translators", "cyst.resources"})
        for group, entries in report.entries.items():
            for entry in entries:
                with self.subTest(entry=entry.entry_point):
                    self.assertEqual(entry.outcome, PluginOutcome.KEPT, entry.reason)
        services = [e.description.name for e in report.entries["cyst.services"]]
        self.assertIn("scripted_actor", services)

    def test_0001_models_are_filtered_by_platform(self):
        extra = {"cyst.models": [FakeEntryPoint("test_real_time", lambda: model("test_rt", REAL_TIME))]}

        everything = self.resolve(extra)
        simulated = self.resolve(extra, SIMULATED)

        self.assertEqual(self.entry(everything, "cyst.models", "test_real_time").outcome, PluginOutcome.KEPT)
        filtered = self.entry(simulated, "cyst.models", "test_real_time")
        self.assertEqual(filtered.outcome, PluginOutcome.FILTERED)
        self.assertIn(str(REAL_TIME), filtered.reason)
        self.assertEqual(simulated.platform, SIMULATED)

    def test_0002_a_platform_by_its_provider_must_be_unambiguous(self):
        # CYST exists both in simulated and real time
        with self.assertRaisesRegex(ConfigurationError, "full PlatformSpecification"):
            EnvironmentPlugins.resolve("CYST")
        with self.assertRaisesRegex(ConfigurationError, "not registered"):
            EnvironmentPlugins.resolve("nonexistent")

    def test_0003_nothing_is_constructed(self):
        # The fake records' creation functions fail if called
        report = self.resolve({"cyst.services": [FakeEntryPoint("test_service", lambda: service("test_service"))],
                               "cyst.models": [FakeEntryPoint("test_model", lambda: model("test_model", SIMULATED))]},
                              SIMULATED)

        self.assertEqual(self.entry(report, "cyst.services", "test_service").outcome, PluginOutcome.KEPT)
        self.assertEqual(self.entry(report, "cyst.models", "test_model").outcome, PluginOutcome.KEPT)

    def test_0004_every_record_has_a_key(self):
        report = EnvironmentPlugins.resolve()

        for group, entries in report.entries.items():
            for entry in entries:
                with self.subTest(entry=entry.entry_point):
                    self.assertIsInstance(entry.description, PluginDescription)
                    self.assertIsInstance(entry.description.key, str)
        platforms = {e.description.key for e in report.entries["cyst.platforms"]}
        self.assertTrue({"CYST:SIMULATED_TIME", "CYST:REAL_TIME"} <= platforms)


class RefusalTest(PluginTestCase):

    def assertRefused(self, report: PluginReport, group: str, name: str, *fragments: str) -> None:
        entry = self.entry(report, group, name)
        self.assertEqual(entry.outcome, PluginOutcome.REFUSED)
        for fragment in fragments:
            self.assertIn(fragment, entry.reason)

    def test_0000_a_missing_version_is_named(self):
        # A plugin written against the old record fails as its module builds the record
        old = lambda: ActiveServiceDescription(name="test_old", description="Old", creation_fn=never_called,
                                               required_capabilities=frozenset())
        report = self.resolve({"cyst.services": [FakeEntryPoint("test_old", old)]})

        self.assertRefused(report, "cyst.services", "test_old", "'version'", "mandatory", "Declare it explicitly")

    def test_0001_missing_required_capabilities_are_named(self):
        old = lambda: ActiveServiceDescription(name="test_old", version="1.0.0", description="Old",
                                               creation_fn=never_called)
        report = self.resolve({"cyst.services": [FakeEntryPoint("test_old", old)]})

        self.assertRefused(report, "cyst.services", "test_old", "'required_capabilities'", "frozenset()")

    def test_0002_invalid_fields_are_refused(self):
        report = self.resolve({"cyst.services": [
            FakeEntryPoint("test_empty_version", lambda: service("test_a", version="")),
            FakeEntryPoint("test_set", lambda: service("test_b", required_capabilities={"cyst.container"})),
            FakeEntryPoint("test_not_strings", lambda: service("test_c", required_capabilities=frozenset({1}))),
        ]})

        self.assertRefused(report, "cyst.services", "test_empty_version", "version")
        self.assertRefused(report, "cyst.services", "test_set", "frozenset of strings")
        self.assertRefused(report, "cyst.services", "test_not_strings", "frozenset of strings")

    def test_0003_an_unexpected_type_is_refused(self):
        report = self.resolve({"cyst.models": [FakeEntryPoint("test_other", lambda: "not a description")]})

        self.assertRefused(report, "cyst.models", "test_other", "str", "BehavioralModelDescription")

    def test_0004_different_records_with_one_key_are_both_refused(self):
        report = self.resolve({"cyst.services": [FakeEntryPoint("test_first", lambda: service("test_twice")),
                                                 FakeEntryPoint("test_second", lambda: service("test_twice"))]})

        self.assertRefused(report, "cyst.services", "test_first", "'test_twice'", "test_second = ")
        self.assertRefused(report, "cyst.services", "test_second", "'test_twice'", "test_first = ")

    def test_0005_a_record_clashing_with_an_installed_one_is_refused(self):
        report = self.resolve({"cyst.services": [FakeEntryPoint("test_shadow", lambda: service("scripted_actor"))]})

        self.assertRefused(report, "cyst.services", "test_shadow", "'scripted_actor'")
        self.assertRefused(report, "cyst.services", "scripted_actor", "test_shadow = ")

    def test_0006_the_same_record_twice_is_one_plugin(self):
        record = service("test_once")
        report = self.resolve({"cyst.services": [FakeEntryPoint("test_one", lambda: record),
                                                 FakeEntryPoint("test_alias", lambda: record)]})

        [entry] = [e for e in report.entries["cyst.services"] if e.description is record]
        self.assertEqual(entry.outcome, PluginOutcome.KEPT)
        self.assertTrue(entry.entry_point.startswith("test_one = "))

    def test_0007_models_share_a_namespace_only_across_platforms(self):
        apart = self.resolve({"cyst.models": [FakeEntryPoint("test_sim", lambda: model("test_ns", SIMULATED)),
                                              FakeEntryPoint("test_rt", lambda: model("test_ns", REAL_TIME))]})
        together = self.resolve({"cyst.models": [FakeEntryPoint("test_sim", lambda: model("test_ns", SIMULATED)),
                                                 FakeEntryPoint("test_both", lambda: model("test_ns",
                                                                                           [SIMULATED, REAL_TIME]))]})

        self.assertEqual(self.entry(apart, "cyst.models", "test_sim").outcome, PluginOutcome.KEPT)
        self.assertEqual(self.entry(apart, "cyst.models", "test_rt").outcome, PluginOutcome.KEPT)
        self.assertRefused(together, "cyst.models", "test_sim", "test_both = ")
        self.assertRefused(together, "cyst.models", "test_both", "test_sim = ")

    def test_0008_a_failing_import_is_refused(self):
        def broken():
            raise ImportError("no module named 'missing'")
        report = self.resolve({"cyst.platforms": [FakeEntryPoint("test_broken", broken)]})

        self.assertRefused(report, "cyst.platforms", "test_broken", "ImportError", "missing")


class EnvironmentTest(PluginTestCase):

    def test_0000_a_refused_plugin_stops_the_creation(self):
        extra = {"cyst.services": [FakeEntryPoint("test_first", lambda: service("test_twice")),
                                   FakeEntryPoint("test_second", lambda: service("test_twice"))],
                 "cyst.models": [FakeEntryPoint("test_other", lambda: "not a description")]}

        with self.added(extra), self.assertRaises(PluginResolutionError) as raised:
            Environment.create()

        # All refusals at once
        message = str(raised.exception)
        for name in ("test_first", "test_second", "test_other"):
            self.assertIn(f"{name} = ", message)
        refused = [e for entries in raised.exception.report.entries.values() for e in entries
                   if e.outcome == PluginOutcome.REFUSED]
        self.assertEqual(len(refused), 3)

    def test_0001_the_environment_reports_its_plugins(self):
        env = Environment.create()
        try:
            report = env.plugins.loaded
            self.assertEqual(report.platform, SIMULATED)
            self.assertIn("scripted_actor", [e.description.name for e in report.entries["cyst.services"]
                                             if e.outcome == PluginOutcome.KEPT])
        finally:
            env.control.cleanup(force=True)

    def test_0002_a_registered_description_is_read_without_constructing(self):
        record = service("test_lookup", required_capabilities=frozenset({"cyst.container", "vendor.gpu"}))
        with self.added({"cyst.services": [FakeEntryPoint("test_lookup", lambda: record)]}):
            env = Environment.create()
        try:
            store = env.infrastructure.service_store
            self.assertIs(store.get_active_service_description("test_lookup"), record)
            self.assertEqual(store.get_active_service_description("test_lookup").required_capabilities,
                             frozenset({"cyst.container", "vendor.gpu"}))
            # The match is exact
            self.assertIsNone(store.get_active_service_description("test_Lookup"))
            self.assertIsNone(store.get_active_service_description("unknown"))
        finally:
            env.control.cleanup(force=True)


class NamespacePackageTest(unittest.TestCase):
    """cyst is a namespace package (PEP 420), so that other distributions can contribute to cyst.*. A cyst/__init__.py
    would make it a regular package again, which hides every part of cyst.* installed elsewhere."""

    def test_0000_cyst_has_no_init(self):
        root = Path(__file__).resolve().parents[2] / "cyst"

        self.assertTrue((root / "api").is_dir())
        self.assertFalse((root / "__init__.py").exists())

    def test_0001_cyst_is_a_namespace_package(self):
        import cyst

        self.assertIsNone(cyst.__file__)


if __name__ == '__main__':
    unittest.main()
