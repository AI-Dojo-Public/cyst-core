"""
Properties of passive services: a free-form description of a service for behavioral models, which cyst-core doesn't
interpret.

- `PassiveServiceConfig.properties` carries them in the configuration,
- `ServiceConfiguration.properties` gives behavioral models read and write access at runtime,
- each service gets its own copy, so services sharing an object in the configuration don't modify each other's
  properties.
"""
import unittest
from dataclasses import dataclass, field
from typing import Any, Dict, List

import jsonpickle

from cyst.api.configuration import NodeConfig, PassiveServiceConfig, AccessLevel, ConfigParameter, \
    ConfigParametrization, ConfigParameterSingle, ConfigParameterValueType
from cyst.api.environment.environment import Environment
from cyst.api.host.service import Service


@dataclass
class AuditPolicy:
    """A structured property value, like a behavioral model would define one."""
    omit: List[str] = field(default_factory=list)


def create_configuration(properties: Dict[str, Any]) -> List:
    """A target with one service carrying the given properties, and one without any."""
    return [
        NodeConfig(
            active_services=[],
            passive_services=[
                PassiveServiceConfig(name="bash", owner="root", version="5.1.0", access_level=AccessLevel.LIMITED,
                                     local=True),
                PassiveServiceConfig(name="kube_api", owner="root", version="1.27.3",
                                     access_level=AccessLevel.LIMITED, local=False, properties=properties),
            ],
            shell="bash",
            traffic_processors=[],
            interfaces=[],
            name="target",
        )
    ]


def audit_properties() -> Dict[str, Any]:
    return {"test:audit_policy": AuditPolicy(omit=["pods/exec"]), "test:retention_days": 30}


class EnvironmentTestCase(unittest.TestCase):

    def setUp(self) -> None:
        self._env = None

    def tearDown(self) -> None:
        if self._env:
            self._env.control.cleanup(force=True)
            self._env.control.commit()
            self._env = None

    def start(self, *config, parameters=None) -> Environment:
        self.tearDown()
        self._env = Environment.create()
        self._env.configure(*config, parameters=parameters)
        self._env.control.init()
        return self._env

    def properties(self, service_name: str) -> Dict[str, Any]:
        service = self._env.configuration.general.get_object_by_id("target." + service_name, Service)
        return self._env.configuration.service.properties(service.passive_service)


class ConfigurationTest(unittest.TestCase):

    def test_0000_properties_default_to_an_empty_dict(self):
        config = PassiveServiceConfig(name="bash", owner="root", version="5.1.0", access_level=AccessLevel.LIMITED,
                                      local=True)

        self.assertEqual(config.properties, {})

    def test_0001_defaults_are_not_shared(self):
        first = PassiveServiceConfig(name="a", owner="root", version="1.0.0", access_level=AccessLevel.LIMITED,
                                     local=True)
        second = PassiveServiceConfig(name="b", owner="root", version="1.0.0", access_level=AccessLevel.LIMITED,
                                      local=True)
        first.properties["test:x"] = 1

        self.assertEqual(second.properties, {})

    def test_0002_configuration_with_properties_survives_saving(self):
        config = create_configuration(audit_properties())[0].passive_services[1]

        # As GeneralConfiguration.save_configuration() and load_configuration() do it
        loaded = jsonpickle.decode(jsonpickle.encode(config, make_refs=False))

        self.assertEqual(loaded.properties["test:retention_days"], 30)
        self.assertEqual(loaded, config)


class RuntimeTest(EnvironmentTestCase):

    def test_0000_properties_reach_the_service(self):
        self.start(*create_configuration(audit_properties()))

        self.assertEqual(self.properties("kube_api"), audit_properties())

    def test_0001_service_without_properties_has_an_empty_dict(self):
        self.start(*create_configuration(audit_properties()))

        self.assertEqual(self.properties("bash"), {})

    def test_0002_properties_can_be_changed_at_runtime(self):
        # E.g., a responder enabling audit of pods/exec during the incident.
        self.start(*create_configuration(audit_properties()))

        self.properties("kube_api")["test:audit_policy"].omit.clear()
        self.properties("kube_api")["test:retention_days"] = 90

        self.assertEqual(self.properties("kube_api")["test:audit_policy"], AuditPolicy(omit=[]))
        self.assertEqual(self.properties("kube_api")["test:retention_days"], 90)

    def test_0003_services_sharing_an_object_do_not_modify_each_other(self):
        shared = AuditPolicy(omit=["pods/exec"])
        config = create_configuration({"test:audit_policy": shared})
        config[0].passive_services.append(
            PassiveServiceConfig(name="rancher_api", owner="root", version="2.7.5", access_level=AccessLevel.LIMITED,
                                 local=False, properties={"test:audit_policy": shared}))
        self.start(*config)

        self.properties("kube_api")["test:audit_policy"].omit.clear()

        self.assertEqual(self.properties("rancher_api")["test:audit_policy"], AuditPolicy(omit=["pods/exec"]))

    def test_0004_services_created_at_runtime_have_properties(self):
        env = self.start(*create_configuration({}))
        service = env.configuration.service.create_passive_service("minio", owner="minio", version="2023.1.0")

        properties = env.configuration.service.properties(service.passive_service)
        self.assertEqual(properties, {})

        properties["test:x"] = 1
        self.assertEqual(env.configuration.service.properties(service.passive_service), {"test:x": 1})


class ParametrizationTest(EnvironmentTestCase):

    def test_0000_property_values_can_be_parametrized(self):
        parametrization = ConfigParametrization(parameters=[
            ConfigParameterSingle(name="Audit policy", value_type=ConfigParameterValueType.VALUE,
                                  description="What the audit omits", default=["pods/exec"],
                                  parameter_id="audit-omit"),
        ])
        properties = {"test:audit_policy": AuditPolicy(omit=ConfigParameter("audit-omit"))}

        self.start(*create_configuration(properties), parametrization, parameters={"audit-omit": []})

        self.assertEqual(self.properties("kube_api")["test:audit_policy"], AuditPolicy(omit=[]))


if __name__ == '__main__':
    unittest.main()
