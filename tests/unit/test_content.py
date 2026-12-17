"""
The content rule: a response carries values, never the environment's objects.

- values pass: built-ins, enums, addresses, versions, durations, frozen dataclasses, containers of them, and sessions,
  which are handles; containers are copied, so the sender's own stay its,
- anything else is refused when the response is made, saying where it is in the content: a live node, or a dataclass
  that isn't frozen,
- the descriptions are the values for the environment's objects: a node's interfaces and passive services, without
  its active ones, and its shell; data's metadata, with identities by name.
"""
import unittest
from collections import namedtuple
from dataclasses import dataclass, FrozenInstanceError
from types import MappingProxyType

from netaddr import IPAddress, IPNetwork
from semver import VersionInfo

from cyst.api.configuration import NodeConfig, PassiveServiceConfig, ActiveServiceConfig, InterfaceConfig, AccessLevel
from cyst.api.environment.environment import Environment
from cyst.api.environment.message import Status, StatusOrigin, StatusValue
from cyst.api.logic.access import AuthenticationTarget, CredentialType, Verification
from cyst.api.network.firewall import FirewallPolicy, FirewallRule
from cyst.api.network.node import Node, NodeDescription
from cyst.api.utils.description import describe_node
from cyst.api.utils.duration import secs

from cyst.core.environment.content import value_of


@dataclass(frozen=True)
class Frozen:
    items: tuple


@dataclass
class Thawed:
    items: tuple


Pair = namedtuple("Pair", "left right")


class ValueTest(unittest.TestCase):

    def test_0000_values_pass(self):
        for value in (None, True, 3, 2.5, "text", b"bytes", StatusValue.SUCCESS, IPAddress("10.0.0.1"),
                      IPNetwork("10.0.0.0/24"), VersionInfo.parse("1.2.3"), secs(3), Frozen((1, "a")),
                      FirewallRule(IPNetwork("10.0.0.0/24"), IPNetwork("10.0.1.0/24"), "ssh", FirewallPolicy.ALLOW),
                      AuthenticationTarget(None, "ssh", [CredentialType.PASSWORD], Verification.KNOWN)):
            self.assertEqual(value_of(value), value)

    def test_0001_containers_are_copied(self):
        inner = ["a"]
        content = {"list": inner, "set": {1, 2}, "tuple": (inner,)}

        copied = value_of(content)

        self.assertEqual(copied, content)
        self.assertIsNot(copied, content)
        self.assertIsNot(copied["list"], inner)
        self.assertIsNot(copied["tuple"][0], inner)

    def test_0002_named_tuples_and_read_only_mappings_keep_their_type(self):
        self.assertIsInstance(value_of(Pair(1, 2)), Pair)
        mapping = MappingProxyType({"a": 1})
        self.assertIs(value_of(mapping), mapping)

    def test_0003_a_dataclass_must_be_frozen(self):
        with self.assertRaisesRegex(ValueError, r"content\[0\] is a Thawed, a dataclass that isn't frozen"):
            value_of([Thawed(())])

    def test_0004_inside_a_frozen_dataclass_too(self):
        with self.assertRaisesRegex(ValueError, r"content\.items\[1\] is a object, not a value"):
            value_of(Frozen((1, object())))


class EnvironmentTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        target = NodeConfig(
            active_services=[ActiveServiceConfig(type="scripted_actor", name="agent", owner="user",
                                                 access_level=AccessLevel.LIMITED)],
            passive_services=[PassiveServiceConfig(name="ssh", owner="root", version="9.6.0", local=False,
                                                   access_level=AccessLevel.ELEVATED),
                              PassiveServiceConfig(name="bash", owner="root", version="5.2.0", local=True,
                                                   access_level=AccessLevel.ELEVATED)],
            shell="bash", traffic_processors=[],
            interfaces=[InterfaceConfig(IPAddress("10.0.0.2"), IPNetwork("10.0.0.0/24"))], id="target")
        cls._env = Environment.create()
        cls._env.configure(target)
        cls._env.control.init()
        cls._node = cls._env.configuration.general.get_object_by_id("target", Node)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._env.control.cleanup(force=True)
        cls._env.control.commit()

    def test_0000_a_live_object_is_refused_where_it_is(self):
        request = self._env.messaging.create_request("10.0.0.2", "ssh")

        with self.assertRaisesRegex(ValueError, r"content\[0\]\[1\] is a NodeImpl, not a value"):
            self._env.messaging.create_response(request, Status(StatusOrigin.NODE, StatusValue.SUCCESS),
                                                [("target", self._node)])

    def test_0001_its_description_is_a_value(self):
        request = self._env.messaging.create_request("10.0.0.2", "ssh")

        response = self._env.messaging.create_response(request, Status(StatusOrigin.NODE, StatusValue.SUCCESS),
                                                       describe_node(self._node))

        self.assertIsInstance(response.content, NodeDescription)

    def test_0002_a_node_description(self):
        description = describe_node(self._node)

        self.assertEqual(description.ips, [IPAddress("10.0.0.2")])
        self.assertEqual(description.interfaces[0].net, IPNetwork("10.0.0.0/24"))
        # Passive services only: agents aren't listed
        self.assertEqual(sorted(description.services), ["bash", "ssh"])
        ssh = description.services["ssh"]
        self.assertEqual((ssh.owner, str(ssh.version), ssh.local), ("root", "9.6.0", False))
        self.assertEqual(description.shell, "bash")

    def test_0003_a_description_can_not_be_changed(self):
        description = describe_node(self._node)

        self.assertRaises(FrozenInstanceError, setattr, description, "shell", None)
        with self.assertRaises(TypeError):
            description.services["ftp"] = None


if __name__ == '__main__':
    unittest.main()
