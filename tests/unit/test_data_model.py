"""
Data, volumes and mounts.

- a volume is a store of data objects, defined independently of nodes. Its configuration is a template: each node
  mounting it gets its own volume, with its own data, unless the volume is shared, which is one volume for the run,
- data configured in a passive service is the service's own: a service configured on several nodes has its own data
  on each,
- a mount attaches a volume at a mount point, on a node (visible to all its services) or on a service (visible only
  to it); a path is resolved through the visible mounts, the longest matching mount point first,
- a data object is metadata only (owner, size, access list, timestamps), what `ls -l` shows, so it can be handed to
  agents; its content, a string standing for the bytes, e.g., a hash, is obtained only by reading it, which sets the access time;
  listing and resolving are not reading,
- what is not for agents is not on the data object: its free properties, the state of behavioral models, are obtained
  through the data interface, its ID through the general configuration,
- timestamps (created, modified, accessed, changed) are None unless set: by the configuration, or by the data
  interface during the run, as a filesystem sets them. `changed` can't be set at runtime; `set_times` (timestomping)
  sets it to now,
- behavioral models manipulate all of it through `EnvironmentConfiguration.data`; the interface enforces read-only
  mounts, access is checked by `check_access`: the owner can read and write, "*" applies to anyone, ELEVATED bypasses
  the list,
- the owner of data is an identity; data in a shared volume is on no node, so its owner is given by `foreign_owner`,
  an identity of a shared scope,
- the access list names identities and groups, e.g., Everyone; anonymous callers are members of Everyone only where
  the scope allows anonymous access; privileges are evaluated in the scope of the node the data is accessed from.
"""
import unittest
from dataclasses import FrozenInstanceError

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import NodeConfig, PassiveServiceConfig, InterfaceConfig, AccessLevel, DataConfig, \
    VolumeConfig, MountConfig, IdentityConfig, ScopeConfig, AccessConfig, EVERYONE
from cyst.api.environment.environment import Environment
from cyst.api.host.service import Service
from cyst.api.logic.data import Data, DataAccess, DataTimes, Volume
from cyst.api.logic.identity import Scope, ScopeType
from cyst.api.logic.privilege import Privileges
from cyst.api.network.node import Node
from cyst.api.environment.errors import ConfigurationError
from cyst.api.logic.context import Context, ContextKind

from cyst.platform.logic.context import ContextImpl
from cyst.platform.logic.identity import IdentityImpl, ScopeImpl

COHORT = "/data/projx/cohort_2023.parquet"


def anonymous(env: Environment, node: Node) -> Context:
    """The context of a request that carries no identity, as it arrives at the node."""
    identity = env.configuration.identity
    return ContextImpl(ContextKind.ANONYMOUS, IdentityImpl.cast_from(identity.anonymous), Privileges(AccessLevel.NONE),
                       ScopeImpl.cast_from(identity.get_scope(node)), node, None)


def create_configuration():
    """
    A pod with MinIO and its shell, which share the project volume (mounted on the pod), and MinIO's own configuration
    volume (mounted on MinIO only). A host mounts the project volume read-only, and has a scratch volume. The project
    volume is shared, so the pod and the host see the same one. Its data belongs to the project's service account, an
    identity of the project's domain, which the pod and the host trust; MinIO and the shell run as it. A researcher of
    the domain may read the cohort, and everyone the readme.
    """
    projx_svc = IdentityConfig("projx-svc")
    researcher_b = IdentityConfig("researcher_b")
    projx = ScopeConfig(type=ScopeType.DOMAIN, identities=[projx_svc, researcher_b], name="projx")
    cohort = DataConfig(owner="", foreign_owner=projx_svc, description="pseudonymised clinical cohort",
                        path="projx/cohort_2023.parquet", content="sha256:c0h0rt", size=1_048_576,
                        access=[AccessConfig(subject=researcher_b, rights=[DataAccess.READ])],
                        properties={"test:classification": "special-category/health"}, id="cohort")
    # Modified a day before the simulation started.
    readme = DataConfig(owner="", foreign_owner=projx_svc, description="readme", path="projx/README",
                        content="sha256:readme", size=120,
                        access=[AccessConfig(subject=EVERYONE, rights=[DataAccess.READ])],
                        times=DataTimes(modified=-86400.0), id="readme")
    project = VolumeConfig(data=[cohort, readme], persistent=True, shared=True, id="projx_volume")
    minio_config = VolumeConfig(data=[DataConfig(owner="root", description="minio config", path="config.json",
                                                 content="sha256:config", size=512)],
                                id="minio_config_volume")
    scratch = VolumeConfig(data=[], persistent=False, id="scratch_volume")

    def service(name: str, mounts=None) -> PassiveServiceConfig:
        return PassiveServiceConfig(name=name, owner="", foreign_owner=projx_svc, version="1.0.0", local=False,
                                    access_level=AccessLevel.LIMITED, mounts=mounts or [])

    pod = NodeConfig(
        active_services=[],
        passive_services=[service("minio", mounts=[MountConfig(volume=minio_config, path="/etc/minio")]),
                          service("shell")],
        traffic_processors=[], shell="shell",
        interfaces=[InterfaceConfig(IPAddress("10.42.3.15"), IPNetwork("10.42.0.0/16"))],
        mounts=[MountConfig(volume=project, path="/data")],
        trusts=[projx],
        id="pod",
    )
    host = NodeConfig(
        active_services=[], passive_services=[service("ssh")], traffic_processors=[], shell="ssh",
        interfaces=[InterfaceConfig(IPAddress("10.10.0.40"), IPNetwork("10.10.0.0/24"))],
        mounts=[MountConfig(volume=project, path="/mnt/projx", read_only=True),
                MountConfig(volume=scratch, path="/tmp")],
        trusts=[projx],
        id="host",
    )
    return [projx, project, minio_config, scratch, pod, host]


class DataTestCase(unittest.TestCase):

    def setUp(self) -> None:
        self._env = Environment.create()
        self._env.configure(*create_configuration())
        self._env.control.init()

        self.data = self._env.configuration.data
        general = self._env.configuration.general
        self.pod = general.get_object_by_id("pod", Node)
        self.host = general.get_object_by_id("host", Node)
        self.minio = self.pod.services["minio"]
        self.shell = self.pod.services["shell"]
        self.project = general.get_object_by_id("projx_volume", Volume)
        self.scratch = general.get_object_by_id("scratch_volume", Volume)

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()


# ----------------------------------------------------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------------------------------------------------
class ConfigurationTest(DataTestCase):

    def test_0000_volume_holds_its_data(self):
        self.assertTrue(self.project.persistent)
        self.assertFalse(self.scratch.persistent)
        self.assertEqual(sorted(d.path for d in self.project.data), ["projx/README", "projx/cohort_2023.parquet"])

    def test_0001_data_object(self):
        data = self.data.resolve(self.pod, COHORT, service=self.shell)

        self.assertIsInstance(data, Data)
        self.assertEqual((data.owner.name, data.path, data.size), ("projx-svc", "projx/cohort_2023.parquet", 1_048_576))
        researcher_b = self._env.configuration.identity.get_identity(
            self._env.configuration.general.get_object_by_id("projx", Scope), "researcher_b")
        self.assertEqual(data.access, {researcher_b: frozenset({DataAccess.READ})})
        self.assertEqual(self.data.properties(data), {"test:classification": "special-category/health"})
        # No times in the configuration: none at all.
        self.assertEqual(data.times, DataTimes())
        # The content only by reading.
        self.assertEqual(self.data.read(self.pod, COHORT, service=self.shell, context=None), "sha256:c0h0rt")

    def test_0002_data_object_has_no_content(self):
        # Metadata only: whatever gets hold of a data object has not read its content.
        data = self.data.resolve(self.pod, COHORT)

        self.assertFalse(hasattr(Data, "content"))
        self.assertFalse(hasattr(data, "content"))

    def test_0003_times_from_the_configuration(self):
        data = self.data.resolve(self.pod, "/data/projx/README")

        self.assertEqual(data.times, DataTimes(modified=-86400.0))

    def test_0004_saved_configuration_loads(self):
        # A saved configuration has copies of the volumes that several mounts share.
        general = self._env.configuration.general
        items = general.load_configuration(general.save_configuration(indent=None))

        env = Environment.create()
        env.configure(*items)
        env.control.init()
        pod = env.configuration.general.get_object_by_id("pod", Node)
        data = env.configuration.data.resolve(pod, "/data/projx/README")
        self.assertEqual((data.access, data.times),
                         ({env.configuration.identity.everyone: frozenset({DataAccess.READ})},
                          DataTimes(modified=-86400.0)))
        self.assertEqual(env.configuration.data.read(pod, "/data/projx/README", context=None), "sha256:readme")
        env.control.cleanup(force=True)
        env.control.commit()

    def test_0005_data_object_has_no_id_or_properties(self):
        # Not for agents, who may get hold of data objects, e.g., by listing a directory.
        for attribute in ("id", "properties"):
            with self.subTest(attribute=attribute):
                self.assertFalse(hasattr(Data, attribute))

    def test_0006_data_has_an_id_for_models(self):
        general = self._env.configuration.general
        data = self.data.resolve(self.pod, COHORT)

        self.assertEqual(general.get_object_id(data), "cohort")
        self.assertIs(general.get_object_by_id("cohort", Data), data)

    def test_0007_data_created_at_runtime_has_an_id_for_models(self):
        general = self._env.configuration.general
        data = self.data.create(self.pod, "/data/projx/notes.txt", "projx-svc", "sha256:notes", 42, context=None)

        self.assertIs(general.get_object_by_id(general.get_object_id(data), Data), data)


# ----------------------------------------------------------------------------------------------------------------------
# Mounts and resolution
# ----------------------------------------------------------------------------------------------------------------------
class MountTest(DataTestCase):

    def test_0000_node_mount_is_visible_to_all_services(self):
        self.assertIsNotNone(self.data.resolve(self.pod, COHORT, service=self.shell))
        self.assertIsNotNone(self.data.resolve(self.pod, COHORT, service=self.minio))
        self.assertIsNotNone(self.data.resolve(self.pod, COHORT))

    def test_0001_service_mount_is_visible_only_to_its_service(self):
        self.assertIsNotNone(self.data.resolve(self.pod, "/etc/minio/config.json", service=self.minio))
        self.assertIsNone(self.data.resolve(self.pod, "/etc/minio/config.json", service=self.shell))
        self.assertIsNone(self.data.resolve(self.pod, "/etc/minio/config.json"))

    def test_0002_mounts_visible_to_a_service(self):
        self.assertEqual(sorted(m.path for m in self.data.mounts(self.pod, service=self.minio)),
                         ["/data", "/etc/minio"])
        self.assertEqual([m.path for m in self.data.mounts(self.pod, service=self.shell)], ["/data"])

    def test_0003_shared_volume_is_the_same_data(self):
        on_pod = self.data.resolve(self.pod, COHORT, service=self.shell)
        on_host = self.data.resolve(self.host, "/mnt/projx/projx/cohort_2023.parquet")

        self.assertIs(on_pod, on_host)

    def test_0004_longest_mount_point_wins(self):
        nested = self.data.create_volume("nested_volume")
        self.data.mount(nested, "/data/projx", node=self.pod)
        self.data.create(self.pod, "/data/projx/inner", owner="projx-svc", content="sha256:inner", size=1, context=None)

        self.assertIn("/data/projx/inner", [p for p, _ in self.listing(self.pod, "/data/projx")])
        self.assertIsNone(self.data.resolve(self.pod, COHORT))   # shadowed by the nested mount
        self.assertEqual(self.data.resolve(self.pod, "/data/projx/inner").path, "inner")

    def test_0005_unmount_and_mount_elsewhere(self):
        [mount] = [m for m in self.data.mounts(self.host) if m.path == "/mnt/projx"]
        self.data.unmount(mount)
        self.assertIsNone(self.data.resolve(self.host, "/mnt/projx/projx/README"))

        self.data.mount(self.project, "/srv", node=self.host, read_only=True)
        self.assertIsNotNone(self.data.resolve(self.host, "/srv/projx/README"))

    def test_0006_mount_on_a_service_at_runtime(self):
        self.data.mount(self.scratch, "/scratch", service=self.shell)
        self.data.create(self.pod, "/scratch/notes", owner="projx-svc", content="sha256:notes", size=10,
                         service=self.shell, context=None)

        self.assertIsNotNone(self.data.resolve(self.pod, "/scratch/notes", service=self.shell))
        self.assertIsNone(self.data.resolve(self.pod, "/scratch/notes", service=self.minio))

    def listing(self, node: Node, prefix: str, service: Service = None):
        return [(path, data) for path, data in self.data.list(node, prefix, service=service)]


# ----------------------------------------------------------------------------------------------------------------------
# Data operations
# ----------------------------------------------------------------------------------------------------------------------
class OperationTest(DataTestCase):

    def test_0000_list_a_prefix(self):
        listing = self.data.list(self.pod, "/data/projx", service=self.shell)

        self.assertEqual(sorted(path for path, _ in listing), ["/data/projx/README", COHORT])
        # Listing is not reading.
        self.assertEqual([data.times for _, data in listing if data.path.endswith("cohort_2023.parquet")],
                         [DataTimes()])

    def test_0001_create(self):
        data = self.data.create(self.pod, "/data/projx/new_file", owner="projx-svc", content="sha256:new", size=42,
                                service=self.shell, description="created by the shell", context=None)

        self.assertEqual((data.path, data.size), ("projx/new_file", 42))
        now = self._env.resources.clock.current_time()
        self.assertEqual(data.times, DataTimes(created=now, modified=now, accessed=now, changed=now))
        self.assertEqual(self.data.read(self.pod, "/data/projx/new_file", context=None), "sha256:new")
        self.assertIn(data, self.project.data)
        # Shared: the host sees it too.
        self.assertIs(self.data.resolve(self.host, "/mnt/projx/projx/new_file"), data)

    def test_0002_create_an_existing_path(self):
        with self.assertRaises(FileExistsError):
            self.data.create(self.pod, COHORT, owner="projx-svc", content="sha256:x", size=1, context=None)

    def test_0003_write(self):
        data = self.data.write(self.pod, COHORT, content="sha256:tampered", size=2_000_000, service=self.shell,
                               context=None)

        self.assertIs(data, self.data.resolve(self.pod, COHORT))
        self.assertEqual(data.size, 2_000_000)
        now = self._env.resources.clock.current_time()
        self.assertEqual(data.times, DataTimes(modified=now, changed=now))
        self.assertEqual(self.data.read(self.pod, COHORT, context=None), "sha256:tampered")

    def test_0004_write_a_missing_path(self):
        with self.assertRaises(FileNotFoundError):
            self.data.write(self.pod, "/data/projx/missing", content="sha256:x", size=1, context=None)

    def test_0005_delete(self):
        self.data.delete(self.pod, COHORT, service=self.shell, context=None)

        self.assertIsNone(self.data.resolve(self.pod, COHORT))
        with self.assertRaises(FileNotFoundError):
            self.data.delete(self.pod, COHORT, context=None)

    def test_0006_read_only_mount(self):
        for operation in (lambda: self.data.create(self.host, "/mnt/projx/projx/new", owner="root",
                                                   content="sha256:x", size=1, context=None),
                          lambda: self.data.write(self.host, "/mnt/projx/projx/README", content="sha256:x", size=1,
                                                  context=None),
                          lambda: self.data.delete(self.host, "/mnt/projx/projx/README", context=None)):
            with self.subTest():
                with self.assertRaises(PermissionError):
                    operation()

    def test_0007_read_returns_the_content_and_sets_the_access_time(self):
        content = self.data.read(self.pod, COHORT, service=self.shell, context=None)

        self.assertEqual(content, "sha256:c0h0rt")
        self.assertEqual(self.data.resolve(self.pod, COHORT).times,
                         DataTimes(accessed=self._env.resources.clock.current_time()))

    def test_0008_resolve_has_no_side_effects(self):
        self.data.resolve(self.pod, COHORT)

        self.assertEqual(self.data.resolve(self.pod, COHORT).times, DataTimes())

    def test_0009_read_a_missing_path(self):
        with self.assertRaises(FileNotFoundError):
            self.data.read(self.pod, "/data/projx/missing", context=None)

    def test_0010_timestomping_changes_the_change_time(self):
        data = self.data.resolve(self.pod, "/data/projx/README")

        self.data.set_times(data, modified=-172800.0, accessed=-172800.0, context=None)

        now = self._env.resources.clock.current_time()
        self.assertEqual(data.times, DataTimes(modified=-172800.0, accessed=-172800.0, changed=now))

    def test_0011_times_are_changed_only_through_the_interface(self):
        data = self.data.resolve(self.pod, COHORT)

        with self.assertRaises(FrozenInstanceError):
            data.times.modified = 0.0

    def test_0012_properties_belong_to_the_data(self):
        data = self.data.resolve(self.pod, COHORT)
        self.data.properties(data)["test:accessed"] = 12.5

        on_host = self.data.resolve(self.host, "/mnt/projx/projx/cohort_2023.parquet")
        self.assertEqual(self.data.properties(on_host)["test:accessed"], 12.5)

    def test_0013_properties_of_created_data(self):
        data = self.data.create(self.pod, "/data/projx/notes.txt", "projx-svc", "sha256:notes", 42,
                                properties={"test:origin": "R4"}, context=None)

        self.assertEqual(self.data.properties(data), {"test:origin": "R4"})


# ----------------------------------------------------------------------------------------------------------------------
# Access control
# ----------------------------------------------------------------------------------------------------------------------
class AccessTest(DataTestCase):

    def setUp(self) -> None:
        super().setUp()
        self.cohort = self.data.resolve(self.pod, COHORT)
        self.readme = self.data.resolve(self.pod, "/data/projx/README")
        self.identity = self._env.configuration.identity
        projx = self._env.configuration.general.get_object_by_id("projx", Scope)
        self.projx_svc = self.identity.get_identity(projx, "projx-svc")
        self.researcher_b = self.identity.get_identity(projx, "researcher_b")
        self.scope = self.identity.get_scope(self.pod)
        self.attacker = self.identity.create_identity(self.scope, "attacker", context=None)

    def check(self, data, identity, access) -> bool:
        # Data is accessed under a context: here, of a process on the pod running as the identity, or anonymous
        context = anonymous(self._env, self.pod)
        if identity is not None:
            service = self._env.configuration.service.create_passive_service(
                "process", owner=identity, version="1.0.0", service_access_level=AccessLevel.ELEVATED)
            self._env.configuration.node.add_service(self.pod, service)
            [context] = self._env.configuration.context.get_contexts(service)
            self._env.configuration.node.remove_service(self.pod, service)
        return self.data.check_access(data, access, context=context)

    def test_0000_owner_reads_and_writes(self):
        self.assertTrue(self.check(self.cohort, self.projx_svc, DataAccess.READ))
        self.assertTrue(self.check(self.cohort, self.projx_svc, DataAccess.WRITE))

    def test_0001_listed_identity(self):
        self.assertTrue(self.check(self.cohort, self.researcher_b, DataAccess.READ))
        self.assertFalse(self.check(self.cohort, self.researcher_b, DataAccess.WRITE))

    def test_0002_everyone(self):
        self.assertTrue(self.check(self.readme, self.attacker, DataAccess.READ))
        self.assertFalse(self.check(self.readme, self.attacker, DataAccess.WRITE))

    def test_0003_others(self):
        self.assertFalse(self.check(self.cohort, self.attacker, DataAccess.READ))

    def test_0004_elevated_bypasses_the_list(self):
        self.identity.set_privileges(self.attacker, Privileges(AccessLevel.ELEVATED), context=None)

        self.assertTrue(self.check(self.cohort, self.attacker, DataAccess.WRITE))

    def test_0005_anonymous_only_where_allowed(self):
        self.assertFalse(self.check(self.readme, None, DataAccess.READ))

        self.identity.set_anonymous_access(self.scope, True, context=None)

        self.assertTrue(self.check(self.readme, None, DataAccess.READ))
        self.assertFalse(self.check(self.cohort, None, DataAccess.READ))


# ----------------------------------------------------------------------------------------------------------------------
# Volumes
# ----------------------------------------------------------------------------------------------------------------------
class VolumeTest(DataTestCase):

    def test_0000_create_and_mount(self):
        volume = self.data.create_volume("runtime_volume", persistent=False)
        self.data.mount(volume, "/runtime", node=self.host)
        self.data.create(self.host, "/runtime/file", owner="root", content="sha256:f", size=1, context=None)

        self.assertIs(self._env.configuration.general.get_object_by_id("runtime_volume", Volume), volume)
        self.assertEqual([d.path for d in volume.data], ["file"])

    def test_0001_wipe(self):
        self.data.wipe_volume(self.project)

        self.assertEqual(self.project.data, [])
        self.assertIsNone(self.data.resolve(self.pod, COHORT))

    def test_0002_delete_only_when_not_mounted(self):
        with self.assertRaises(ConfigurationError):
            self.data.delete_volume(self.scratch)

        [mount] = [m for m in self.data.mounts(self.host) if m.path == "/tmp"]
        self.data.unmount(mount)
        self.data.delete_volume(self.scratch)


class InstanceTest(unittest.TestCase):
    """What is created for each node and service, from one configuration used in several places."""

    def setUp(self) -> None:
        self._env = Environment.create()

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    @staticmethod
    def node(id: str, mounts=None, services=None) -> NodeConfig:
        return NodeConfig(active_services=[], passive_services=services or [], traffic_processors=[], shell="",
                          interfaces=[], mounts=mounts or [], id=id)

    def start(self, *config) -> None:
        self._env.configure(*config)
        self._env.control.init()

    def test_0000_each_node_gets_its_own_volume(self):
        disk = VolumeConfig(data=[DataConfig(owner="root", description="motd", path="motd", name="motd")],
                            name="disk")
        self.start(disk, self.node("a", mounts=[MountConfig(volume=disk, path="/")]),
                   self.node("b", mounts=[MountConfig(volume=disk, path="/")]))
        general, data = self._env.configuration.general, self._env.configuration.data

        a, b = general.get_object_by_id("a.disk", Volume), general.get_object_by_id("b.disk", Volume)
        self.assertIsNot(a, b)
        motd_a = data.resolve(general.get_object_by_id("a", Node), "/motd")
        motd_b = data.resolve(general.get_object_by_id("b", Node), "/motd")
        self.assertIsNot(motd_a, motd_b)
        self.assertEqual(general.get_object_id(motd_a), "a.disk.motd")
        # Writing on one node doesn't show on the other
        data.write(general.get_object_by_id("a", Node), "/motd", "changed", 7, context=None)
        self.assertNotEqual(data.read(general.get_object_by_id("b", Node), "/motd", context=None), "changed")

    def test_0001_a_node_and_its_services_share_its_volume(self):
        disk = VolumeConfig(name="disk")
        service = PassiveServiceConfig(name="minio", owner="minio", version="1.0.0", local=False,
                                       access_level=AccessLevel.LIMITED, mounts=[MountConfig(volume=disk, path="/data")])
        self.start(disk, self.node("a", mounts=[MountConfig(volume=disk, path="/data")], services=[service]))
        general = self._env.configuration.general

        node = general.get_object_by_id("a", Node)
        [node_mount] = self._env.configuration.data.mounts(node)
        mounts = self._env.configuration.data.mounts(node, node.services["minio"])
        self.assertTrue(all(mount.volume is node_mount.volume for mount in mounts))
        self.assertIs(node_mount.volume, general.get_object_by_id("a.disk", Volume))

    def test_0002_a_shared_volume_is_one(self):
        share = VolumeConfig(shared=True, name="share")
        self.start(share, self.node("a", mounts=[MountConfig(volume=share, path="/mnt")]),
                   self.node("b", mounts=[MountConfig(volume=share, path="/mnt")]))
        general, data = self._env.configuration.general, self._env.configuration.data

        [a] = data.mounts(general.get_object_by_id("a", Node))
        [b] = data.mounts(general.get_object_by_id("b", Node))
        self.assertIs(a.volume, b.volume)
        self.assertIs(general.get_object_by_id("share", Volume), a.volume)

    def test_0003_an_explicit_id_can_be_on_one_node_only(self):
        disk = VolumeConfig(id="the_disk")

        with self.assertRaisesRegex(ValueError, "'the_disk'"):
            self.start(disk, self.node("a", mounts=[MountConfig(volume=disk, path="/")]),
                       self.node("b", mounts=[MountConfig(volume=disk, path="/")]))

    def test_0004_a_service_configured_on_several_nodes_has_its_own_data(self):
        web = PassiveServiceConfig(name="lighttpd", owner="www", version="1.4.62", local=False,
                                   access_level=AccessLevel.LIMITED,
                                   public_data=[DataConfig(owner="www", description="index", path="/var/www/index",
                                                           name="index")])
        self.start(self.node("a", services=[web]), self.node("b", services=[web]))
        general, service = self._env.configuration.general, self._env.configuration.service

        [index_a] = service.public_data(general.get_object_by_id("a.lighttpd", Service).passive_service)
        [index_b] = service.public_data(general.get_object_by_id("b.lighttpd", Service).passive_service)
        self.assertIsNot(index_a, index_b)
        self.assertEqual(general.get_object_id(index_a), "a.lighttpd.index")
        self.assertEqual(general.get_object_id(index_b), "b.lighttpd.index")

    def test_0005_a_shared_volume_exists_unmounted(self):
        # Models can mount it during the run
        share = VolumeConfig(shared=True, name="share")
        self.start(share, self.node("a"))

        self.assertIsNotNone(self._env.configuration.general.get_object_by_id("share", Volume))


if __name__ == '__main__':
    unittest.main()
