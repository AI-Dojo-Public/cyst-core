from __future__ import annotations

import uuid

from dataclasses import replace
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Mapping, Optional, Tuple, Union

from cyst.api.configuration.logic.data import DataConfig
from cyst.api.environment.configuration import DataConfiguration
from cyst.api.host.service import Service
from cyst.api.logic.access import CredentialSecurity, StoredCredential
from cyst.api.logic.data import Data, DataAccess, DataTimes, Mount, Volume
from cyst.api.logic.context import Context, ContextKind, ContextState
from cyst.api.logic.identity import Group, Identity
from cyst.api.logic.privilege import DATA_READ_ANY, DATA_WRITE_ANY
from cyst.api.network.node import Node
from cyst.api.environment.errors import ConfigurationError, InvalidKeyError
from cyst.api.logic.sealing import SealKind, Sealed

from cyst.platform.host.service import PassiveServiceImpl
from cyst.platform.logic.data import CredentialStore, DataImpl, MountImpl, VolumeImpl, normalize_path
from cyst.platform.logic.identity import GroupImpl, IdentityImpl, has
from cyst.platform.network.node import NodeImpl

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform

Content = Union[str, Sealed, Tuple[StoredCredential, ...]]


class DataConfigurationImpl(DataConfiguration):

    def __init__(self, platform: CYSTPlatform):
        self._platform = platform

    # ------------------------------------------------------------------------------------------------------------------
    # Volumes
    def create_volume(self, id: str = "", persistent: bool = True) -> Volume:
        volume = VolumeImpl(id or str(uuid.uuid4()), persistent)
        self._platform._general_configuration.add_object(volume.id, volume)
        return volume

    def delete_volume(self, volume: Volume) -> None:
        volume = VolumeImpl.cast_from(volume)
        if volume.mounts:
            raise ConfigurationError(f"The volume {volume.id} is mounted at "
                                     f"{', '.join(m.path for m in volume.mounts)}. Unmount it first.")
        volume.clear()

    def wipe_volume(self, volume: Volume) -> None:
        VolumeImpl.cast_from(volume).clear()

    # ------------------------------------------------------------------------------------------------------------------
    # Mounts
    def mount(self, volume: Volume, path: str, read_only: bool = False, node: Optional[Node] = None,
              service: Optional[Service] = None, key: Optional[str] = None, *,
              context: Optional[Context] = None) -> Mount:
        if (node is None) == (service is None):
            raise ConfigurationError("Exactly one of node and service must be provided to mount a volume.")
        seal = VolumeImpl.cast_from(volume).seal
        if seal is not None and not self._keys.unlocks(seal, key, self._identity(context)):
            if key is not None:
                raise InvalidKeyError(f"The key doesn't open the volume {volume.id}.")
            raise PermissionError(f"The volume {volume.id} is sealed; it can't be mounted without its key.")

        if node is not None:
            owner = NodeImpl.cast_from(node)
        elif isinstance(service, PassiveServiceImpl):
            owner = service
        else:
            raise ConfigurationError("Volumes can be mounted only on nodes and passive services.")

        volume = VolumeImpl.cast_from(volume)
        mount = MountImpl(volume, path, read_only, owner)
        owner.mounts.append(mount)
        volume.mounts.append(mount)
        return mount

    def unmount(self, mount: Mount) -> None:
        mount = MountImpl.cast_from(mount)
        mount.owner.mounts.remove(mount)
        VolumeImpl.cast_from(mount.volume).mounts.remove(mount)

    def mounts(self, node: Node, service: Optional[Service] = None) -> List[Mount]:
        result = list(NodeImpl.cast_from(node).mounts)
        if isinstance(service, PassiveServiceImpl):
            result.extend(service.mounts)
        return result

    # ------------------------------------------------------------------------------------------------------------------
    # Data
    def resolve(self, node: Node, path: str, service: Optional[Service] = None) -> Optional[Data]:
        location = self._locate(node, path, service)
        if not location:
            return None
        mount, relative = location
        return VolumeImpl.cast_from(mount.volume).get(relative)

    def read(self, node: Node, path: str, service: Optional[Service] = None, key: Optional[str] = None, *,
             context: Optional[Context]) -> Content:
        data = self.resolve(node, path, service)
        if not data:
            raise FileNotFoundError(f"No data at {path}.")
        self._require(data, DataAccess.READ, context, path)
        data = DataImpl.cast_from(data)
        data.set_times(replace(data.times, accessed=self._now()))
        content = data._content
        if key is not None and isinstance(content, Sealed) and content.seal.kind == SealKind.KEY and \
                not self._keys.matches(content.seal, key):
            raise InvalidKeyError(f"The key doesn't open {path}.")
        # Layer by layer, as long as the key or the identity's keys open them
        identity = self._identity(context)
        while isinstance(content, Sealed) and content.seal.kind == SealKind.KEY and \
                self._keys.unlocks(content.seal, key, identity):
            content = self._keys.content_of(content)
        return self._entries(content)

    def crack(self, node: Node, path: str, service: Optional[Service] = None, *,
              context: Optional[Context]) -> Content:
        return self._keys.cracked(self.read(node, path, service, context=context))

    def list(self, node: Node, prefix: str, service: Optional[Service] = None) -> List[Tuple[str, Data]]:
        prefix = normalize_path(prefix)
        result = []
        for mount in self.mounts(node, service):
            mount = MountImpl.cast_from(mount)
            for data in mount.volume.data:
                full = mount.full(data.path)
                if not _under(full, prefix):
                    continue
                # Data shadowed by a nested mount is not visible
                if self._locate(node, full, service)[0] is mount:
                    result.append((full, data))
        return result

    def create(self, node: Node, path: str, owner: Union[Identity, str], content: Content, size: int,
               service: Optional[Service] = None, description: str = "",
               access: Optional[Mapping[Union[Identity, Group], Iterable[DataAccess]]] = None,
               properties: Optional[Dict[str, Any]] = None, key: Optional[str] = None, *,
               context: Optional[Context]) -> Data:
        content = self._sealed_with(self._writable_content(content), key)
        mount, relative = self._writable(node, path, service)
        if isinstance(owner, str):
            owner = self._platform._identity_configuration.resolve(
                self._platform._identity_configuration.node_scope(node), owner)
        if context is not None:
            if context.state != ContextState.ACTIVE or context.kind == ContextKind.ANONYMOUS:
                raise PermissionError(f"Data can't be created at {path} without an identity.")
            # As only root gives files to others
            if not IdentityImpl.cast_from(owner).same(IdentityImpl.cast_from(context.identity)) and \
                    not has(context.privileges, DATA_WRITE_ANY):
                raise PermissionError(f"{context.identity!r} can't create data at {path} owned by {owner!r}.")
        volume = VolumeImpl.cast_from(mount.volume)
        if volume.get(relative):
            raise FileExistsError(f"There is data at {path} already.")

        now = self._now()
        data = DataImpl(None, owner, relative, description, content, size, access, DataTimes(now, now, now, now),
                        properties)
        self._platform._general_configuration.add_object(data.id, data)
        volume.add(data)
        return data

    def write(self, node: Node, path: str, content: Content, size: int, service: Optional[Service] = None,
              key: Optional[str] = None, *, context: Optional[Context]) -> Data:
        content = self._sealed_with(self._writable_content(content), key)
        mount, relative = self._writable(node, path, service)
        data = VolumeImpl.cast_from(mount.volume).get(relative)
        if not data:
            raise FileNotFoundError(f"No data at {path}.")
        self._require(data, DataAccess.WRITE, context, path)

        now = self._now()
        data.set_content(content, size)
        data.set_times(replace(data.times, modified=now, changed=now))
        return data

    def encrypt(self, node: Node, path: str, key: str, service: Optional[Service] = None, *,
                context: Optional[Context]) -> Data:
        data = self._modifiable(node, path, service, context)
        now = self._now()
        data.set_content(self._sealed_with(data._content, key), data.size)
        data.set_times(replace(data.times, modified=now, changed=now))
        return data

    def decrypt(self, node: Node, path: str, key: Optional[str] = None, service: Optional[Service] = None, *,
                context: Optional[Context]) -> Data:
        data = self._modifiable(node, path, service, context)
        content = data._content
        if not isinstance(content, Sealed) or content.seal.kind != SealKind.KEY or \
                not self._keys.unlocks(content.seal, key, self._identity(context)):
            raise InvalidKeyError(f"The key doesn't open {path}." if key is not None else
                                  f"{path} isn't sealed with a key {context.identity!r} holds." if context else
                                  f"{path} isn't sealed with a key.")
        now = self._now()
        data.set_content(self._keys.content_of(content), data.size)
        data.set_times(replace(data.times, modified=now, changed=now))
        return data

    def delete(self, node: Node, path: str, service: Optional[Service] = None, *, context: Optional[Context]) -> None:
        mount, relative = self._writable(node, path, service)
        volume = VolumeImpl.cast_from(mount.volume)
        data = volume.get(relative)
        if not data:
            raise FileNotFoundError(f"No data at {path}.")
        self._require(data, DataAccess.WRITE, context, path)
        volume.remove(relative)

    def set_times(self, data: Data, created: Optional[float] = None, modified: Optional[float] = None,
                  accessed: Optional[float] = None, *, context: Optional[Context]) -> None:
        self._require(data, DataAccess.WRITE, context, data.path)
        data = DataImpl.cast_from(data)
        times = data.times
        data.set_times(DataTimes(created=times.created if created is None else created,
                                 modified=times.modified if modified is None else modified,
                                 accessed=times.accessed if accessed is None else accessed,
                                 changed=self._now()))

    def check_access(self, data: Data, access: DataAccess, *, context: Optional[Context]) -> bool:
        if context is None:
            return True
        if context.state != ContextState.ACTIVE:
            # Nothing can be done under a pending or ended context, not even what anyone can do
            return False
        identities = self._platform._identity_configuration
        # The context's identity, as it was established, and its privileges, fixed then
        identity = IdentityImpl.cast_from(context.identity)
        owner = data.owner
        if owner is not None and identity.same(owner):
            return True
        if has(context.privileges, DATA_READ_ANY if access == DataAccess.READ else DATA_WRITE_ANY):
            return True
        for subject, rights in data.access.items():
            if access not in rights:
                continue
            if isinstance(subject, GroupImpl):
                if identities.is_member_in(identity, subject, context.scope):
                    return True
            elif identity.same(subject):
                return True
        return False

    def _require(self, data: Data, access: DataAccess, context: Optional[Context], path: str) -> None:
        """Raises PermissionError unless the data can be accessed under the context."""
        if not self.check_access(data, access, context=context):
            raise PermissionError(f"{context.identity!r} has no right to {access.name.lower()} {path}.")

    def properties(self, data: Data) -> Dict[str, Any]:
        return DataImpl.cast_from(data).properties

    # ------------------------------------------------------------------------------------------------------------------
    # Internal
    def _now(self) -> float:
        return self._platform.clock.current_time()

    def _locate(self, node: Node, path: str, service: Optional[Service]) -> Optional[Tuple[MountImpl, str]]:
        """The mount covering the path, the longest mount point first, and the path within its volume."""
        best: Optional[Tuple[MountImpl, str]] = None
        for mount in self.mounts(node, service):
            mount = MountImpl.cast_from(mount)
            relative = mount.relative(path)
            if relative is not None and (best is None or len(mount.path) > len(best[0].path)):
                best = (mount, relative)
        return best

    @property
    def _keys(self):
        return self._platform._keys

    @staticmethod
    def _identity(context: Optional[Context]) -> Optional[IdentityImpl]:
        """The identity whose keys open seals: none for the environment itself, which has rights to everything, but
        whose reads still give sealed content sealed."""
        if context is None or context.state != ContextState.ACTIVE or context.identity is None:
            return None
        return IdentityImpl.cast_from(context.identity)

    @staticmethod
    def _writable_content(content: Any) -> Any:
        """What can be written: a string, a sealed value, or the entries of a store, e.g., a read one."""
        if isinstance(content, (list, tuple)) and all(isinstance(e, StoredCredential) for e in content):
            return tuple(content)
        if isinstance(content, (str, Sealed)):
            return content
        raise TypeError(f"Content of data must be a string, a sealed value, or stored credentials, not "
                        f"{type(content).__name__}.")

    def _sealed_with(self, content: Any, key: Optional[str]) -> Any:
        return content if key is None else self._keys.seal(content, self._keys.of_content(key))

    def _entries(self, content: Any) -> Content:
        """The entries of a store, as they are now: OPEN credentials with their contents, SEALED ones with hashes."""
        if not isinstance(content, CredentialStore):
            return content
        return tuple(StoredCredential(c.identity.name, c.content if c.security == CredentialSecurity.OPEN else
                                      self._keys.hash_of(c)) for c in content.credentials)

    def _modifiable(self, node: Node, path: str, service: Optional[Service], context: Optional[Context]) -> DataImpl:
        mount, relative = self._writable(node, path, service)
        data = VolumeImpl.cast_from(mount.volume).get(relative)
        if not data:
            raise FileNotFoundError(f"No data at {path}.")
        self._require(data, DataAccess.WRITE, context, path)
        return data

    def _writable(self, node: Node, path: str, service: Optional[Service]) -> Tuple[MountImpl, str]:
        location = self._locate(node, path, service)
        if not location:
            raise FileNotFoundError(f"No mount covers {path}.")
        if location[0].read_only:
            raise PermissionError(f"{path} is on a read-only mount at {location[0].path}.")
        return location


def _under(path: str, prefix: str) -> bool:
    return prefix == "/" or path == prefix or path.startswith(prefix + "/")


def create_data_from_config(platform: CYSTPlatform, cfg: DataConfig, id: str, owner: Identity,
                            access: Dict[Union[Identity, Group], List[DataAccess]]) -> DataImpl:
    """Data from the configuration, with its owner and access list resolved: built directly, nothing is stamped."""
    data = DataImpl(id, owner, cfg.path, cfg.description, cfg.content, cfg.size, access, cfg.times, cfg.properties)
    platform._general_configuration.add_object(data.id, data)
    return data
