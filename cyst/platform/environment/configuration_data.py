from __future__ import annotations

import uuid

from dataclasses import replace
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple, Union

from cyst.api.configuration.logic.data import DataConfig
from cyst.api.environment.configuration import DataConfiguration
from cyst.api.host.service import Service
from cyst.api.logic.access import AccessLevel
from cyst.api.logic.data import Data, DataAccess, DataTimes, Mount, Volume
from cyst.api.logic.identity import Identity
from cyst.api.network.node import Node
from cyst.api.environment.errors import ConfigurationError

from cyst.platform.host.service import PassiveServiceImpl
from cyst.platform.logic.data import DataImpl, MountImpl, VolumeImpl, normalize_path
from cyst.platform.network.node import NodeImpl

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform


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
              service: Optional[Service] = None) -> Mount:
        if (node is None) == (service is None):
            raise ConfigurationError("Exactly one of node and service must be provided to mount a volume.")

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

    def read(self, node: Node, path: str, service: Optional[Service] = None) -> str:
        data = self.resolve(node, path, service)
        if not data:
            raise FileNotFoundError(f"No data at {path}.")
        data = DataImpl.cast_from(data)
        data.set_times(replace(data.times, accessed=self._now()))
        return data._content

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

    def create(self, node: Node, path: str, owner: Union[Identity, str], content: str, size: int,
               service: Optional[Service] = None, description: str = "",
               access: Optional[Dict[str, List[DataAccess]]] = None,
               properties: Optional[Dict[str, Any]] = None) -> Data:
        mount, relative = self._writable(node, path, service)
        if isinstance(owner, str):
            owner = self._platform._identity_configuration.resolve(
                self._platform._identity_configuration.node_scope(node), owner)
        volume = VolumeImpl.cast_from(mount.volume)
        if volume.get(relative):
            raise FileExistsError(f"There is data at {path} already.")

        now = self._now()
        data = DataImpl(None, owner, relative, description, content, size, access, DataTimes(now, now, now, now),
                        properties)
        self._platform._general_configuration.add_object(data.id, data)
        volume.add(data)
        return data

    def write(self, node: Node, path: str, content: str, size: int, service: Optional[Service] = None) -> Data:
        mount, relative = self._writable(node, path, service)
        data = VolumeImpl.cast_from(mount.volume).get(relative)
        if not data:
            raise FileNotFoundError(f"No data at {path}.")

        now = self._now()
        data.set_content(content, size)
        data.set_times(replace(data.times, modified=now, changed=now))
        return data

    def delete(self, node: Node, path: str, service: Optional[Service] = None) -> None:
        mount, relative = self._writable(node, path, service)
        volume = VolumeImpl.cast_from(mount.volume)
        if not volume.get(relative):
            raise FileNotFoundError(f"No data at {path}.")
        volume.remove(relative)

    def set_times(self, data: Data, created: Optional[float] = None, modified: Optional[float] = None,
                  accessed: Optional[float] = None) -> None:
        data = DataImpl.cast_from(data)
        times = data.times
        data.set_times(DataTimes(created=times.created if created is None else created,
                                 modified=times.modified if modified is None else modified,
                                 accessed=times.accessed if accessed is None else accessed,
                                 changed=self._now()))

    def check_access(self, data: Data, identity: str, access: DataAccess,
                     access_level: AccessLevel = AccessLevel.LIMITED) -> bool:
        if access_level == AccessLevel.ELEVATED or identity == data.owner.name:
            return True
        rights = data.access.get(identity, frozenset()) | data.access.get("*", frozenset())
        return access in rights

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

    def _writable(self, node: Node, path: str, service: Optional[Service]) -> Tuple[MountImpl, str]:
        location = self._locate(node, path, service)
        if not location:
            raise FileNotFoundError(f"No mount covers {path}.")
        if location[0].read_only:
            raise PermissionError(f"{path} is on a read-only mount at {location[0].path}.")
        return location


def _under(path: str, prefix: str) -> bool:
    return prefix == "/" or path == prefix or path.startswith(prefix + "/")


def create_data_from_config(platform: CYSTPlatform, cfg: DataConfig, id: str, owner: Identity) -> DataImpl:
    """Data from the configuration: built directly, nothing is stamped."""
    data = DataImpl(id, owner, cfg.path, cfg.description, cfg.content, cfg.size, cfg.access, cfg.times,
                    cfg.properties)
    platform._general_configuration.add_object(data.id, data)
    return data
