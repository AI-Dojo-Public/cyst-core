import uuid

from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Tuple, Union

from cyst.api.logic.data import Data, DataAccess, DataTimes, Mount, Volume
from cyst.api.logic.identity import Group, Identity
from cyst.api.logic.sealing import Seal

from cyst.platform.logic.access import CredentialImpl
from cyst.platform.logic.identity import GroupImpl, IdentityImpl


class CredentialStore:
    """The content of data that store credentials: the credentials themselves, so that the entries follow them."""
    def __init__(self, credentials: Iterable[CredentialImpl]):
        self.credentials: Tuple[CredentialImpl, ...] = tuple(credentials)


class DataImpl(Data):
    def __init__(self, id: Optional[str], owner: Optional[Identity], path: str = "", description: str = "",
                 content: Any = "", size: int = 0,
                 access: Optional[Mapping[Union[Identity, Group], Iterable[DataAccess]]] = None,
                 times: Optional[DataTimes] = None, properties: Optional[Dict[str, Any]] = None):
        if id:
            self._id = id
        else:
            self._id = str(uuid.uuid4())
        self._owner = owner
        self._path = path
        self._description = description
        # Not exposed: the content is obtained only by reading the data (DataConfigurationImpl.read). A string, a sealed
        # value, the entries of a store as they were written, or a CredentialStore
        self._content = content
        self._size = size
        # Entries are kept by the identifiers of their identities and groups, as the owner is
        self._access: Dict[Union[IdentityImpl, GroupImpl], FrozenSet[DataAccess]] = {
            subject: frozenset(rights) for subject, rights in (access or {}).items()}
        self._times = times or DataTimes()
        self._properties: Dict[str, Any] = dict(properties) if properties else {}

    @property
    def id(self) -> str:
        return self._id

    @property
    def owner(self) -> Identity:
        # The owner is kept by its identifier, as a file keeps its UID
        return IdentityImpl.cast_from(self._owner).current() if self._owner else self._owner

    @property
    def path(self) -> str:
        return self._path

    @property
    def description(self) -> str:
        return self._description

    @property
    def size(self) -> int:
        return self._size

    @property
    def access(self) -> Mapping[Union[Identity, Group], FrozenSet[DataAccess]]:
        return {subject.current(): rights for subject, rights in self._access.items()}

    @property
    def times(self) -> DataTimes:
        return self._times

    @property
    def properties(self) -> Dict[str, Any]:
        return self._properties

    # Platform-side changes, made through the data interface
    def set_content(self, content: Any, size: int) -> None:
        self._content = content
        self._size = size

    def set_times(self, times: DataTimes) -> None:
        self._times = times

    @staticmethod
    def cast_from(o: Data) -> 'DataImpl':
        if isinstance(o, DataImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Data interface")


class VolumeImpl(Volume):
    def __init__(self, id: str, persistent: bool = True):
        self._id = id
        self._persistent = persistent
        self._data: Dict[str, DataImpl] = {}
        # The key the volume is sealed with at rest, if any
        self.seal: Optional[Seal] = None
        # Where the volume is mounted
        self.mounts: List['MountImpl'] = []

    @property
    def id(self) -> str:
        return self._id

    @property
    def persistent(self) -> bool:
        return self._persistent

    @property
    def data(self) -> List[Data]:
        return list(self._data.values())

    # Paths are relative to the volume
    def get(self, path: str) -> Optional[DataImpl]:
        return self._data.get(path)

    def add(self, data: DataImpl) -> None:
        self._data[data.path] = data

    def remove(self, path: str) -> None:
        del self._data[path]

    def clear(self) -> None:
        self._data.clear()

    @staticmethod
    def cast_from(o: Volume) -> 'VolumeImpl':
        if isinstance(o, VolumeImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Volume interface")


class MountImpl(Mount):
    def __init__(self, volume: VolumeImpl, path: str, read_only: bool = False, owner: Any = None):
        self._volume = volume
        self._path = normalize_path(path)
        self._read_only = read_only
        # The node or the passive service the volume is mounted on, which keeps the mount in its `mounts`
        self.owner = owner

    @property
    def volume(self) -> Volume:
        return self._volume

    @property
    def path(self) -> str:
        return self._path

    @property
    def read_only(self) -> bool:
        return self._read_only

    def relative(self, path: str) -> Optional[str]:
        """
        The path within the volume, if the full path is under this mount point, else None. The mount point itself is
        not data.
        """
        path = normalize_path(path)
        prefix = self._path if self._path == "/" else self._path + "/"
        if path.startswith(prefix) and len(path) > len(prefix):
            return path[len(prefix):]
        return None

    def full(self, relative: str) -> str:
        return (self._path if self._path == "/" else self._path + "/") + relative

    @staticmethod
    def cast_from(o: Mount) -> 'MountImpl':
        if isinstance(o, MountImpl):
            return o
        else:
            raise ValueError("Malformed underlying object passed with the Mount interface")


def normalize_path(path: str) -> str:
    """An absolute path without a trailing slash and repeated slashes."""
    parts = [p for p in path.split("/") if p]
    return "/" + "/".join(parts)
