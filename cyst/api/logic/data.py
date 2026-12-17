from abc import ABC, abstractmethod
from dataclasses import dataclass
from deprecated.sphinx import versionadded, versionchanged
from enum import Enum, auto
from typing import FrozenSet, List, Mapping, Optional, Union

from cyst.api.logic.identity import Group, Identity



class DataAccess(Enum):
    """
    A right to data.

    Possible values:
        :READ: Reading the data.
        :WRITE: Creating, changing, or deleting the data.
    """
    READ = auto()
    WRITE = auto()


@dataclass(frozen=True)
class DataTimes:
    """
    The timestamps of data, as forensic timelines use them (MACB). A timestamp is None unless set, either by the
    configuration, or by the data interface during the run (see
    :class:`cyst.api.environment.configuration.DataConfiguration`). Times are in the platform's clock.

    :param created: When the data was created.
    :type created: Optional[float]

    :param modified: When the content was last changed.
    :type modified: Optional[float]

    :param accessed: When the content was last read.
    :type accessed: Optional[float]

    :param changed: When the data, including its metadata, was last changed. It can't be set during the run, so it
        exposes changes of the other timestamps.
    :type changed: Optional[float]
    """
    created: Optional[float] = None
    modified: Optional[float] = None
    accessed: Optional[float] = None
    changed: Optional[float] = None


@versionadded(version="0.7.0")
@dataclass(frozen=True)
class DataDescription:
    """
    Data as an agent learns of it, e.g., by listing a directory with `cyst:data:list`: a snapshot of the metadata,
    like `ls -l` shows, taken when the response was made. The path is where it was found.

    :param owner: The name of the identity the data belongs to.
    :type owner: str

    :param description: What the data is, as the scenario's author labelled it (see :attr:`Data.description`).
    :type description: str

    :param size: The size of the content, in bytes.
    :type size: int

    :param access: The access list, by the names of its identities and groups.
    :type access: Mapping[str, FrozenSet[DataAccess]]

    :param times: The timestamps.
    :type times: DataTimes
    """
    owner: str
    description: str
    size: int
    access: Mapping[str, FrozenSet[DataAccess]]
    times: DataTimes


class Data(ABC):
    """
    This class represents an arbitrary data.

    Data can be used at different levels of abstraction. Abstract models may work with data attached to services
    (public and private data). Detailed ones work with data in volumes, which are mounted on nodes and services, have
    access lists, timestamps and content.

    This interface is the data's metadata only, what `stat` or `ls -l` would show. It deliberately has no access to the
    content: the content is obtained only by reading the data, see
    :func:`cyst.api.environment.configuration.DataConfiguration.read`, which also sets the access time. So whatever
    gets hold of a Data object, e.g., by listing a directory, has not read the content.

    It also hides some other information from agents: the data's ID, which models get by
    :func:`cyst.api.environment.configuration.GeneralConfiguration.get_object_id`, and its free properties, see
    :func:`cyst.api.environment.configuration.DataConfiguration.properties`.
    """

    @versionchanged(version="0.7.0", reason="The owner is an Identity, not its name.")
    @property
    @abstractmethod
    def owner(self) -> Identity:
        """
        The identity the data belongs to.

        :return: The owner.
        """

    @property
    @abstractmethod
    def description(self) -> str:
        """
        What the data is, for humans and LLM-driven agents, e.g., "pseudonymised clinical cohort". A label given by the
        scenario's author, not the content of the data.

        :rtype: str
        """

    @property
    @abstractmethod
    def path(self) -> str:
        """
        The path to a data. For data in a volume, the path is relative to the volume; the full path depends on where the
        volume is mounted.

        :rtype: str
        """

    @property
    @abstractmethod
    def size(self) -> int:
        """
        The size of the content, in bytes.

        :return: The size.
        """

    @property
    @abstractmethod
    def access(self) -> Mapping[Union[Identity, Group], FrozenSet[DataAccess]]:
        """
        The access list: an identity or a group, e.g., Everyone, and its rights. The owner can always read and write.
        Entries are kept by the identifiers of their identities and groups, as the owner is.

        :return: The access list.
        """

    @property
    @abstractmethod
    def times(self) -> DataTimes:
        """
        The timestamps of the data. They change only through the data interface.

        :return: The timestamps.
        """


class Volume(ABC):
    """
    A store of data, e.g., a disk, an NFS export, or a Kubernetes volume. A volume is defined independently of nodes,
    so it can be mounted in several places, which then share its data.
    """

    @property
    @abstractmethod
    def id(self) -> str:
        """
        The ID of the volume.

        :return: The ID.
        """

    @property
    @abstractmethod
    def persistent(self) -> bool:
        """
        Whether the volume survives a restart. An ephemeral volume, like Kubernetes `emptyDir`, is wiped by whoever
        models a restart.

        :return: True if the volume is persistent.
        """

    @property
    @abstractmethod
    def data(self) -> List[Data]:
        """
        The data in the volume. Use the data interface to change it.

        :return: The data.
        """


class Mount(ABC):
    """
    A volume attached at a mount point, on a node, where all its services see it, or on a service, where only that
    service sees it.
    """

    @property
    @abstractmethod
    def volume(self) -> Volume:
        """
        The mounted volume.

        :return: The volume.
        """

    @property
    @abstractmethod
    def path(self) -> str:
        """
        The mount point, an absolute path.

        :return: The mount point.
        """

    @property
    @abstractmethod
    def read_only(self) -> bool:
        """
        Whether data in the volume can't be created, changed, or deleted through this mount.

        :return: True if the mount is read-only.
        """
