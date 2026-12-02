from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union
from uuid import uuid4
from serde import serialize, coerce

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.logic.data import DataAccess, DataTimes


@serialize(type_check=coerce)
@dataclass
class DataConfig(ConfigItem):
    """ Configuration of a data element.

    Data can be attached to passive services (public and private data), or stored in volumes (see
    :class:`VolumeConfig`).

    :param owner: An identity of the owner of the data.
    :type owner: str

    :param description: What the data is, for humans and LLM-driven agents. Not its content.
    :type description: str

    :param path: A path to the data. In a volume, the path is relative to the volume. If left as an empty string, the
        path is not considered.
    :type path: str

    :param content: The content, a string standing for the actual bytes, e.g., a hash. Equal strings mean equal content.
        The bytes themselves are never a part of the simulation. At runtime, the content is obtainable only by reading
        the data (:func:`cyst.api.environment.configuration.DataConfiguration.read`), not from the Data object.
    :type content: str

    :param size: The size of the content, in bytes.
    :type size: int

    :param access: The access list: an identity, or "*" for anyone, and its rights. The owner can always read and
        write.
    :type access: Dict[str, List[DataAccess]]

    :param times: The timestamps of the data. Unset ones stay None; set only those a scenario needs.
    :type times: DataTimes

    :param properties: Free properties of the data, under namespaced keys.
    :type properties: Dict[str, Any]
    """
    owner: str
    description: str
    path: str = ""
    content: str = ""
    size: int = 0
    access: Dict[str, List[DataAccess]] = field(default_factory=dict)
    times: DataTimes = field(default_factory=DataTimes)
    properties: Dict[str, Any] = field(default_factory=dict)
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__data"
    id: str = ""


@serialize(type_check=coerce)
@dataclass
class VolumeConfig(ConfigItem):
    """ Configuration of a volume: a store of data, defined independently of nodes, so that it can be mounted in
    several places (see :class:`MountConfig`).

    :param data: The data in the volume.
    :type data: List[Union[DataConfig, str]]

    :param persistent: Whether the volume survives a restart. An ephemeral volume is wiped by whoever models a
        restart.
    :type persistent: bool
    """
    data: List[Union[DataConfig, str]] = field(default_factory=list)
    persistent: bool = True
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__volume"
    id: str = ""


@serialize(type_check=coerce)
@dataclass
class MountConfig(ConfigItem):
    """ Configuration of a mount: a volume attached at a mount point. Mounts are a part of a node, where all its
    services see them, or of a passive service, where only that service sees them.

    :param volume: The volume to mount.
    :type volume: Union[VolumeConfig, str]

    :param path: The mount point, an absolute path.
    :type path: str

    :param read_only: Whether data can't be created, changed, or deleted through the mount.
    :type read_only: bool
    """
    volume: Union[VolumeConfig, str]
    path: str
    read_only: bool = False
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__mount"
    id: str = ""
