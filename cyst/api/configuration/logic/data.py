from dataclasses import dataclass, field
from deprecated.sphinx import versionchanged
from typing import Any, Dict, List, Optional, Union
from uuid import uuid4

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.configuration.logic.identity import IdentityConfig
from cyst.api.logic.data import DataAccess, DataTimes


@versionchanged(version="0.7.0", reason="Added foreign_owner.")
@dataclass
class DataConfig(ConfigItem):
    """ Configuration of a data element.

    Data can be attached to passive services (public and private data), or stored in volumes (see
    :class:`VolumeConfig`). Each service and each volume gets its own data: a configuration of data used by several
    of them is data in each. Without an explicit id, the data's ID is derived from its service or volume.

    :param owner: The owner of the data, by its name in the scope of the node the data is on. If the node doesn't
        configure it, it is created there. Mutually exclusive with foreign_owner; empty if that is given. Data in a
        shared volume is on no single node, so it must use foreign_owner.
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

    :param foreign_owner: The owner of the data if it is an identity of another scope, e.g., a domain user, or if the
        data is in a shared volume; inline or by its ref. Mutually exclusive with owner.
    :type foreign_owner: Optional[Union[IdentityConfig, str]]
    """
    owner: str
    description: str
    path: str = ""
    content: str = ""
    size: int = 0
    access: Dict[str, List[DataAccess]] = field(default_factory=dict)
    times: DataTimes = field(default_factory=DataTimes)
    properties: Dict[str, Any] = field(default_factory=dict)
    foreign_owner: Optional[Union[IdentityConfig, str]] = None
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__data"
    id: str = ""


@versionchanged(version="0.7.0", reason="A volume is shared only if configured so; otherwise each node gets its own.")
@dataclass
class VolumeConfig(ConfigItem):
    """ Configuration of a volume: a store of data, defined independently of nodes, and mounted where it is used (see
    :class:`MountConfig`).

    Unless it is shared, the configuration is a template: each node mounting it gets its own volume, with its own
    copy of the data. The mounts of a node and of its services are on the same node, so they get the same volume.
    Its ID is derived from the node, unless an explicit id is given, which then can't be used on more than one node.

    A shared volume is one volume for the whole run, the same in every mount, e.g., a network share.

    :param data: The data in the volume.
    :type data: List[Union[DataConfig, str]]

    :param persistent: Whether the volume survives a restart. An ephemeral volume is wiped by whoever models a
        restart.
    :type persistent: bool

    :param shared: Whether all mounts share one volume. If not, each node mounting it gets its own.
    :type shared: bool
    """
    data: List[Union[DataConfig, str]] = field(default_factory=list)
    persistent: bool = True
    shared: bool = False
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__volume"
    id: str = ""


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
