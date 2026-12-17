from dataclasses import dataclass, field
from deprecated.sphinx import versionadded, versionchanged
from typing import Any, Dict, List, Optional, Union
from uuid import uuid4

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.configuration.logic.access import CredentialConfig
from cyst.api.configuration.logic.identity import GroupConfig, IdentityConfig
from cyst.api.logic.data import DataAccess, DataTimes


@versionadded(version="0.7.0")
@dataclass
class AccessConfig(ConfigItem):
    """ Configuration of an entry of an access list: who, and which rights.

    :param subject: Whom the entry applies to: an identity or a group, inline or by its ref, e.g.,
        :data:`cyst.api.configuration.logic.identity.EVERYONE`. An identity or a group configured in several scopes is
        the one in the scope of the node the data is on; otherwise it must be in exactly one scope.
    :type subject: Union[IdentityConfig, GroupConfig, str]

    :param rights: The rights.
    :type rights: List[DataAccess]
    """
    subject: Union[IdentityConfig, GroupConfig, str]
    rights: List[DataAccess]
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__access"
    id: str = ""


@versionchanged(version="0.7.0", reason="Added foreign_owner, key, and credentials.")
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

    :param access: The access list. The owner can always read and write.
    :type access: List[Union[AccessConfig, str]]

    :param times: The timestamps of the data. Unset ones stay None; set only those a scenario needs.
    :type times: DataTimes

    :param properties: Free properties of the data, under namespaced keys.
    :type properties: Dict[str, Any]

    :param foreign_owner: The owner of the data if it is an identity of another scope, e.g., a domain user, or if the
        data is in a shared volume; inline or by its ref. Mutually exclusive with owner.
    :type foreign_owner: Optional[Union[IdentityConfig, str]]

    :param key: The key the content is sealed with, e.g., of an encrypted backup or a password vault: a credential,
        inline or by its ref, with no providers. If it is a credential of an identity, the identity holds the key, and
        reads the content without giving it. Reading the data without the key gives a
        :class:`cyst.api.logic.sealing.Sealed` value.
    :type key: Optional[Union[CredentialConfig, str]]

    :param credentials: The credentials the data store, e.g., /etc/shadow, a keytab, or a configuration file with a
        database password, inline or by their refs; a credential must be one of an identity's. Reading the data gives
        their entries (:class:`cyst.api.logic.access.StoredCredential`), which follow the credentials: the content of
        OPEN ones and the hash of SEALED ones. HIDDEN credentials can't be stored in data. Mutually exclusive with
        content.
    :type credentials: List[Union[CredentialConfig, str]]
    """
    owner: str
    description: str
    path: str = ""
    content: str = ""
    size: int = 0
    access: List[Union[AccessConfig, str]] = field(default_factory=list)
    times: DataTimes = field(default_factory=DataTimes)
    properties: Dict[str, Any] = field(default_factory=dict)
    foreign_owner: Optional[Union[IdentityConfig, str]] = None
    key: Optional[Union[CredentialConfig, str]] = None
    credentials: List[Union[CredentialConfig, str]] = field(default_factory=list)
    ref: str = field(default_factory=lambda: str(uuid4()))
    name: str = "__data"
    id: str = ""


@versionchanged(version="0.7.0", reason="A volume is shared only if configured so; otherwise each node gets its own. "
                                        "Added key.")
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

    :param key: The key the volume is sealed with at rest, e.g., LUKS: a credential, inline or by its ref, with no
        providers. Mounts in the configuration are unlocked, as by a key file; a mount at runtime needs the key (see
        :func:`cyst.api.environment.configuration.DataConfiguration.mount`). Through a mount, the data are as if the
        volume weren't sealed.
    :type key: Optional[Union[CredentialConfig, str]]
    """
    data: List[Union[DataConfig, str]] = field(default_factory=list)
    persistent: bool = True
    shared: bool = False
    key: Optional[Union[CredentialConfig, str]] = None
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
