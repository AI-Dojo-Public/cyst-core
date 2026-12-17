from dataclasses import dataclass
from enum import Enum, auto

from deprecated.sphinx import versionadded


@versionadded(version="0.7.0")
class SealKind(Enum):
    """
    How something was protected, so that not everyone who holds it can read it, and so how it opens.

    Possible values:
        :KEY: Encrypted with a key: it opens with the key's content, e.g., TLS, a VPN tunnel, an encrypted volume. Keys
            are credentials (see :class:`cyst.api.logic.access.CredentialType`), so they can be stored, stolen and
            used.
        :HASH: Hashed: it never opens. A guess can be checked against it, and some protocols accept the hash itself,
            e.g., a password store.
    """
    KEY = auto()
    HASH = auto()


@versionadded(version="0.7.0")
@dataclass(frozen=True)
class Seal:
    """
    The protection of something, as whoever can't open it sees it: what kind it is and which seal it is, not the means
    to open it.

    :param kind: The kind of the seal.
    :type kind: SealKind

    :param id: An opaque ID of the seal, the same for everything sealed with the same key. It reveals nothing of the
        key.
    :type id: str

    :param ephemeral: Whether the key exists only as long as what it protects, e.g., the key of a channel with forward
        secrecy: no key obtained later opens it.
    :type ephemeral: bool
    """
    kind: SealKind
    id: str
    ephemeral: bool = False


@versionadded(version="0.7.0")
@dataclass(frozen=True)
class Sealed:
    """
    A value that can't be read without opening its seal, as whoever holds it sees it: a ciphertext, a hash. What it
    stands for stays with the environment. Equal values stand for the same sealed content, as equal ciphertexts do.

    A value sealed with a key (:attr:`SealKind.KEY`) opens with the key's content, or for an identity that holds the
    key, e.g., when data are read (see :func:`cyst.api.environment.configuration.DataConfiguration.read`). A hash
    (:attr:`SealKind.HASH`) never opens.

    :param seal: The seal of the value.
    :type seal: Seal

    :param id: An opaque ID of the value.
    :type id: str
    """
    seal: Seal
    id: str
