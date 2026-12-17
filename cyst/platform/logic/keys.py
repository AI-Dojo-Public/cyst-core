"""
The keys that seal protected sessions and data, who holds them, and the sealed values.

A session ending at a protected service is sealed with a key made for it, held by the services at its ends (forward
secrecy), or with the service's long-term key, a credential of its owner. On the way, a processor opens a seal if it
runs as one of the holders, or if it used the key's content (TrafficControl.use_key).

Data and volumes are sealed with keys that are credentials of identities, which hold them, or with keys made from a
content an actor chose, held by nobody. Keys with equal contents are one key. A sealed value stands for what it seals,
which is kept here; a hash stands for a credential's content and never opens.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional, Set, Tuple

from cyst.api.logic.access import CredentialSecurity, CredentialType, StoredCredential
from cyst.api.logic.sealing import Seal, SealKind, Sealed

from cyst.platform.host.service import ServiceImpl
from cyst.platform.logic.access import CredentialImpl
from cyst.platform.logic.identity import IdentityImpl

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform


@dataclass
class _Key:
    seal: Seal
    # The content, which can be stolen; None for a key that exists only while its exchange lasts
    content: Optional[str]
    holders: List[IdentityImpl] = field(default_factory=list)


class Keys:

    def __init__(self, platform: CYSTPlatform):
        self._platform = platform
        self._keys: Dict[str, _Key] = {}
        # A service's long-term key, by the service's ID
        self._of_service: Dict[str, Seal] = {}
        # The key contents a processor used, by the processor's identity in the run
        self._used: Dict[int, Set[str]] = {}
        # The keys of data and volumes, by their contents
        self._of_content: Dict[str, Seal] = {}
        # What sealed values stand for, by their IDs
        self._sealed: Dict[str, Any] = {}
        # The hashes of credentials, by the credential and the content hashed
        self._hashes: Dict[Tuple[int, str], Sealed] = {}
        self._hash_seals: Dict[int, Seal] = {}
        # The hashes that yield to cracking, by their IDs
        self._crackable: Set[str] = set()

    def of_service(self, service: ServiceImpl) -> Seal:
        """The long-term key of a service: a credential of its owner, made when first needed."""
        if service.id not in self._of_service:
            credential = self._platform._access_configuration.create_credential(
                service.owner, CredentialType.KEY, CredentialSecurity.OPEN, context=None)
            seal = Seal(SealKind.KEY, str(uuid.uuid4()))
            self._keys[seal.id] = _Key(seal, self._platform._access_configuration.credential_content(credential),
                                       [IdentityImpl.cast_from(service.owner)])
            self._of_service[service.id] = seal
        return self._of_service[service.id]

    def ephemeral(self, *holders: Optional[ServiceImpl]) -> Seal:
        """A key made for one exchange, held by the services at its ends, which nobody else can have."""
        seal = Seal(SealKind.KEY, str(uuid.uuid4()), ephemeral=True)
        self._keys[seal.id] = _Key(seal, None, [IdentityImpl.cast_from(s.owner) for s in holders if s is not None])
        return seal

    def use(self, processor: object, content: str) -> None:
        self._used.setdefault(id(processor), set()).add(content)

    def opens(self, seal: Seal, processor: object, identity: Optional[IdentityImpl]) -> bool:
        """Whether a processor running as an identity opens a seal: it holds the key by its identity, or used its
        content."""
        key = self._keys.get(seal.id)
        if key is None:
            return False
        if identity is not None and any(identity.same(holder) for holder in key.holders):
            return True
        return key.content is not None and key.content in self._used.get(id(processor), set())

    def of_content(self, content: str, holders: Iterable[IdentityImpl] = ()) -> Seal:
        """The key with a content, e.g., of a credential, which its identity holds, or one an actor chose."""
        if content not in self._of_content:
            seal = Seal(SealKind.KEY, str(uuid.uuid4()))
            self._keys[seal.id] = _Key(seal, content)
            self._of_content[content] = seal
        key = self._keys[self._of_content[content].id]
        for holder in holders:
            if not any(holder.same(h) for h in key.holders):
                key.holders.append(holder)
        return key.seal

    def unlocks(self, seal: Seal, key: Optional[str], identity: Optional[IdentityImpl]) -> bool:
        """Whether a seal of data or a volume opens with a key's content, or for an identity holding the key."""
        k = self._keys.get(seal.id)
        if k is None:
            return False
        if key is not None and k.content == key:
            return True
        return identity is not None and any(identity.same(holder) for holder in k.holders)

    def matches(self, seal: Seal, key: str) -> bool:
        k = self._keys.get(seal.id)
        return k is not None and k.content == key

    def seal(self, value: Any, seal: Seal) -> Sealed:
        """A value sealed with a key."""
        sealed = Sealed(seal, str(uuid.uuid4()))
        self._sealed[sealed.id] = value
        return sealed

    def content_of(self, sealed: Sealed) -> Any:
        """What a sealed value stands for, not to be given to whoever can't open it."""
        return self._sealed[sealed.id]

    def hash_of(self, credential: CredentialImpl) -> Sealed:
        """The hash of a credential's content: the same for the same content, a new one when the content changes."""
        index = (id(credential), credential.content)
        if index not in self._hashes:
            seal = self._hash_seals.setdefault(id(credential), Seal(SealKind.HASH, str(uuid.uuid4())))
            self._hashes[index] = Sealed(seal, str(uuid.uuid4()))
            self._sealed[self._hashes[index].id] = credential.content
            if credential.crackable:
                self._crackable.add(self._hashes[index].id)
        return self._hashes[index]

    def cracked(self, value: Any) -> Any:
        """A value with its crackable hashes replaced by their contents, also in stored credentials."""
        if isinstance(value, Sealed):
            return self._sealed[value.id] if value.id in self._crackable else value
        if isinstance(value, tuple) and all(isinstance(e, StoredCredential) for e in value):
            return tuple(replace(e, value=self.cracked(e.value)) for e in value)
        return value
