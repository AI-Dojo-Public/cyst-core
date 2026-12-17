"""
The keys that seal protected sessions, and who holds them.

A session ending at a protected service is sealed with a key made for it, held by the services at its ends (forward
secrecy), or with the service's long-term key, a credential of its owner. On the way, a processor opens a seal if it
runs as one of the holders, or if it used the key's content (TrafficControl.use_key).
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Dict, List, Optional, Set

from cyst.api.logic.access import CredentialSecurity, CredentialType
from cyst.api.logic.sealing import Seal, SealKind

from cyst.platform.host.service import ServiceImpl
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

