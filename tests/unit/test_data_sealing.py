"""
Sealed data: file keys, volume keys, and stored credentials.

- Data sealed with a key read as their content with the key, or under a context whose identity holds the key, i.e.,
  has it as its credential; otherwise as a Sealed value. A key that doesn't open them fails; no key isn't a failure.
- A Sealed value can be written elsewhere and opened there: decryption offline, on the reader's own node.
- write and create seal what they write with a key; encrypt and decrypt seal and open data in place, keeping the
  data, under the write right. A key chosen at runtime is a key nobody holds; keys with equal contents are one key.
- A volume sealed with a key is mounted at runtime only with the key; mounts in the configuration are unlocked.
- Data storing credentials read as their entries: the content of OPEN credentials, a hash of SEALED ones, which
  follows the credential. HIDDEN credentials can't be stored, and stores have no other content.
- Cracking gives what reading gives, with the hashes of crackable credentials replaced by their contents, also in a
  copy of a store; the data don't change.
- A KNOWN_HASHED provider accepts the current hash of a registered credential as a proof (pass-the-hash); others
  accept only contents.
"""
import unittest

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import *
from cyst.api.environment.environment import Environment
from cyst.api.environment.errors import ConfigurationError, InvalidKeyError
from cyst.api.logic.access import StoredCredential
from cyst.api.logic.context import Context, ContextKind
from cyst.api.logic.data import DataAccess, Volume
from cyst.api.logic.privilege import Privileges
from cyst.api.logic.sealing import SealKind, Sealed
from cyst.api.network.node import Node

from cyst.core.environment.content import value_of
from cyst.platform.logic.context import ContextImpl
from cyst.platform.logic.identity import IdentityImpl, ScopeImpl

VAULT_KEY = "alice-vault-key"
DISK_KEY = "luks-passphrase"

ssh_password = AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL,
                                            credential_type=CredentialType.PASSWORD,
                                            credential_security=CredentialSecurity.SEALED)
app_password = AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL,
                                            credential_type=CredentialType.PASSWORD,
                                            credential_security=CredentialSecurity.OPEN)
ntlm = AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL,
                                    credential_type=CredentialType.PASSWORD,
                                    credential_security=CredentialSecurity.SEALED,
                                    verification=Verification.KNOWN_HASHED)
web_password = AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL,
                                            credential_type=CredentialType.PASSWORD,
                                            credential_security=CredentialSecurity.SEALED)
tpm = AuthenticationProviderConfig(provider_type=AuthenticationProviderType.LOCAL,
                                   credential_type=CredentialType.DEVICE,
                                   credential_security=CredentialSecurity.HIDDEN)


def create_configuration(shadow_credentials=None, vault_key=None, extra=(), alice_credentials=()):
    alice_password = CredentialConfig([ssh_password, ntlm, web_password], content="Winter2017", crackable=True)
    carol_password = CredentialConfig([ssh_password], content="correct horse battery staple")
    alice_key = vault_key or CredentialConfig([], content=VAULT_KEY)
    bob_password = CredentialConfig([app_password], content="hunter2")
    alice = IdentityConfig("alice", credentials=[alice_password, alice_key, *alice_credentials])
    bob = IdentityConfig("bob", credentials=[bob_password])
    carol = IdentityConfig("carol", credentials=[carol_password])
    everyone = [AccessConfig(EVERYONE, [DataAccess.READ, DataAccess.WRITE])]

    home = VolumeConfig(data=[
        DataConfig(owner="alice", description="password vault", path="alice/vault.kdbx", content="secrets",
                   size=2048, key=alice_key, access=everyone),
        DataConfig(owner="alice", description="notes", path="alice/notes.txt", content="plain", size=5,
                   access=everyone),
        *extra,
    ])
    etc = VolumeConfig(data=[
        DataConfig(owner="root", description="shadow", path="shadow", size=512, access=everyone,
                   credentials=shadow_credentials if shadow_credentials is not None else [alice_password,
                                                                                          bob_password,
                                                                                          carol_password]),
    ])
    # An encrypted disk, unlocked on the workstation by its key file
    disk = VolumeConfig(data=[DataConfig(owner="alice", description="backup", path="backup.tar", content="backup",
                                         size=4096, access=[AccessConfig(EVERYONE, [DataAccess.READ])])],
                        key=CredentialConfig([], content=DISK_KEY), id="disk")

    def passive(name, *providers, issues=ContextKind.CHANNEL):
        return PassiveServiceConfig(name=name, owner="root", version="1.0.0", local=False,
                                    access_level=AccessLevel.LIMITED,
                                    access_schemes=[AccessSchemeConfig(authentication_providers=[p], issues=issues)
                                                    for p in providers])

    workstation = NodeConfig(
        identities=[alice, bob, carol], active_services=[],
        passive_services=[passive("ssh", ssh_password), passive("app", app_password), passive("tpm", tpm),
                          passive("smb", ntlm, issues=ContextKind.TOKEN),
                          passive("web", web_password, issues=ContextKind.TOKEN)],
        mounts=[MountConfig(volume=home, path="/home"), MountConfig(volume=etc, path="/etc"),
                MountConfig(volume=disk, path="/mnt/disk")],
        interfaces=[InterfaceConfig(IPAddress("10.0.0.2"), IPNetwork("10.0.0.0/24"))],
        shell="", traffic_processors=[], id="workstation")
    attacker = NodeConfig(
        identities=[IdentityConfig("mallory")], active_services=[], passive_services=[],
        mounts=[MountConfig(volume=VolumeConfig(), path="/loot")],
        interfaces=[InterfaceConfig(IPAddress("10.0.0.66"), IPNetwork("10.0.0.0/24"))],
        shell="", traffic_processors=[], id="attacker")
    return [workstation, attacker]


class SealedDataTestCase(unittest.TestCase):

    def setUp(self) -> None:
        self._env = Environment.create()
        self._env.configure(*create_configuration())
        self._env.control.init()
        self.data = self._env.configuration.data
        general = self._env.configuration.general
        self.ws = general.get_object_by_id("workstation", Node)
        self.attacker = general.get_object_by_id("attacker", Node)
        self.alice = self.context(self.ws, "alice")
        self.bob = self.context(self.ws, "bob")
        self.mallory = self.context(self.attacker, "mallory")

    def tearDown(self) -> None:
        self._env.control.cleanup(force=True)
        self._env.control.commit()

    def context(self, node: Node, name: str) -> Context:
        identities = self._env.configuration.identity
        scope = identities.get_scope(node)
        return ContextImpl(ContextKind.OWN, IdentityImpl.cast_from(identities.get_identity(scope, name)),
                           Privileges(AccessLevel.LIMITED), ScopeImpl.cast_from(scope), node, None)

    def test_0000_file_keys(self) -> None:
        # The holder reads her vault as it is; others get the ciphertext, the same each time
        self.assertEqual("secrets", self.data.read(self.ws, "/home/alice/vault.kdbx", context=self.alice))
        sealed = self.data.read(self.ws, "/home/alice/vault.kdbx", context=self.bob)
        self.assertIsInstance(sealed, Sealed)
        self.assertEqual(SealKind.KEY, sealed.seal.kind)
        self.assertEqual(sealed, self.data.read(self.ws, "/home/alice/vault.kdbx", context=self.bob))
        # The environment has the right, but not the key
        self.assertEqual(sealed, self.data.read(self.ws, "/home/alice/vault.kdbx", context=None))
        # With the key, anyone reads it; with another, the decryption fails
        self.assertEqual("secrets", self.data.read(self.ws, "/home/alice/vault.kdbx", key=VAULT_KEY,
                                                   context=self.bob))
        with self.assertRaises(InvalidKeyError):
            self.data.read(self.ws, "/home/alice/vault.kdbx", key="guess", context=self.bob)
        # A key given for data that aren't sealed doesn't matter
        self.assertEqual("plain", self.data.read(self.ws, "/home/alice/notes.txt", key="guess", context=self.bob))
        # Metadata don't show the seal
        self.assertEqual(2048, self.data.resolve(self.ws, "/home/alice/vault.kdbx").size)

    def test_0001_offline_decryption(self) -> None:
        sealed = self.data.read(self.ws, "/home/alice/vault.kdbx", context=self.bob)
        # Exfiltrated as it is, and opened on the attacker's node with a stolen key
        self.data.create(self.attacker, "/loot/vault.kdbx", "mallory", sealed, 2048, context=self.mallory)
        self.assertEqual(sealed, self.data.read(self.attacker, "/loot/vault.kdbx", context=self.mallory))
        self.assertEqual("secrets", self.data.read(self.attacker, "/loot/vault.kdbx", key=VAULT_KEY,
                                                   context=self.mallory))

    def test_0002_write_with_key(self) -> None:
        self.data.create(self.attacker, "/loot/stash", "mallory", "tools", 10, key="mine", context=self.mallory)
        self.assertIsInstance(self.data.read(self.attacker, "/loot/stash", context=self.mallory), Sealed)
        self.assertEqual("tools", self.data.read(self.attacker, "/loot/stash", key="mine", context=self.mallory))
        self.data.write(self.attacker, "/loot/stash", "more tools", 20, key="other", context=self.mallory)
        self.assertEqual("more tools", self.data.read(self.attacker, "/loot/stash", key="other",
                                                      context=self.mallory))
        # Only what read gives can be written
        with self.assertRaises(TypeError):
            self.data.write(self.attacker, "/loot/stash", {"not": "content"}, 1, context=self.mallory)

    def test_0003_encrypt_and_decrypt(self) -> None:
        notes = self.data.resolve(self.ws, "/home/alice/notes.txt")
        owner = notes.owner
        # Ransomware run by bob, with the write right
        self.data.encrypt(self.ws, "/home/alice/notes.txt", "ransom", context=self.bob)
        self.assertIs(notes, self.data.resolve(self.ws, "/home/alice/notes.txt"))
        self.assertEqual(owner, notes.owner)
        self.assertIsNotNone(notes.times.modified)
        # Alice doesn't hold the attacker's key
        self.assertIsInstance(self.data.read(self.ws, "/home/alice/notes.txt", context=self.alice), Sealed)
        with self.assertRaises(InvalidKeyError):
            self.data.decrypt(self.ws, "/home/alice/notes.txt", "guess", context=self.alice)
        with self.assertRaises(InvalidKeyError):
            self.data.decrypt(self.ws, "/home/alice/notes.txt", context=self.alice)
        self.data.decrypt(self.ws, "/home/alice/notes.txt", "ransom", context=self.alice)
        self.assertEqual("plain", self.data.read(self.ws, "/home/alice/notes.txt", context=self.alice))
        # Her own key she doesn't need to give
        self.data.encrypt(self.ws, "/home/alice/notes.txt", VAULT_KEY, context=self.alice)
        self.assertIsInstance(self.data.read(self.ws, "/home/alice/notes.txt", context=self.bob), Sealed)
        self.data.decrypt(self.ws, "/home/alice/notes.txt", context=self.alice)
        self.assertEqual("plain", self.data.read(self.ws, "/home/alice/notes.txt", context=self.bob))
        # Plain data can't be decrypted
        with self.assertRaises(InvalidKeyError):
            self.data.decrypt(self.ws, "/home/alice/notes.txt", "ransom", context=self.alice)

    def test_0004_layers(self) -> None:
        # The vault encrypted by ransomware: the ransom key opens the outer layer, the holder the inner one
        self.data.encrypt(self.ws, "/home/alice/vault.kdbx", "ransom", context=self.bob)
        self.assertEqual("secrets", self.data.read(self.ws, "/home/alice/vault.kdbx", key="ransom",
                                                   context=self.alice))
        inner = self.data.read(self.ws, "/home/alice/vault.kdbx", key="ransom", context=self.bob)
        self.assertIsInstance(inner, Sealed)
        with self.assertRaises(InvalidKeyError):
            self.data.read(self.ws, "/home/alice/vault.kdbx", key=VAULT_KEY, context=self.bob)

    def test_0005_volume_keys(self) -> None:
        disk = self._env.configuration.general.get_object_by_id("disk", Volume)
        # Unlocked in the configuration
        self.assertEqual("backup", self.data.read(self.ws, "/mnt/disk/backup.tar", context=self.bob))
        # A stolen disk attached elsewhere needs the passphrase
        with self.assertRaises(PermissionError):
            self.data.mount(disk, "/mnt/stolen", node=self.attacker, context=self.mallory)
        with self.assertRaises(InvalidKeyError):
            self.data.mount(disk, "/mnt/stolen", node=self.attacker, key="guess", context=self.mallory)
        self.data.mount(disk, "/mnt/stolen", node=self.attacker, key=DISK_KEY, context=self.mallory)
        self.assertEqual("backup", self.data.read(self.attacker, "/mnt/stolen/backup.tar", context=self.mallory))

    def test_0006_credential_stores(self) -> None:
        entries = self.data.read(self.ws, "/etc/shadow", context=self.bob)
        self.assertIsInstance(entries, tuple)
        alice, bob, _ = entries
        self.assertEqual("alice", alice.identity)
        self.assertIsInstance(alice.value, Sealed)
        self.assertEqual(SealKind.HASH, alice.value.seal.kind)
        self.assertEqual(StoredCredential("bob", "hunter2"), bob)
        # The same hash for the same password, another when it changes
        self.assertEqual(entries, self.data.read(self.ws, "/etc/shadow", context=self.bob))
        access = self._env.configuration.access
        credential = next(c for c in access.credentials(self.alice.identity) if c.type == CredentialType.PASSWORD)
        access.set_credential_content(credential, "Spring2018", context=None)
        changed = self.data.read(self.ws, "/etc/shadow", context=self.bob)[0]
        self.assertNotEqual(alice.value, changed.value)
        self.assertEqual(alice.value.seal, changed.value.seal)
        # A dump written elsewhere stays as it was read
        self.data.create(self.attacker, "/loot/shadow", "mallory", entries, 512, context=self.mallory)
        self.assertEqual(entries, self.data.read(self.attacker, "/loot/shadow", context=self.mallory))

    def test_0008_cracking(self) -> None:
        entries = self.data.read(self.ws, "/etc/shadow", context=self.bob)
        # Dumped to the attacker's node, and cracked there: the weak password yields, the strong one doesn't
        self.data.create(self.attacker, "/loot/shadow", "mallory", entries, 512, context=self.mallory)
        alice, bob, carol = self.data.crack(self.attacker, "/loot/shadow", context=self.mallory)
        self.assertEqual(StoredCredential("alice", "Winter2017"), alice)
        self.assertEqual(StoredCredential("bob", "hunter2"), bob)
        self.assertEqual(entries[2], carol)
        # The data don't change
        self.assertEqual(entries, self.data.read(self.attacker, "/loot/shadow", context=self.mallory))
        # A single hash, too
        self.data.create(self.attacker, "/loot/hash", "mallory", entries[0].value, 64, context=self.mallory)
        self.assertEqual("Winter2017", self.data.crack(self.attacker, "/loot/hash", context=self.mallory))
        # Plain content stays as it is, and the read right is needed
        self.assertEqual("plain", self.data.crack(self.ws, "/home/alice/notes.txt", context=self.bob))
        with self.assertRaises(PermissionError):
            self.data.crack(self.attacker, "/loot/shadow", context=self.bob)

    def test_0009_pass_the_hash(self) -> None:
        contexts = self._env.configuration.context
        smb, web = self.ws.services["smb"], self.ws.services["web"]
        alice_hash = self.data.read(self.ws, "/etc/shadow", context=self.bob)[0].value
        # A provider accepting hashes takes the hash as the password; others don't
        self.assertIsNotNone(contexts.establish(smb, "alice", [alice_hash]))
        self.assertIsNone(contexts.establish(web, "alice", [alice_hash]))
        self.assertIsNotNone(contexts.establish(web, "alice", ["Winter2017"]))
        # Not someone else's hash, nor a ciphertext
        carol = self.data.read(self.ws, "/etc/shadow", context=self.bob)[2]
        self.assertIsNone(contexts.establish(smb, "alice", [carol.value]))
        vault = self.data.read(self.ws, "/home/alice/vault.kdbx", context=self.bob)
        self.assertIsNone(contexts.establish(smb, "alice", [vault]))
        # A changed password makes the old hash useless
        access = self._env.configuration.access
        for credential in access.credentials(self.alice.identity):
            if credential.type == CredentialType.PASSWORD:
                access.set_credential_content(credential, "Spring2018", context=None)
        self.assertIsNone(contexts.establish(smb, "alice", [alice_hash]))
        new_hash = self.data.read(self.ws, "/etc/shadow", context=self.bob)[0].value
        self.assertIsNotNone(contexts.establish(smb, "alice", [new_hash]))

    def test_0007_values_pass_the_content_rule(self) -> None:
        entries = self.data.read(self.ws, "/etc/shadow", context=self.bob)
        sealed = self.data.read(self.ws, "/home/alice/vault.kdbx", context=self.bob)
        self.assertEqual(entries, value_of(entries))
        self.assertIs(sealed, value_of(sealed))


class SealedDataConfigurationTestCase(unittest.TestCase):

    def configure(self, *items) -> None:
        env = Environment.create()
        try:
            env.configure(*items)
        finally:
            env.control.cleanup(force=True)

    def test_0000_content_and_credentials(self) -> None:
        both = DataConfig(owner="root", description="both", path="both", content="x",
                          credentials=[CredentialConfig([ssh_password])])
        with self.assertRaises(ConfigurationError):
            self.configure(*create_configuration(extra=[both]))

    def test_0001_hidden_credentials(self) -> None:
        chip = CredentialConfig([tpm])
        with self.assertRaises(ConfigurationError) as raised:
            self.configure(*create_configuration(shadow_credentials=[chip], alice_credentials=[chip]))
        self.assertIn("HIDDEN", str(raised.exception))

    def test_0002_keys_have_no_providers(self) -> None:
        with self.assertRaises(ConfigurationError):
            self.configure(*create_configuration(vault_key=CredentialConfig([ssh_password], content=VAULT_KEY)))

    def test_0003_stored_credentials_are_of_identities(self) -> None:
        with self.assertRaises(ConfigurationError):
            self.configure(*create_configuration(shadow_credentials=[CredentialConfig([ssh_password])]))


if __name__ == '__main__':
    unittest.main()
