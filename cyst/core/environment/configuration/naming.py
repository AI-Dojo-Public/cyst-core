"""
Names and IDs of the configuration items, and of the objects created from them.
"""
from typing import Any, Dict, List, Set, Tuple
from uuid import uuid4

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.configuration.host.service import ActiveServiceConfig, PassiveServiceConfig
from cyst.api.configuration.logic.access import AccessSchemeConfig, AuthenticationProviderConfig, CredentialConfig
from cyst.api.configuration.logic.data import AccessConfig, DataConfig, VolumeConfig
from cyst.api.configuration.logic.identity import GroupConfig, IdentityConfig, IdentityGrantConfig, InboxConfig, \
    ScopeConfig
from cyst.api.logic.access import AuthenticationProviderType
from cyst.api.utils.counter import Counter
from cyst.api.environment.errors import ConfigurationError

from cyst.core.environment.configuration.references import children


def per_service(item: ConfigItem) -> bool:
    """Whether an item is created for each passive service that uses it: an access scheme and its authentication
    providers, except remote and proxy ones, which are shared."""
    if isinstance(item, AuthenticationProviderConfig):
        return item.provider_type not in (AuthenticationProviderType.REMOTE, AuthenticationProviderType.PROXY)
    return isinstance(item, AccessSchemeConfig)


def name_items(items: List[ConfigItem], refs: Dict[str, Any]) -> None:
    """Gives names and IDs to the configuration items, the top-level ones and everything nested in them."""
    # Construct names and IDs. All objects of a run share one set of IDs: an ID given explicitly must be unique, and
    # a derived one is made unique by the counter. Derived IDs avoid the explicit ones, wherever they are.
    processed_ref_set = set()
    ids: Dict[str, str] = {}
    taken: Set[str] = set()
    # The configuration of a service can be placed on several nodes, and each placement is a service of its own.
    # Without an explicit ID, which can't be shared, such a configuration has no ID: each service derives its own
    # from its node when it is created. The same goes for volumes, created for each node (unless shared), and for
    # data, created for each service and volume: their IDs are always derived when they are created. So are the
    # access schemes, created for each service with their local providers and authorizations. Identities, created in
    # each scope they are configured in, have no IDs: an identity is its scope and its identifier. Nor do groups, or the
    # entries of access lists.
    placements: Dict[str, Set[str]] = {}

    def per_instance(item: ConfigItem) -> bool:
        return isinstance(item, (DataConfig, VolumeConfig, IdentityConfig, GroupConfig, AccessConfig,
                                 CredentialConfig, InboxConfig, IdentityGrantConfig)) or \
            per_service(item) or len(placements.get(item.ref, ())) > 1

    # The IDs of per-service access items are derived from the service alone, e.g., "<service ID>.authorization_3",
    # however deep they are nested. Their numbers are unique in the run, so that two of them can't clash in a service.
    access_names: Set[str] = set()
    # The same holds for the names of items created per instance, e.g., volumes, whose IDs are derived from the node
    # and the name when they are created: two of them on one node must not get the same number, wherever they are
    # nested, e.g., in two mounts.
    instance_names: Set[str] = set()

    # A wrapper is placed on the nodes of the services it wraps
    wrapped: List[Tuple[str, str]] = []

    def collect_ids(item: ConfigItem, seen: Set[str]):
        if item.ref in seen:
            return
        seen.add(item.ref)
        if item.id:
            taken.add(item.id)
        for child in children(item):
            if isinstance(item, ActiveServiceConfig) and child is item.wrapper:
                wrapped.append((item.ref, child.ref))
            elif isinstance(child, (ActiveServiceConfig, PassiveServiceConfig)):
                placements.setdefault(child.ref, set()).add(item.ref)
            collect_ids(child, seen)

    def use_id(item: ConfigItem):
        if ids.setdefault(item.id, item.ref) != item.ref:
            raise ConfigurationError(f"The ID '{item.id}' is used by two configuration items: '{ids[item.id]}' and "
                                     f"'{item.ref}'. IDs must be unique in a run.")
        taken.add(item.id)

    # TODO: I am ignoring the whole network configuration, because nobody is using it. Should it be removed?
    def name_config_item(parent_id: str, item: ConfigItem):
        # Some configuration items are shared in multiple places, but for each ref there should be only one object
        # with distinct id. So if we hit an already used ref, we assign it an existing id.
        if item.ref in processed_ref_set:
            other = refs[item.ref]
            item.name = other.name
            item.id = other.id
            own_id = item.id
        else:
            use_counter = False
            if not item.name:
                # This is for the case when someone directly sets a name to empty string
                if item.id:
                    item.name = item.id
                else:
                    item.name = str(uuid4())
            elif item.name.startswith("__"):
                item.name = item.name.removeprefix("__")
                use_counter = True

            own_id = item.id
            if not item.id:
                partial_id = parent_id + "." + item.name if parent_id else item.name

                if use_counter and per_service(item):
                    item.name = item.name + "_" + str(Counter().get_free(item.name, access_names.__contains__))
                    own_id = parent_id + "." + item.name if parent_id else item.name
                elif use_counter and per_instance(item):
                    item.name = item.name + "_" + str(Counter().get_free(item.name, instance_names.__contains__))
                    instance_names.add(item.name)
                    own_id = parent_id + "." + item.name if parent_id else item.name
                elif use_counter:
                    item_number = str(Counter().get_free(partial_id, taken.__contains__))
                    item.name = item.name + "_" + item_number
                    own_id = partial_id + "_" + item_number
                else:
                    own_id = partial_id
                if per_service(item):
                    access_names.add(item.name)

                if not per_instance(item):
                    item.id = own_id

            if item.id:
                use_id(item)
            processed_ref_set.add(item.ref)

        # The items nested in a service placed on several nodes are named after its first placement. A wrapper is
        # on the node of its service, and it is named after the node. A shared scope, e.g., one trusted by another, is
        # on its own, not in what refers to it.
        for child in children(item):
            wrapper = isinstance(item, ActiveServiceConfig) and child is item.wrapper
            if isinstance(child, ScopeConfig):
                name_config_item("", child)
            elif isinstance(item, CredentialConfig):
                # A credential's providers are named where they are used: in a service, or as a scope's authorities
                continue
            else:
                name_config_item(parent_id if wrapper else item.id or own_id, child)

    seen_refs: Set[str] = set()
    for item in items:
        collect_ids(item, seen_refs)
    for service_ref, wrapper_ref in wrapped:
        placements.setdefault(wrapper_ref, set()).update(placements.get(service_ref, ()))

    for item in items:
        name_config_item("", item)
