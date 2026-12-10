"""
Names and IDs of the configuration items, and of the objects created from them.
"""
from typing import Any, Dict, List, Set, Tuple
from uuid import uuid4

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.configuration.host.service import ActiveServiceConfig, PassiveServiceConfig
from cyst.api.configuration.logic.data import DataConfig, VolumeConfig
from cyst.api.utils.counter import Counter
from cyst.api.environment.errors import ConfigurationError

from cyst.core.environment.configuration.references import children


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
    # data, created for each service and volume: their IDs are always derived when they are created.
    placements: Dict[str, Set[str]] = {}

    def per_instance(item: ConfigItem) -> bool:
        return isinstance(item, (DataConfig, VolumeConfig)) or len(placements.get(item.ref, ())) > 1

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

                if use_counter:
                    item_number = str(Counter().get_free(partial_id, taken.__contains__))
                    item.name = item.name + "_" + item_number
                    own_id = partial_id + "_" + item_number
                else:
                    own_id = partial_id

                if not per_instance(item):
                    item.id = own_id

            if item.id:
                use_id(item)
            processed_ref_set.add(item.ref)

        # The items nested in a service placed on several nodes are named after its first placement. A wrapper is
        # on the node of its service, and it is named after the node.
        for child in children(item):
            wrapper = isinstance(item, ActiveServiceConfig) and child is item.wrapper
            name_config_item(parent_id if wrapper else item.id or own_id, child)

    seen_refs: Set[str] = set()
    for item in items:
        collect_ids(item, seen_refs)
    for service_ref, wrapper_ref in wrapped:
        placements.setdefault(wrapper_ref, set()).update(placements.get(service_ref, ()))

    for item in items:
        name_config_item("", item)
