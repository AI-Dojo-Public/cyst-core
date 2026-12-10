"""
References between configuration items: which fields hold them, the items nested in an item, and the resolution of
references (refs) to the items.
"""
from types import UnionType
from typing import Any, Dict, Iterable, Optional, Union, get_args, get_origin, get_type_hints

from cyst.api.configuration.configuration import ConfigItem
from cyst.api.configuration.logic.access import AuthenticationTokenConfig
from cyst.api.environment.errors import ConfigurationError


_reference_fields_cache: Dict[type, Dict[str, bool]] = {}


def refers_to_config_item(hint: Any) -> bool:
    if isinstance(hint, type):
        return issubclass(hint, ConfigItem)
    return get_origin(hint) in (Union, UnionType) and any(refers_to_config_item(arg) for arg in get_args(hint))


def reference_fields(cls: type) -> Dict[str, bool]:
    """
    The fields of a configuration item that can hold references to other items: those typed as items, or as lists of
    them. Maps each to whether it is a list.
    """
    if cls not in _reference_fields_cache:
        result = {}
        for name, hint in get_type_hints(cls).items():
            if name in ("ref", "id", "name"):
                continue
            is_list = get_origin(hint) is list
            if is_list:
                hint = next(iter(get_args(hint)), Any)
            if refers_to_config_item(hint):
                result[name] = is_list
        _reference_fields_cache[cls] = result
    return _reference_fields_cache[cls]


def children(item: ConfigItem) -> Iterable[ConfigItem]:
    """The configuration items nested in an item."""
    for value in item.__dict__.values():
        if isinstance(value, ConfigItem):
            yield value
        elif isinstance(value, list):
            for x in value:
                if isinstance(x, ConfigItem):
                    yield x


def resolve(refs: Dict[str, Any], item: ConfigItem, resolving: Optional[set] = None) -> ConfigItem:
    """
    Replaces the references in an item, and in the items it refers to, by the items. References are only the
    fields typed as configuration items (or lists of them), and they refer by `ref`. Any other string, e.g., an
    `id` or a name, is not a reference, even if it equals some item's `ref`.
    """
    resolving = resolving if resolving is not None else set()
    if item.ref in resolving:
        return item
    resolving.add(item.ref)

    # The platform takes the providers of authentication tokens as refs. They are checked, not replaced.
    if isinstance(item, AuthenticationTokenConfig):
        for provider in item.providers:
            referenced(refs, item, "providers", provider)
        return item

    for key, is_list in reference_fields(type(item)).items():
        value = getattr(item, key, None)
        # Fields named as refs, e.g., the ends of a connection, stay refs for the platform. They are checked.
        if key.endswith("_ref"):
            referenced(refs, item, key, value)
        elif is_list and isinstance(value, list):
            setattr(item, key, [resolve(refs, referenced(refs, item, key, element), resolving)
                                if isinstance(element, str) else element for element in value])
        elif isinstance(value, str):
            setattr(item, key, resolve(refs, referenced(refs, item, key, value), resolving))
    return item


def referenced(refs: Dict[str, Any], item: ConfigItem, key: str, ref: Any) -> Any:
    """The item a reference refers to. A string that is no item's ref is an error."""
    if not isinstance(ref, str):
        return ref
    if ref in refs:
        return refs[ref]

    where = f"{type(item).__name__}{f' {item.id!r}' if item.id else ''}, field '{key}',"
    owner = next((c for c in refs.values() if getattr(c, "id", None) == ref), None)
    if owner is not None:
        raise ConfigurationError(f"The configuration item {where} refers to {ref!r}, which is the id of a "
                                 f"{type(owner).__name__}. Configuration items refer to each other by ref, not by id: "
                                 f"use the item itself, or its ref.")
    raise ConfigurationError(f"The configuration item {where} refers to {ref!r}, which is not the ref of any "
                             f"configuration item.")
