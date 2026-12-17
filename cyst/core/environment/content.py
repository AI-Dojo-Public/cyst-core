"""
The content rule: what a response carries is a value, a snapshot of what the destination answers. Never the
environment's objects, which would let the receiver watch them change, or change them, without an action. Sessions are
the exception: handles the receiver holds and passes back.
"""
import dataclasses
import datetime
from enum import Enum
from types import MappingProxyType
from typing import Any

from netaddr import IPAddress, IPNetwork
from semver import VersionInfo

from cyst.api.network.session import Session
from cyst.api.utils.duration import Duration

_SCALARS = (type(None), bool, int, float, complex, str, bytes, Enum, IPAddress, IPNetwork, VersionInfo, Duration,
            datetime.datetime, datetime.date, datetime.time, datetime.timedelta)


def value_of(content: Any, where: str = "content") -> Any:
    """
    The content as a response carries it: checked to be a value, with its containers copied, so that the sender's own
    stay its.

    :raises ValueError: If something in the content isn't a value, saying where.
    """
    if isinstance(content, _SCALARS) or isinstance(content, Session):
        return content
    if isinstance(content, tuple):
        items = [value_of(item, f"{where}[{i}]") for i, item in enumerate(content)]
        # Named tuples keep their type
        return type(content)._make(items) if hasattr(content, "_fields") else tuple(items)
    if isinstance(content, list):
        return [value_of(item, f"{where}[{i}]") for i, item in enumerate(content)]
    if isinstance(content, (set, frozenset)):
        return type(content)(value_of(item, f"{where}{{}}") for item in content)
    if isinstance(content, dict):
        return {value_of(key, f"{where} key"): value_of(item, f"{where}[{key!r}]") for key, item in content.items()}
    if isinstance(content, MappingProxyType):
        # Read-only already, as the descriptions hold their mappings
        for key, item in content.items():
            value_of(key, f"{where} key")
            value_of(item, f"{where}[{key!r}]")
        return content
    if dataclasses.is_dataclass(content) and not isinstance(content, type):
        if not content.__dataclass_params__.frozen:
            raise ValueError(f"{where} is a {type(content).__name__}, a dataclass that isn't frozen, so not a value.")
        for f in dataclasses.fields(content):
            value_of(getattr(content, f.name), f"{where}.{f.name}")
        return content
    raise ValueError(f"{where} is a {type(content).__name__}, not a value. A response carries values, e.g., a "
                     f"description of an environment's object instead of the object (see cyst.api.utils.description).")
