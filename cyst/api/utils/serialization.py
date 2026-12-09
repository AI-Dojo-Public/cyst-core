"""
Helpers for making dataclasses serializable with pyserde.

pyserde handles dataclasses, standard collections, primitive types and enums. Fields of other types need a serializer
and a deserializer in their field metadata. These helpers provide them for the types that are common in CYST, so that
classes of behavioral models and metadata extensions don't have to repeat them.

Example:

.. code-block:: python

    from dataclasses import dataclass
    from serde import serde

    @serde
    @dataclass
    class Observation:
        src_ip: Optional[IPAddress] = ip_field(default=None)
        flags: TCPFlags = flags_field(TCPFlags, default=TCPFlags.S)
        took: Duration = duration_field(default=msecs(20))
"""

from dataclasses import field
from typing import Any, Optional, Type

from deprecated.sphinx import versionadded
from flags import Flags
from netaddr import IPAddress

from cyst.api.utils.duration import secs


def _ip_to_str(value: Optional[IPAddress]) -> Optional[str]:
    return None if value is None else str(value)


def _ip_from_str(value: Optional[str]) -> Optional[IPAddress]:
    return None if value is None else IPAddress(value)


def ip_field(**kwargs) -> Any:
    """
    Creates a dataclass field of the type IPAddress (or Optional[IPAddress]), which pyserde serializes as a string.

    :param kwargs: Arguments of :func:`dataclasses.field`, such as `default`.

    :return: The field.
    """
    metadata = dict(kwargs.pop("metadata", {}))
    metadata["serde_serializer"] = _ip_to_str
    metadata["serde_deserializer"] = _ip_from_str
    return field(metadata=metadata, **kwargs)


def flags_field(flags_type: Type[Flags], **kwargs) -> Any:
    """
    Creates a dataclass field of a py-flags type, which pyserde serializes as a string, e.g., "S|A".

    :param flags_type: The type of the flags.
    :type flags_type: Type[Flags]

    :param kwargs: Arguments of :func:`dataclasses.field`, such as `default`.

    :return: The field.
    """
    metadata = dict(kwargs.pop("metadata", {}))
    metadata["serde_serializer"] = lambda value: None if value is None else value.to_simple_str()
    metadata["serde_deserializer"] = lambda value: None if value is None else flags_type.from_simple_str(value)
    return field(metadata=metadata, **kwargs)


@versionadded(version="0.7.0")
def duration_field(**kwargs) -> Any:
    """
    Creates a dataclass field of the type Duration (or Optional[Duration]), which pyserde serializes as a number of
    seconds.

    :param kwargs: Arguments of :func:`dataclasses.field`, such as `default`.

    :return: The field.
    """
    metadata = dict(kwargs.pop("metadata", {}))
    metadata["serde_serializer"] = lambda value: None if value is None else value.to_float()
    metadata["serde_deserializer"] = lambda value: None if value is None else secs(value)
    return field(metadata=metadata, **kwargs)
