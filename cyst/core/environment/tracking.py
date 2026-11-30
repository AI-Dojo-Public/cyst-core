from copy import deepcopy
from typing import Any, List, Optional

from cyst.api.environment.message import Message
from cyst.api.environment.platform_interface import PlatformMetadata
from cyst.api.environment.resources import EnvironmentResources
from cyst.api.environment.stores import DataStore, Tracking, TrackedEntry


class TrackingImpl(Tracking):

    def __init__(self, data_store: DataStore, resources: EnvironmentResources):
        self._data_store = data_store
        # The clock is available only after the platform is created, so it is looked up at tracking.
        self._resources = resources

    def track(self, category: str, entry: Any, message: Optional[Message] = None,
              metadata: Optional[List[str]] = None) -> None:
        if metadata and not message:
            raise ValueError("Metadata extensions can only be copied from a linked message.")

        values = {}
        if message and metadata:
            message_metadata = PlatformMetadata.cast_from(message.metadata)
            for name in metadata:
                value = message_metadata.get_any(name)
                if value is not None:
                    values[name] = deepcopy(value)

        self._data_store.add_tracked(TrackedEntry(
            category=category,
            time=self._resources.clock.current_time(),
            entry=deepcopy(entry),
            message_id=message.id if message else None,
            metadata=values
        ))

    def tracked(self, category: str) -> List[TrackedEntry]:
        return self._data_store.tracked(category)
