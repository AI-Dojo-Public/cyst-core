from collections import defaultdict
from copy import deepcopy
from typing import Dict, Union, List

from cyst.api.environment.data_model import ActionModel
from cyst.api.environment.message import Message, Signal
from cyst.api.environment.stats import Statistics
from cyst.api.environment.stores import DataStore, DataStoreDescription, TrackedEntry


class DataStoreMemory(DataStore):
    def __init__(self, run_id: str, params: Dict[str, str]):
        self._run_id = run_id
        self._memory: Dict[str, Union[None, List, Dict, Statistics]] = {
            "actions": [],
            "messages": [],
            "statistics": None,
            "signals": [],
            "tracked": defaultdict(list)
        }

    def add_action(self, *action: ActionModel) -> None:
        for a in action:
            self._memory["actions"].append(deepcopy(a))

    def add_message(self, *message: Message) -> None:
        for m in message:
            self._memory["messages"].append(deepcopy(m))

    def add_statistics(self, statistics: Statistics) -> None:
        self._memory["statistics"] = statistics

    def add_signal(self, *signal: Signal) -> None:
        for s in signal:
            self._memory["signals"].append(deepcopy(s))

    def add_tracked(self, *entry: TrackedEntry) -> None:
        for e in entry:
            self._memory["tracked"][e.category].append(e)

    def tracked(self, category: str) -> List[TrackedEntry]:
        return list(self._memory["tracked"].get(category, []))

    @property
    def memory(self) -> Dict[str, Union[None, List, Statistics]]:
        return self._memory

def create_data_store_memory(run_id: str, params: Dict[str, str]) -> DataStore:
    return DataStoreMemory(run_id, params)


data_store_memory_description = DataStoreDescription(
    backend="memory",
    version="0.7.0",
    description="A memory-based data store backend. Due to a limited options to retrieve the system data from a data "
                "store, it is useful mostly when a only user data handling is required.",
    creation_fn=create_data_store_memory
)
