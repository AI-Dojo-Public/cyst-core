from deprecated.sphinx import versionadded
from typing import Callable, Dict

from cyst.api.utils.singleton import Singleton


class Counter(metaclass=Singleton):
    def __init__(self) -> None:
        self._counters: Dict[str, int] = {}

    def get(self, key: str) -> int:
        result = self._counters.get(key, None)
        if not result:
            result = 0

        self._counters[key] = result + 1
        return result

    @versionadded(version="0.7.0")
    def get_free(self, key: str, taken: Callable[[str], bool]) -> int:
        """
        Returns the next number for the key, skipping the numbers whose `<key>_<number>` is taken, e.g., IDs that are
        already used.

        :param key: The key to count for.
        :type key: str

        :param taken: Whether a `<key>_<number>` is taken.
        :type taken: Callable[[str], bool]

        :return: The number.
        """
        while True:
            result = self.get(key)
            if not taken(f"{key}_{result}"):
                return result
