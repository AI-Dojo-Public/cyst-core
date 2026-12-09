import copy
import datetime
from deprecated.sphinx import versionadded, versionchanged
from typing import Self


@versionchanged(version="0.7.0", reason="Durations are values: the chained methods return a new duration. Added arithmetic and comparison.")
class Duration:
    """
    Duration class provides a subjectively more esthetically pleasing thin syntactical wrapper over Python's timedelta.
    Duration is not meant to be instantiated directly from users' code, but through the free functions, which get
    chained with member ones.

    Example:
        > print(secs(2).msecs(37))
        > 0:00:02.037000

    The code that requires the float representation of the whole duration (such as for the sleep function) can use the
    :func:`to_float` method.

    Example:
        time.sleep(secs(2).msecs(37).to_float())

    The available duration specifications mimics those of timedelta:
        :weeks
        :days
        :hours
        :mins [minutes]
        :secs [seconds]
        :msecs [milliseconds]
        :usecs [microsecods]

    For fractions of microseconds (such as hectonanoseconds) just use the appropriate fractional value of any available
    duration.

    Durations are values: the chained methods return a new duration, and never change the one they are called on.
    Durations can be added, subtracted, multiplied by a number and compared, as timedeltas can.

    Example:
        > print(secs(1) + msecs(500) > secs(1))
        > True
    """

    def __init__(self):
        self._weeks = 0.0
        self._days = 0.0
        self._hours = 0.0
        self._mins = 0.0
        self._secs = 0.0
        self._msecs = 0.0
        self._usecs = 0.0

    # Durations are values: each of these returns a new duration with the part set, so that a shared duration, such as a
    # constant, can't be changed through it.
    def _with(self, part: str, value: float) -> Self:
        duration = copy.copy(self)
        setattr(duration, part, value)
        return duration

    def weeks(self, value: float) -> Self:
        return self._with("_weeks", value)

    def days(self, value: float) -> Self:
        return self._with("_days", value)

    def hours(self, value: float) -> Self:
        return self._with("_hours", value)

    def mins(self, value: float) -> Self:
        return self._with("_mins", value)

    def secs(self, value: float) -> Self:
        return self._with("_secs", value)

    def msecs(self, value: float) -> Self:
        return self._with("_msecs", value)

    def usecs(self, value: float) -> Self:
        return self._with("_usecs", value)

    @versionadded(version="0.7.0")
    def to_timedelta(self) -> datetime.timedelta:
        return datetime.timedelta(weeks=self._weeks, days=self._days, hours=self._hours, minutes=self._mins,
                                  seconds=self._secs, milliseconds=self._msecs, microseconds=self._usecs)

    def to_float(self) -> float:
        return self.to_timedelta().total_seconds()

    @versionadded(version="0.7.0")
    @staticmethod
    def from_timedelta(delta: datetime.timedelta) -> 'Duration':
        return Duration().days(delta.days).secs(delta.seconds).usecs(delta.microseconds)

    # Arithmetic and comparison, as of timedelta
    def __add__(self, other: 'Duration') -> 'Duration':
        if not isinstance(other, Duration):
            return NotImplemented
        return Duration.from_timedelta(self.to_timedelta() + other.to_timedelta())

    def __sub__(self, other: 'Duration') -> 'Duration':
        if not isinstance(other, Duration):
            return NotImplemented
        return Duration.from_timedelta(self.to_timedelta() - other.to_timedelta())

    def __mul__(self, factor: float) -> 'Duration':
        if not isinstance(factor, (int, float)):
            return NotImplemented
        return Duration.from_timedelta(self.to_timedelta() * factor)

    __rmul__ = __mul__

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Duration):
            return NotImplemented
        return self.to_timedelta() == other.to_timedelta()

    def __lt__(self, other: 'Duration') -> bool:
        if not isinstance(other, Duration):
            return NotImplemented
        return self.to_timedelta() < other.to_timedelta()

    def __le__(self, other: 'Duration') -> bool:
        if not isinstance(other, Duration):
            return NotImplemented
        return self.to_timedelta() <= other.to_timedelta()

    def __gt__(self, other: 'Duration') -> bool:
        if not isinstance(other, Duration):
            return NotImplemented
        return self.to_timedelta() > other.to_timedelta()

    def __ge__(self, other: 'Duration') -> bool:
        if not isinstance(other, Duration):
            return NotImplemented
        return self.to_timedelta() >= other.to_timedelta()

    def __hash__(self) -> int:
        return hash(self.to_timedelta())

    def __bool__(self) -> bool:
        return bool(self.to_timedelta())

    def __str__(self):
        return str(self.to_timedelta())

    def __repr__(self):
        return f"Duration({self.to_timedelta()})"


def weeks(value: float) -> Duration:
    return Duration().weeks(value)


def days(value: float) -> Duration:
    return Duration().days(value)


def hours(value: float) -> Duration:
    return Duration().hours(value)


def mins(value: float) -> Duration:
    return Duration().mins(value)


def secs(value: float) -> Duration:
    return Duration().secs(value)


def msecs(value: float) -> Duration:
    return Duration().msecs(value)


def usecs(value: float) -> Duration:
    return Duration().usecs(value)
