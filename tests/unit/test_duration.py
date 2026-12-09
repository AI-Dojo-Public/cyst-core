"""
Durations.

- a duration is a value: the chained methods return a new duration and leave the one they are called on as it was,
- durations add, subtract, multiply by a number and compare as timedeltas do, whatever parts they were made of,
- a duration survives saving and loading a configuration.
"""
import unittest

import jsonpickle

from cyst.api.utils.duration import Duration, mins, msecs, secs


class DurationTest(unittest.TestCase):

    def test_0000_chaining_makes_a_new_duration(self):
        base = secs(2)
        chained = base.msecs(37)

        self.assertEqual(base.to_float(), 2.0)
        self.assertEqual(chained.to_float(), 2.037)

    def test_0001_arithmetic(self):
        self.assertEqual(msecs(20) + msecs(20), msecs(40))
        self.assertEqual(secs(1) - msecs(500), msecs(500))
        self.assertEqual(msecs(20) * 1.5, msecs(30))
        self.assertEqual(2 * msecs(20), msecs(40))

    def test_0002_comparison_across_parts(self):
        self.assertEqual(secs(60), mins(1))
        self.assertEqual(hash(secs(60)), hash(mins(1)))
        self.assertLess(msecs(999), secs(1))
        self.assertEqual(max(msecs(20), msecs(10)), msecs(20))
        self.assertFalse(secs(0))
        self.assertTrue(msecs(1))

    def test_0003_survives_serialization(self):
        loaded = jsonpickle.decode(jsonpickle.encode(secs(2).msecs(37)))

        self.assertIsInstance(loaded, Duration)
        self.assertEqual(loaded, secs(2).msecs(37))


if __name__ == '__main__':
    unittest.main()
