"""#306: egress.parse_retry_after must handle non-string inputs without raising.

Exercises the merged implementation from PR #358 (egress.py) with the
non-string/malformed boundary cases required by #306.
"""

import datetime
import email.utils
import unittest

import egress


class ParseRetryAfterTests(unittest.TestCase):
    def test_delta_seconds(self):
        self.assertEqual(egress.parse_retry_after("45", now=1000.0), 1045)
        self.assertEqual(egress.parse_retry_after("0", now=1000.0), 1000)

    def test_http_date(self):
        instant = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) + datetime.timedelta(minutes=2)
        header = email.utils.format_datetime(instant)
        now = datetime.datetime.now(datetime.timezone.utc).timestamp()
        deadline = egress.parse_retry_after(header, now=now)
        self.assertIsNotNone(deadline)
        self.assertEqual(deadline, int(instant.timestamp()))

    def test_past_http_date_returns_none(self):
        past = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
        self.assertIsNone(egress.parse_retry_after(email.utils.format_datetime(past), now=datetime.datetime.now(datetime.timezone.utc).timestamp()))

    def test_signed_and_malformed_strings_return_none(self):
        for bad in ("+45", "-45", "45.5", "soon", "", "   ", "Wed, 99 Bad 2026"):
            with self.subTest(bad=bad):
                self.assertIsNone(egress.parse_retry_after(bad, now=1000.0))

    def test_non_string_inputs_never_raise(self):
        for bad in (123, 12.5, True, False, [], {}, b"45"):
            with self.subTest(bad=bad):
                # Must never raise AttributeError; numeric values may coerce, others return None.
                result = egress.parse_retry_after(bad, now=1000.0)
                if result is not None:
                    self.assertIsInstance(result, int)

    def test_none_returns_none(self):
        self.assertIsNone(egress.parse_retry_after(None, now=1000.0))


if __name__ == "__main__":
    unittest.main()
