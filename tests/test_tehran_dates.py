from datetime import datetime,timezone
import unittest
from flask import Flask,g
from i18n import format_date,format_date_pair


def ts(value): return int(datetime.fromisoformat(value).replace(tzinfo=timezone.utc).timestamp())


class TehranDisplayTests(unittest.TestCase):
    def test_gregorian_midnight_rollover_and_preserved_utc(self):
        value=ts('2026-01-01T22:15:30')
        result=str(format_date_pair(value,'gregorian'))
        self.assertIn('2026-01-01 22:15:30 UTC',result)
        self.assertIn('2026-01-02 01:45:30',result)
        self.assertIn('UTC+03:30',result)
        self.assertEqual(format_date(value),'2026-01-01 22:15:30 UTC')

    def test_jalali_new_year_rolls_at_local_midnight(self):
        result=str(format_date_pair(ts('2024-03-19T22:00:00'),'jalali'))
        self.assertIn('1402-12-29 22:00:00 UTC (Jalali)',result)
        self.assertIn('1403-01-01 01:30:00',result)
        self.assertIn('UTC+03:30',result)

    def test_historical_dst_is_not_a_fixed_offset(self):
        self.assertIn('UTC+04:30',str(format_date_pair(ts('2021-07-01T12:00:00'))))
        self.assertIn('15:30:00',str(format_date_pair(ts('2026-07-01T12:00:00'))))
        self.assertIn('UTC+03:30',str(format_date_pair(ts('2026-07-01T12:00:00'))))

    def test_missing_values_localization_and_bidi_isolation(self):
        self.assertEqual(format_date_pair(None),format_date(None))
        self.assertNotIn('timestamp-pair',str(format_date_pair(0)))
        with Flask(__name__).test_request_context('/'):
            g.language='en';g.calendar='jalali'
            result=str(format_date_pair(ts('2024-03-20T10:20:30')))
            self.assertIn('Tehran',result)
            self.assertIn('1403-01-01 13:50:30',result)
            self.assertEqual(result.count('<bdi dir="ltr"'),2)
            self.assertNotIn('&lt;bdi',result)
