import unittest
from unittest.mock import patch

from scripts import check_local_ports as guard


class LocalPortTests(unittest.TestCase):
    def setUp(self):
        self.state = dict(running=True, listen_port=8000, shadow_active=True, shadow_port=8001,
                          backends=[dict(port=8001, enabled=True), dict(port=8002, enabled=False),
                                    dict(port=8003, enabled=True)])

    @patch.object(guard.time, "sleep")
    def test_short_outage_recovers(self, sleep):
        with patch.object(guard, "read_status", return_value=self.state), \
             patch.object(guard, "listening", side_effect=[False, True, True]) as check:
            self.assertTrue(guard.ready())
            self.assertEqual([c.args[0] for c in check.call_args_list], [8000, 8000, 8003])
            sleep.assert_called_once_with(1)

    @patch.object(guard.time, "sleep")
    def test_shadow_and_disabled_backend_cannot_mask_outage(self, sleep):
        with patch.object(guard, "read_status", return_value=self.state), \
             patch.object(guard, "listening", side_effect=lambda port: port != 8003):
            self.assertFalse(guard.ready())
            self.assertEqual([c.args[0] for c in sleep.call_args_list], [1, 2])
