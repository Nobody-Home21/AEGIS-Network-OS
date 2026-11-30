#!/usr/bin/env python3
"""Host-only validation of diagnostic receipt binding; no guest or network calls."""
import copy
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    'services_topology_readiness', Path(__file__).with_name('services-topology-check.py'))
services = importlib.util.module_from_spec(spec)
spec.loader.exec_module(services)


class ReadinessContractTests(unittest.TestCase):
    def legacy(self):
        return {'commit_id': 'network-test', 'deadline': 1120,
                'confirm_within_seconds': 120}

    def modern(self):
        return {**self.legacy(), 'deadline': 1300, 'startup_budget_seconds': 300,
                'confirmation_starts_when_ready': True, 'live_apply': True}

    def network(self, deadline=1215):
        return {'pending': {'id': 'network-test', 'phase': 'applied', 'deadline': deadline}}

    def test_live_start_does_not_consume_new_confirmation_allowance(self):
        value = self.modern()
        services.bind_applied_transaction(value, self.network(), 10.0, 105.0)
        self.assertEqual(services.startup_budget(value), 310)
        same, remaining = services.confirmation_window(value, self.network()['pending'], 115.0)
        self.assertTrue(same)
        self.assertEqual(remaining, 110.0)
        self.assertEqual(value['deadline'], 1300)
        self.assertEqual(value['_applied_deadline'], 1215)

    def test_later_renewal_other_transaction_and_starting_phase_are_refused(self):
        value = self.modern()
        services.bind_applied_transaction(value, self.network(), 10.0, 105.0)
        for key, replacement in [('deadline', 1230), ('id', 'another'), ('phase', 'services_starting')]:
            pending = self.network()['pending']
            pending[key] = replacement
            self.assertFalse(services.confirmation_window(value, pending, 115.0)[0])

    def test_legacy_window_remains_anchored_to_staging(self):
        value = self.legacy()
        services.bind_applied_transaction(value, self.network(1120), 10.0, 35.0)
        self.assertEqual(services.startup_budget(value), 100)
        self.assertEqual(services.confirmation_window(value, self.network(1120)['pending'], 40.0),
                         (True, 90.0))
        with self.assertRaisesRegex(RuntimeError, 'Legacy transaction changed'):
            services.bind_applied_transaction(self.legacy(), self.network(1121), 10.0, 35.0)

    def test_malformed_ready_receipts_and_unbounded_contracts_are_refused(self):
        for field, replacement in [('deadline', True), ('deadline', 0), ('deadline', '1215'),
                                   ('phase', 'services_starting'), ('id', 'other')]:
            network = self.network()
            network['pending'][field] = replacement
            with self.assertRaises(RuntimeError):
                services.bind_applied_transaction(self.modern(), network, 10.0, 105.0)
        for field, replacement in [('startup_budget_seconds', 301),
                                   ('confirm_within_seconds', 121), ('live_apply', False)]:
            value = copy.deepcopy(self.modern())
            value[field] = replacement
            with self.assertRaisesRegex(RuntimeError, 'Unexpected live startup'):
                services.startup_budget(value)


if __name__ == '__main__':
    unittest.main()
