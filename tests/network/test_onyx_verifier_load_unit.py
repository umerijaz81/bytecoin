#!/usr/bin/env python3

import importlib.util
import os
import pathlib
import sys
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "onyx_verifier_load", ROOT / "tools" / "onyx_verifier_load.py"
)
LOAD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LOAD)
sys.path.insert(0, str(ROOT / "tests" / "network"))
PROCESS_SPEC = importlib.util.spec_from_file_location(
    "onyx_verifier_load_process",
    ROOT / "tests" / "network" / "test_onyx_verifier_load_process.py",
)
PROCESS = importlib.util.module_from_spec(PROCESS_SPEC)
PROCESS_SPEC.loader.exec_module(PROCESS)


class OnyxVerifierLoadUnitTests(unittest.TestCase):
    def test_transaction_inputs_are_canonical_distinct_hex(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            plain = root / "plain.hex"
            wrapped = root / "wrapped.json"
            plain.write_text("00 aa\n", encoding="utf-8")
            wrapped.write_text(
                '{"binary_transaction":"01bb","source":"peer-b"}\n',
                encoding="utf-8",
            )
            transactions = LOAD.read_transactions([plain, wrapped])
            self.assertEqual([transaction["bytes"] for transaction in transactions], [2, 2])
            self.assertEqual(transactions[1]["source"], "peer-b")
            self.assertEqual(transactions[1]["input_path"], str(wrapped))
            self.assertNotEqual(transactions[0]["sha256"], transactions[1]["sha256"])
            duplicate = root / "duplicate.hex"
            duplicate.write_text("00aa", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate transaction"):
                LOAD.read_transactions([plain, duplicate])

    def test_metrics_default_to_zero_and_responses_classify(self):
        metrics = LOAD.normalized_metrics({"result": {"onyx_verifier_acquired": 7}})
        self.assertEqual(metrics["onyx_verifier_acquired"], 7)
        self.assertEqual(metrics["onyx_verifier_active"], 0)
        self.assertEqual(metrics["onyx_verifier_precheck_conflicts"], 0)
        self.assertEqual(metrics["onyx_verifier_abandoned_rpcs"], 0)
        self.assertEqual(metrics["onyx_verifier_pending_retries"], 0)
        self.assertEqual(metrics["onyx_verifier_retry_sources"], 0)
        self.assertEqual(metrics["onyx_verifier_retry_requests"], 0)
        self.assertEqual(LOAD.classify({"result": {}}), "accepted")
        self.assertEqual(
            LOAD.classify({"error": {"code": LOAD.VERIFIER_BUSY}}), "verifier_busy"
        )
        self.assertEqual(LOAD.classify({"transport_error": "timeout"}), "transport_error")

    def test_repeated_round_planning_latency_and_fairness(self):
        transactions = [
            {"source": f"tx-{index}.hex", "sha256": f"{index:064x}", "bytes": 10}
            for index in range(6)
        ]
        rounds = LOAD.build_rounds(transactions, parallel=2, rounds=3)
        self.assertEqual(
            [[transaction["source"] for transaction in round_] for round_ in rounds],
            [["tx-0.hex", "tx-1.hex"], ["tx-2.hex", "tx-3.hex"], ["tx-4.hex", "tx-5.hex"]],
        )
        with self.assertRaisesRegex(ValueError, "require at least 8"):
            LOAD.build_rounds(transactions, parallel=4, rounds=2)

        submissions = [
            {"source": "tx-0.hex", "elapsed_seconds": 1.0, "classification": "accepted"},
            {"source": "tx-1.hex", "elapsed_seconds": 3.0, "classification": "verifier_busy"},
            {"source": "tx-2.hex", "elapsed_seconds": 5.0, "classification": "rejected"},
            {"source": "tx-3.hex", "elapsed_seconds": 7.0, "classification": "transport_error"},
        ]
        summary = LOAD.latency_summary(submissions)
        self.assertEqual(summary["count"], 4)
        self.assertEqual(summary["min_seconds"], 1.0)
        self.assertEqual(summary["p50_seconds"], 4.0)
        self.assertEqual(summary["max_seconds"], 7.0)
        fairness = LOAD.source_fairness(submissions)
        self.assertEqual(fairness["tx-0.hex"]["accepted"], 1)
        self.assertEqual(fairness["tx-1.hex"]["verifier_busy"], 1)
        self.assertEqual(fairness["tx-2.hex"]["rejected"], 1)
        self.assertEqual(fairness["tx-3.hex"]["transport_error"], 1)

    def test_directory_size_counts_nested_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            (root / "one.bin").write_bytes(b"abc")
            nested = root / "nested"
            nested.mkdir()
            (nested / "two.bin").write_bytes(b"12345")
            self.assertEqual(LOAD.directory_size_bytes(root), 8)

    def test_current_process_sampling_is_nonzero(self):
        sample = LOAD.process_sample(os.getpid())
        self.assertGreater(sample["rss_bytes"], 0)
        self.assertGreaterEqual(sample["cpu_seconds"], 0)

    def test_reciprocal_retry_counters_allow_one_alternate_body_race(self):
        def bounded(requests, rejections):
            return PROCESS.reciprocal_retry_counters_bounded(
                {
                    "retry_requests_before": 4,
                    "retry_requests_after_retry": 4 + requests,
                    "rejected_global_before": 7,
                    "rejected_global_after_retry": 7 + rejections,
                }
            )

        self.assertTrue(bounded(1, 1))
        self.assertTrue(bounded(1, 2))
        self.assertTrue(bounded(2, 2))
        self.assertTrue(bounded(2, 3))
        self.assertFalse(bounded(0, 1))
        self.assertFalse(bounded(1, 3))
        self.assertFalse(bounded(3, 3))

    def test_process_load_admission_shape_scales_with_rounds(self):
        self.assertTrue(
            PROCESS.load_admission_shape_bounded(["accepted", "verifier_busy"], 1)
        )
        self.assertFalse(
            PROCESS.load_admission_shape_bounded(
                ["accepted", "accepted", "verifier_busy"], 1
            )
        )
        self.assertTrue(
            PROCESS.load_admission_shape_bounded(
                ["accepted", "accepted", "accepted", "verifier_busy"], 2
            )
        )
        self.assertFalse(
            PROCESS.load_admission_shape_bounded(["accepted", "accepted"], 2)
        )

    def test_supply_oracle_requires_exact_registry_bearing_state(self):
        audit = {
            "total_bridged": 742000,
            "total_fees": 100002,
            "circulating_supply": 641998,
            "commitment_count": 4,
            "program_count": 1,
            "commitment_root": "ab" * 32,
        }
        expected = {
            "total_bridged": 742000,
            "total_fees": 100002,
            "circulating_supply": 641998,
            "commitment_count": 4,
            "program_count": 1,
        }
        self.assertTrue(
            PROCESS.supply_audits_match_expected(audit, dict(audit), **expected)
        )
        for field in expected:
            changed = dict(audit)
            changed[field] += 1
            self.assertFalse(
                PROCESS.supply_audits_match_expected(audit, changed, **expected)
            )
            self.assertFalse(
                PROCESS.supply_audits_match_expected(changed, changed, **expected)
            )


if __name__ == "__main__":
    unittest.main()
