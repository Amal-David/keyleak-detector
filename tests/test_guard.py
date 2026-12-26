"""Streaming alerts must arrive before EOF without copying user data to logs."""

import io
import json
import selectors
import subprocess
import sys
import unittest
from unittest.mock import patch

from keyleak.cli import main
from tests.test_detection_accuracy import KEYS


class GuardTests(unittest.TestCase):
    def test_live_alert_precedes_eof_and_outputs_only_metadata(self):
        value = KEYS["doppler_token"]
        with subprocess.Popen(
            [sys.executable, "-m", "keyleak.cli", "guard"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as child:
            try:
                child.stdin.write(f"clean\nprivate_note {value}\n".encode())
                child.stdin.flush()
                with selectors.DefaultSelector() as selector:
                    selector.register(child.stdout, selectors.EVENT_READ)
                    self.assertTrue(selector.select(timeout=15), "no alert on an open pipe")
                alert = child.stdout.readline()
                self.assertTrue(alert)
                self.assertEqual(json.loads(alert), {
                    "event": "finding", "line": 2, "detector_id": "leak.doppler_token", "severity": "critical",
                })
                remaining, errors = child.communicate(timeout=15)
                self.assertEqual(child.returncode, 2)
                self.assertEqual(json.loads(remaining)["coverage"], "complete")
                for private in (value, "private_note"):
                    self.assertFalse(private.encode() in alert + remaining + errors)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()

    def run_guard(self, data, *args):
        output = io.StringIO()
        with patch("sys.stdin", io.TextIOWrapper(io.BytesIO(data))), patch("sys.stdout", output), \
                patch("socket.socket.connect", side_effect=AssertionError("unexpected connection")):
            code = main(["guard", *args])
        return code, [json.loads(line) for line in output.getvalue().splitlines()]

    def test_model_lead_at_eof_respects_threshold_without_exposing_the_value(self):
        value = b"J9f!" + b"R3c9Wk2BhTxq"
        for threshold, expected in (("high", 0), ("medium", 2)):
            code, events = self.run_guard(b'db_password = "' + value + b'"',
                                          "--context-model", "--fail-on", threshold)
            self.assertEqual(code, expected)
            self.assertEqual(events[0]["detector_id"], "leak.context_credential")
            self.assertNotIn(value.decode(), json.dumps(events))

    def test_overflow_and_invalid_utf8_do_not_hide_later_alerts(self):
        from keyleak.guard import MAX_RECORD_BYTES
        key = KEYS["github_pat"].encode()
        data = b"x" * (MAX_RECORD_BYTES * 3) + b"\n\xff\n" + key + b"\r\n"
        code, events = self.run_guard(data)
        self.assertEqual(code, 2)
        self.assertEqual([e["event"] for e in events], ["gap", "gap", "finding", "summary"])
        self.assertEqual(events[2]["line"], 3)
        self.assertEqual(events[-1]["coverage"], "incomplete")
        self.assertEqual(events[-1]["lines"], 3)
        self.assertFalse(key.decode() in json.dumps(events))

    def test_empty_stream_and_truncated_finding_list_cannot_pass(self):
        code, events = self.run_guard(b"")
        self.assertEqual((code, events[-1]["coverage"]), (2, "incomplete"))
        with patch("keyleak.guard.MAX_FINDINGS_PER_RECORD", 1):
            code, events = self.run_guard((KEYS["aws_access_key"] + " " + KEYS["postman_api_key"]).encode(),
                                          "--fail-on", "critical")
        self.assertEqual((code, events[-1]["findings"]), (2, 1))
        self.assertEqual(events[-2]["reason"], "finding_limit")
        self.assertEqual(self.run_guard(b"ordinary log record\n")[0], 0)

    def test_oversized_record_is_one_gap_even_if_its_tail_contains_a_token(self):
        from keyleak.guard import MAX_RECORD_BYTES
        token = KEYS["digitalocean_token"].encode()
        data = b"A" * MAX_RECORD_BYTES + b"  " + token + b"\n" + b"B" * MAX_RECORD_BYTES + b"\r\n"
        code, events = self.run_guard(data)
        self.assertEqual(code, 2)
        self.assertEqual(events[0], {"event": "gap", "line": 1, "reason": "record_too_large"})
        self.assertEqual((events[1]["lines"], events[1]["gaps"], events[1]["findings"]), (2, 1, 0))
