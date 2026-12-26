"""Measure a fresh guard process and a warm pipe using deterministic synthetic records."""

import json
import platform
import selectors
import statistics
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tests.test_detection_accuracy import PROVIDER_KEYS


def main():
    first = PROVIDER_KEYS["doppler_token"]
    password = "J9f!" + "R3c9Wk2BhTxq"
    lines = [f"INFO request {i} completed status=200" for i in range(1000)]
    lines[499] = f'db_password = "{password}"'
    lines[-1] = PROVIDER_KEYS["postman_api_key"]
    payload = ("\n".join(lines) + "\n").encode()
    result = {"python": platform.python_version(), "platform": platform.system(),
              "architecture": platform.machine(), "records_per_run": len(lines) + 1}
    for name, flags in (("rules", []), ("model", ["--context-model"])):
        startup, throughput = [], []
        expected = [(1, "leak.doppler_token"), (1001, "leak.postman_api_key")]
        if flags:
            expected.insert(1, (501, "leak.context_credential"))
        for _ in range(5):
            start = time.perf_counter()
            with subprocess.Popen(
                [sys.executable, "-m", "keyleak.cli", "--offline", "guard", *flags], cwd=ROOT,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            ) as proc:
                try:
                    proc.stdin.write((first + "\n").encode())
                    proc.stdin.flush()
                    with selectors.DefaultSelector() as ready:
                        ready.register(proc.stdout, selectors.EVENT_READ)
                        if not ready.select(timeout=30):
                            raise TimeoutError("Missing alert before EOF")
                    alert = proc.stdout.readline()
                    if proc.poll() is not None or not alert:
                        raise RuntimeError("Guard did not stay open for the next record")
                    warm = time.perf_counter()
                    out, err = proc.communicate(input=payload, timeout=120)
                    stop = time.perf_counter()
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
            if proc.returncode != 2 or any(v.encode() in alert + out + err for v in (first, password, lines[-1])):
                raise RuntimeError("Unexpected gate status or unredacted output")
            *events, summary = [json.loads(line) for line in (alert + out).splitlines()]
            if [(e["line"], e["detector_id"]) for e in events] != expected:
                raise RuntimeError("Unexpected detection or control alert")
            if summary["coverage"] != "complete" or summary["lines"] != len(lines) + 1:
                raise RuntimeError("Incomplete stream measurement")
            startup.append(round(1000 * (warm - start), 2))
            throughput.append(round(len(lines) / (stop - warm), 1))
        result[name] = {"expected_alerts_verified": len(expected), "first_alert_ms": startup,
                        "median_first_alert_ms": statistics.median(startup), "lines_per_second": throughput,
                        "median_lines_per_second": statistics.median(throughput)}
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
