"""Compare two installed KeyLeak builds on identical synthetic artifacts."""

import argparse
import json
import random
import statistics
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path


TEXT_CANARY = "J9f!" + "R3c9Wk2BhTxq"


def measure(root):
    from keyleak.inspect import inspect_artifact

    timings = {}
    for path in sorted(root.iterdir()):
        text = path.suffix in {".js", ".log"}
        options = {"context_model": True} if text else {}
        start = time.perf_counter()
        report = inspect_artifact(str(path), authorized=False, offline=True, proxy=None, **options)
        elapsed = time.perf_counter() - start
        finding, = report.findings
        expected = "leak.context_credential" if text else "leak.github_pat"
        if report.coverage_status != "complete" or finding.detector_id != expected:
            raise RuntimeError("Incomplete scan or missing canary")
        timings[path.name] = [elapsed, finding.evidence.line if text else finding.evidence.byte_offset]
    print(json.dumps(timings))


def compare(before, after, rounds, text=False):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from tests.test_inspect import SECOND_CANARY, dex_fixture

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        strings = [f"Lcom/example/build/Widget{i:05d};".encode() for i in range(20_000)]
        dex = dex_fixture(*strings, SECOND_CANARY)
        with zipfile.ZipFile(root / "classes.apk", "w") as archive:
            archive.writestr("classes.dex", dex)
        samples = {
            "random.bin": random.Random(35).randbytes(512 * 1024) + b"\0",
            "padding.bin": b"\0" * (8 * 1024 * 1024),
            "short.bin": b"abcde\0" * 20_000,
        }
        for name, prefix in samples.items():
            (root / name).write_bytes(prefix + SECOND_CANARY + b"\0")
        offsets = {name: len(value) for name, value in samples.items()}
        offsets["classes.apk"] = dex.index(SECOND_CANARY)
        cli_target = "classes.apk"
        cli_flags = []
        if text:
            for name, template in (
                ("bundle.js", 'export function transformRecord{0}(currentValue) {{ return computeValue(currentValue, "product_{0}"); }}'),
                ("service.log", 'INFO session refreshed user={0} token_status=expired source=application'),
            ):
                prefix = "".join(template.format(i) + "\n" for i in range(3000))
                (root / name).write_text(prefix + f'db_password = "{TEXT_CANARY}"\n', encoding="utf-8")
                offsets[name] = 3001
            cli_target = "bundle.js"
            cli_flags = ["--context-model", "--fail-on", "medium"]
        times = {name: [[], []] for name in offsets}
        times[cli_target + " (CLI)"] = [[], []]
        for i in range(rounds):
            for index in ((0, 1) if i % 2 == 0 else (1, 0)):
                python = (before, after)[index]
                output = subprocess.check_output([python, "-I", __file__, "--measure", root])
                results = json.loads(output)
                for name, expected in offsets.items():
                    elapsed, offset = results[name]
                    if offset != expected:
                        raise RuntimeError("Incorrect canary location")
                    times[name][index].append(elapsed)
                start = time.perf_counter()
                cli = subprocess.run([python, "-I", "-m", "keyleak.cli", "--offline", "inspect",
                                      root / cli_target, "--json", *cli_flags], capture_output=True)
                elapsed = time.perf_counter() - start
                canary = TEXT_CANARY.encode() if text else SECOND_CANARY
                if cli.returncode != 2 or canary in cli.stdout + cli.stderr:
                    raise RuntimeError("Unexpected CLI result or unredacted canary")
                report = json.loads(cli.stdout)
                finding, = report["findings"]
                location = "line" if text else "byte_offset"
                if report["coverage_status"] != "complete" or finding["evidence"][location] != offsets[cli_target]:
                    raise RuntimeError("CLI coverage or canary location changed")
                times[cli_target + " (CLI)"][index].append(elapsed)
        for name, measurements in times.items():
            old, new = map(statistics.median, measurements)
            print(f"{name}: {old:.4f}s -> {new:.4f}s ({old / new:.1f}x)")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--measure"]:
        measure(Path(sys.argv[2]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("before", help="Python executable with the previous wheel installed")
        parser.add_argument("after", help="Python executable with the current wheel installed")
        parser.add_argument("--rounds", type=int, default=5)
        parser.add_argument("--text", action="store_true", help="Include context-model fixtures and time the JS CLI")
        args = parser.parse_args()
        compare(args.before, args.after, args.rounds, args.text)
