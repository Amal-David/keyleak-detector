import re
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]


class ContainerSupplyChainTests(unittest.TestCase):
    def test_base_is_digest_pinned_and_runtime_is_non_root(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        first_instruction = next(
            line for line in dockerfile.splitlines()
            if line and not line.startswith("#")
        )
        self.assertRegex(
            first_instruction,
            r"^FROM python:3\.12-slim-bookworm@sha256:[0-9a-f]{64}$",
        )
        self.assertIn("useradd --create-home --uid 10001", dockerfile)
        self.assertIn("COPY --chown=keyleak:keyleak . .", dockerfile)
        self.assertIn("\nUSER keyleak\n", dockerfile)
        self.assertNotIn("\nCOPY . .\n", dockerfile)

    def test_compose_does_not_replace_owned_logs_with_a_host_bind_mount(self):
        compose = (ROOT / "compose.yml").read_text(encoding="utf-8")
        self.assertNotIn("./logs:/app/logs", compose)

    def test_docker_workflow_is_read_only_and_exercises_the_image(self):
        path = ROOT / ".github/workflows/docker.yml"
        source = path.read_text(encoding="utf-8")
        workflow = yaml.safe_load(source)
        self.assertNotIn("pull_request_target", source)
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        steps = workflow["jobs"]["build"]["steps"]
        checkout = steps[0]
        self.assertRegex(checkout["uses"], r"^actions/checkout@[0-9a-f]{40}$")
        self.assertFalse(checkout["with"]["persist-credentials"])
        commands = "\n".join(step.get("run", "") for step in steps)
        self.assertIn("docker build --pull", commands)
        self.assertIn("--network none", commands)
        self.assertIn("-m pip check", commands)
        self.assertIn("tests.test_browser_app", commands)


class CompositeActionInstallationTests(unittest.TestCase):
    def test_install_step_does_not_fetch_mutable_tooling(self):
        action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
        install = next(
            step for step in action["runs"]["steps"]
            if step.get("name") == "Install KeyLeak"
        )["run"]
        self.assertNotIn("pip install --upgrade pip", install)
        self.assertIsNone(re.search(r"pip install(?:\s+--[^\n]+)*\s+playwright(?:\s|$)", install))
        self.assertIn('pip install -e "$KL_ACTION_PATH"', install)
        self.assertIn("playwright install chromium --with-deps", install)


if __name__ == "__main__":
    unittest.main()
