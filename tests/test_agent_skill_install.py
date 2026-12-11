"""Exercise portable skill installation without changing real agent settings."""

import importlib.util
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "install_agent_skill.py"
SOURCE = ROOT / "skills" / "keyleak"
SPEC = importlib.util.spec_from_file_location("install_agent_skill", SCRIPT)
INSTALLER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INSTALLER)


class AgentSkillInstallTests(unittest.TestCase):
    def run_installer(self, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *map(str, args)],
            capture_output=True, text=True, check=False,
        )

    def test_project_install_is_portable_for_each_host(self):
        destinations = {
            "claude": ".claude/skills/keyleak",
            "codex": ".agents/skills/keyleak",
            "omp": ".omp/skills/keyleak",
        }
        with tempfile.TemporaryDirectory() as temporary:
            for agent, relative in destinations.items():
                with self.subTest(agent=agent):
                    project = Path(temporary) / f"{agent} project"
                    project.mkdir()
                    result = self.run_installer("--agent", agent, "--project", project)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    installed = project / relative
                    self.assertEqual(
                        (installed / "SKILL.md").read_bytes(),
                        (SOURCE / "SKILL.md").read_bytes(),
                    )
                    self.assertTrue((installed / "agents" / "openai.yaml").is_file())
                    links = re.findall(r"\]\((references/[^)]+)\)",
                                       (installed / "SKILL.md").read_text())
                    self.assertTrue(links)
                    for link in links:
                        self.assertTrue((installed / link).is_file(), link)
                    self.assertFalse(any(p.is_symlink() for p in installed.rglob("*")))

    def test_global_install_uses_each_hosts_user_directory(self):
        destinations = {
            "claude": ".claude/skills/keyleak",
            "codex": ".agents/skills/keyleak",
            "omp": ".omp/agent/skills/keyleak",
        }
        with tempfile.TemporaryDirectory() as temporary:
            for agent, relative in destinations.items():
                with self.subTest(agent=agent):
                    chosen_home = Path(temporary) / agent
                    chosen_home.mkdir()
                    with patch.object(INSTALLER.Path, "home", return_value=chosen_home):
                        self.assertEqual(INSTALLER.main(["--agent", agent, "--global"]), 0)
                    self.assertTrue((chosen_home / relative / "SKILL.md").is_file())

    def test_dry_run_does_not_create_host_directories(self):
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            result = self.run_installer("--agent", "claude", "--project", project, "--dry-run")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(list(project.iterdir()), [])

    def test_repeat_install_is_idempotent_and_does_not_overwrite_edits(self):
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            args = ("--agent", "codex", "--project", project)
            first = self.run_installer(*args)
            self.assertEqual(first.returncode, 0, first.stderr)
            skill = project / ".agents" / "skills" / "keyleak" / "SKILL.md"
            mtime = skill.stat().st_mtime_ns
            repeated = self.run_installer(*args)
            self.assertEqual(repeated.returncode, 0, repeated.stderr)
            self.assertEqual(skill.stat().st_mtime_ns, mtime)
            skill.write_text("Local operator changes must survive.\n")
            edited = self.run_installer(*args)
            self.assertEqual(edited.returncode, 1)
            self.assertEqual(skill.read_text(), "Local operator changes must survive.\n")

    def test_refuses_symlink_host_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary) / "project"
            external = Path(temporary) / "external"
            project.mkdir()
            external.mkdir()
            (project / ".claude").symlink_to(external, target_is_directory=True)
            result = self.run_installer("--agent", "claude", "--project", project)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(list(external.iterdir()), [])

    def test_refuses_symlink_in_source_package(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            (source / "SKILL.md").write_text("Synthetic skill.\n")
            (source / "outside.md").symlink_to(SOURCE / "SKILL.md")
            with self.assertRaises(ValueError):
                INSTALLER.install_skill("omp", root, source=source)
            self.assertFalse((root / ".omp").exists())

    def test_refuses_file_in_destination_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            existing = root / ".agents"
            existing.write_text("Existing user data.\n")
            result = self.run_installer("--agent", "codex", "--project", root)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(existing.read_text(), "Existing user data.\n")

    def test_requires_an_existing_project_and_explicit_scope(self):
        with tempfile.TemporaryDirectory() as temporary:
            missing = Path(temporary) / "missing"
            result = self.run_installer("--agent", "omp", "--project", missing)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(missing.exists())
        self.assertEqual(self.run_installer("--agent", "claude").returncode, 2)


if __name__ == "__main__":
    unittest.main()
