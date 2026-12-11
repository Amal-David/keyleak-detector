#!/usr/bin/env python3
"""Copy the repository's portable KeyLeak skill into an explicitly selected host."""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path


SOURCE = Path(__file__).resolve().parents[1] / "skills" / "keyleak"
PROJECT_PATHS = {
    "claude": Path(".claude/skills/keyleak"),
    "codex": Path(".agents/skills/keyleak"),
    "omp": Path(".omp/skills/keyleak"),
}
GLOBAL_PATHS = {
    **PROJECT_PATHS,
    "omp": Path(".omp/agent/skills/keyleak"),
}


def _files(directory: Path) -> dict[Path, bytes]:
    """Read only regular package files; reject symlinks and special files."""
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError(f"Expected a real skill directory: {directory}")
    files = {}
    for path in directory.rglob("*"):
        if path.is_symlink():
            raise ValueError(f"Refusing a symlink inside the skill: {path}")
        if path.is_file():
            files[path.relative_to(directory)] = path.read_bytes()
        elif not path.is_dir():
            raise ValueError(f"Refusing a non-regular skill file: {path}")
    return files


def install_skill(agent: str, root: Path, *, global_scope: bool = False,
                  dry_run: bool = False, source: Path = SOURCE) -> tuple[Path, str]:
    """Install without replacing an existing skill or following host-dir symlinks."""
    root = root.expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f"Expected an existing project or home directory: {root}")
    files = _files(source)
    if Path("SKILL.md") not in files:
        raise ValueError(f"Missing SKILL.md in {source}")
    relative = (GLOBAL_PATHS if global_scope else PROJECT_PATHS)[agent]
    destination = root / relative
    current = root
    for component in relative.parts:
        current = current / component
        if current.is_symlink():
            raise ValueError(f"Refusing a symlink destination: {current}")
        if current.exists() and not current.is_dir():
            raise ValueError(f"Expected a directory at {current}")
    if destination.exists():
        if _files(destination) == files:
            return destination, "Already installed (identical files)"
        raise FileExistsError(
            f"Existing skill differs at {destination}; review and move it aside before installing."
        )
    if dry_run:
        return destination, "Would install"
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source, destination)
    return destination, "Installed"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent", required=True, choices=tuple(PROJECT_PATHS))
    scope = parser.add_mutually_exclusive_group(required=True)
    scope.add_argument("--project", type=Path, help="Existing project directory to receive the skill.")
    scope.add_argument("--global", dest="global_scope", action="store_true",
                       help="Install for the selected agent under your home directory.")
    parser.add_argument("--dry-run", action="store_true", help="Show the destination without writing files.")
    args = parser.parse_args(argv)
    root = Path.home() if args.global_scope else args.project
    try:
        destination, status = install_skill(
            args.agent, root, global_scope=args.global_scope, dry_run=args.dry_run,
        )
    except (OSError, ValueError) as exc:
        print(f"Skill installation failed: {exc}", file=sys.stderr)
        return 1
    print(f"{status}: {destination}")
    print("This copies skill instructions only. KeyLeak CLI must be installed separately.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
