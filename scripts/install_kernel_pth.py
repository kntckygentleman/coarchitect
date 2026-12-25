#!/usr/bin/env python3
"""Install or verify the coarchitect kernel .pth boundary in Python user site-packages."""

from __future__ import annotations

import argparse
from pathlib import Path
import site
import sys

PTH_FILENAME = "coarchitect_kernel.pth"


def _kernel_scripts_dir() -> Path:
    return Path(__file__).resolve().parents[1] / ".agents" / "scripts"


def _pth_path(site_packages_dir: str | None = None) -> Path:
    base = Path(site_packages_dir) if site_packages_dir else Path(site.getusersitepackages())
    return base / PTH_FILENAME


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Install or verify the coarchitect kernel .pth package boundary."
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--install", action="store_true", help="Write the .pth file (default).")
    group.add_argument("--check", action="store_true", help="Verify the .pth file points to .agents/scripts.")
    parser.add_argument(
        "--site-packages",
        default="",
        help="Optional target site-packages directory (defaults to user site-packages).",
    )
    args = parser.parse_args(argv)

    target_dir = _kernel_scripts_dir().resolve()
    pth_file = _pth_path(args.site_packages or None)
    expected_line = f"{target_dir}\n"

    if args.check:
        if not pth_file.is_file():
            sys.stderr.write(f"Missing kernel .pth file: {pth_file}\n")
            return 1
        actual = pth_file.read_text(encoding="utf-8").strip()
        if Path(actual).resolve() != target_dir:
            sys.stderr.write(f"Kernel .pth drift: {actual!r} != {str(target_dir)!r}\n")
            return 1
        return 0

    pth_file.parent.mkdir(parents=True, exist_ok=True)
    if not pth_file.is_file() or pth_file.read_text(encoding="utf-8") != expected_line:
        pth_file.write_text(expected_line, encoding="utf-8")
    print(f"Installed {pth_file} -> {target_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
