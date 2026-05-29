#!/usr/bin/env python3
"""Record runtime environment details for Track 2 QA."""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import platform
import shutil
import subprocess
import sys
from pathlib import Path


PACKAGES = ("scapy", "pandas", "matplotlib", "seaborn", "pytest")


def collect_environment() -> dict[str, object]:
    """Collect Python, package, Scapy, and optional tshark details."""

    package_versions = {
        package: _package_version(package)
        for package in PACKAGES
    }
    tshark_path = shutil.which("tshark")

    return {
        "python": {
            "version": platform.python_version(),
            "executable": sys.executable,
            "implementation": platform.python_implementation(),
            "platform": platform.platform(),
        },
        "packages": package_versions,
        "scapy": {
            "available": package_versions["scapy"] is not None,
            "version": package_versions["scapy"],
        },
        "tshark": _tshark_info(tshark_path),
    }


def write_environment(output_path: str | Path) -> Path:
    """Write environment details to ``output_path`` as JSON."""

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(collect_environment(), ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description="Probe the Track 2 Python environment.")
    parser.add_argument(
        "--output",
        default="results/qa/environment.json",
        help="Path for the environment JSON output.",
    )
    args = parser.parse_args()

    output_path = write_environment(args.output)
    print(f"Wrote environment probe to {output_path}")
    return 0


def _package_version(package: str) -> str | None:
    try:
        return importlib.metadata.version(package)
    except importlib.metadata.PackageNotFoundError:
        return None


def _tshark_info(tshark_path: str | None) -> dict[str, object]:
    if tshark_path is None:
        return {"available": False, "path": None, "version": None}

    completed = subprocess.run(
        [tshark_path, "-v"],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    first_line = (completed.stdout or completed.stderr).splitlines()[0:1]
    return {
        "available": completed.returncode == 0,
        "path": tshark_path,
        "version": first_line[0] if first_line else None,
    }


if __name__ == "__main__":
    raise SystemExit(main())
