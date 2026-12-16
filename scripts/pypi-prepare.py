#!/usr/bin/env python3
"""Prepare packaging/pypi for a wheel build.

Builds termquorumd in release mode and copies it, with the license, into
packaging/pypi so maturin can put it in the wheel next to the CLI.

Usage: python scripts/pypi-prepare.py [--target TRIPLE]
"""

import argparse
import os
import shutil
import stat
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "packaging" / "pypi"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", help="Rust target triple to build for")
    args = parser.parse_args()

    cmd = ["cargo", "build", "--release", "--locked", "-p", "termquorum-daemon"]
    if args.target:
        cmd += ["--target", args.target]
    print(" ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=ROOT, check=True)

    windows = (args.target or "").find("windows") >= 0 or (not args.target and os.name == "nt")
    exe = "termquorumd.exe" if windows else "termquorumd"
    built = ROOT / "target" / (args.target or "") / "release" / exe

    scripts = PKG / "termquorum.data" / "scripts"
    if scripts.exists():
        shutil.rmtree(scripts)
    scripts.mkdir(parents=True)
    dest = scripts / exe
    shutil.copy2(built, dest)
    dest.chmod(dest.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    shutil.copy2(ROOT / "LICENSE", PKG / "LICENSE")
    print(f"{built} -> {dest}")


if __name__ == "__main__":
    main()
