"""Shared test configuration.

With ``CORTEX_BIN`` set (for example to the Rust build at
``rust/target/release/cortex``), ``cortex.cli.main`` is replaced by a shim
that runs that binary, so the CLI tests referee another implementation of
the same command line. Output is re-emitted on this process's stdout and
stderr, which keeps ``capsys`` assertions working.
"""

from __future__ import annotations

import os
import subprocess
import sys

_BIN = os.environ.get("CORTEX_BIN")

if _BIN:
    import cortex.cli

    def _binary_main(argv: list[str] | None = None) -> int:
        proc = subprocess.run([_BIN, *(argv or [])], capture_output=True, text=True, timeout=120)
        sys.stdout.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        return proc.returncode

    cortex.cli.main = _binary_main  # type: ignore[assignment]
