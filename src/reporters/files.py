"""Report file names that never overwrite an earlier report."""

from __future__ import annotations

import datetime
import re
from pathlib import Path
from typing import IO


def create_report_file(output_dir: str, suffix: str, investigation_id: str = "", **options) -> IO:
    """Open a new report file, named by UTC time and investigation, for writing."""
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%SZ")
    short_id = re.sub(r"[^A-Za-z0-9]", "", investigation_id)[:8]
    name = "_".join(part for part in ("ThreatLens_Report", stamp, short_id) if part)
    mode = "x" if options.get("encoding") else "xb"
    for number in range(1, 1000):
        path = directory / f"{name}{f'_{number}' if number > 1 else ''}.{suffix}"
        try:
            return path.open(mode, **options)
        except FileExistsError:
            continue
    raise FileExistsError(f"Too many reports named {name}")
