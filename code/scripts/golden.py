"""Fingerprint every verdict, to prove a refactor changed nothing.

    PYTHONPATH=src python scripts/golden.py            # compare with test/data/golden_verdicts.json
    PYTHONPATH=src python scripts/golden.py --write    # record the current verdicts as the new reference

Always covers the team's synthetic findings. Covers the official 20 when the official zip is found
(PROOFPATH_OFFICIAL_ZIP or official_data/) and the 100-case benchmark when PROOFPATH_BENCH_DIR points at
its folder (findings.json, inventory.json, snapshots/). Each verdict is hashed over its whole record except
the seal, which fingerprints the config files themselves.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

CODE_DIR = Path(__file__).resolve().parents[1]
REFERENCE = CODE_DIR / "test" / "data" / "golden_verdicts.json"


def fingerprint(verdict) -> str:
    record = verdict.model_dump(mode="json")
    record.pop("seal", None)
    digest = hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()
    return f"{verdict.label.value} {digest}"


def current() -> dict[str, dict[str, str]]:
    from proofpath.analysis.context import Workspace, load_all_findings
    from proofpath.analysis.repos import RepoRegistry
    from proofpath.core.datapaths import has_official_data
    from proofpath.core.schemas import load_inventory
    from proofpath.decision.verdict import analyse
    from proofpath.ingest.findings import load_file

    out: dict[str, dict[str, str]] = {"synthetic": {}, "official": {}}
    ws = Workspace()
    for f in load_all_findings().findings:
        group = "official" if f.finding_id.startswith("CASE-") else "synthetic"
        out[group][f.finding_id] = fingerprint(analyse(ws, f).verdict)
    if not has_official_data():
        # Past cases come from the official zip, so synthetic verdicts are recorded for both situations.
        out.pop("official")
        out["synthetic_without_official"] = out.pop("synthetic")

    bench = Path(os.environ["PROOFPATH_BENCH_DIR"]) if os.environ.get("PROOFPATH_BENCH_DIR") else None
    if bench and (bench / "findings.json").is_file():
        wsb = Workspace(
            registry=RepoRegistry(samples_root=bench / "snapshots", load_official=False),
            inventory=load_inventory(bench / "inventory.json"),
        )
        out["benchmark"] = {
            f.finding_id: fingerprint(analyse(wsb, f).verdict) for f in load_file(bench / "findings.json").findings
        }
    return out


def main() -> int:
    sys.path.insert(0, str(CODE_DIR / "src"))
    now = current()
    if "--write" in sys.argv:
        old = json.loads(REFERENCE.read_text()) if REFERENCE.exists() else {}
        REFERENCE.parent.mkdir(parents=True, exist_ok=True)
        REFERENCE.write_text(json.dumps({**old, **now}, indent=1, sort_keys=True) + "\n")
        print(f"Wrote {sum(len(v) for v in now.values())} fingerprints ({', '.join(now)}) to {REFERENCE}")
        return 0
    ref = json.loads(REFERENCE.read_text())
    bad = [
        (g, k) for g in now for k in sorted(set(now[g]) | set(ref.get(g, {}))) if now[g].get(k) != ref.get(g, {}).get(k)
    ]
    for g, k in bad:
        print(f"  {g} {k}: reference {ref.get(g, {}).get(k)} now {now[g].get(k)}")
    print(f"{sum(len(v) for v in now.values())} verdicts checked ({', '.join(now)}), {len(bad)} differ")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
