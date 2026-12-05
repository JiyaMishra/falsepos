"""Guided-journey UI: progress bar, next best action, review queue, score bars, tour and demo script."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

WEB = Path(__file__).parents[1] / "src/proofpath/web"
JS = (WEB / "app.js").read_text()
HTML = (WEB / "index.html").read_text()
needs_node = pytest.mark.skipif(not shutil.which("node"), reason="node not installed")


def run(expr: str):
    code = f"const J=require({json.dumps(str(WEB / 'journey.js'))});console.log(JSON.stringify({expr}));"
    out = subprocess.run(["node", "-e", code], capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def row(fid, sev, verdict, risk=1, status="awaiting review", title="t", dup=None):
    return {"finding_id": fid, "severity": sev, "verdict": verdict, "risk": risk, "title": title,
            "review": {"status": status}, "duplicate_of": dup}


# ---- progress bar
@needs_node
@pytest.mark.parametrize("d,stage", [
    ({"total": 0}, "load"), (None, "load"), ({"total": 5, "analysed": 0}, "analyse"),
    ({"total": 5, "analysed": 5, "awaiting_review": 2}, "review"),
    ({"total": 5, "analysed": 5, "awaiting_review": 0}, "export")])
def test_stage_follows_the_data(d, stage):
    assert run(f"J.stage({json.dumps(d)})") == stage


@needs_node
def test_steps_mark_done_now_and_todo():
    s = run('J.steps({"total":5,"analysed":5,"awaiting_review":1})')
    assert [x["label"] for x in s] == ["Load data", "Analyse", "Review", "Export report"]
    assert [x["state"] for x in s] == ["done", "done", "now", "todo"]


# ---- review queue
@needs_node
def test_queue_is_severity_first_then_needs_a_human_then_risk():
    rows = [row("A", "LOW", "NEEDS_MANUAL_REVIEW", 9), row("B", "CRITICAL", "LIKELY_FALSE_POSITIVE", 1),
            row("C", "CRITICAL", "NEEDS_MANUAL_REVIEW", 1), row("D", "CRITICAL", "NEEDS_MANUAL_REVIEW", 5)]
    assert [r["finding_id"] for r in run(f"J.queueOrder({json.dumps(rows)})")] == ["D", "C", "B", "A"]


@needs_node
def test_queue_drops_reviewed_and_handles_empty():
    rows = [row("A", "HIGH", "LIKELY_VALID", status="reviewed"), row("B", "LOW", "LIKELY_VALID")]
    assert [r["finding_id"] for r in run(f"J.queueOrder({json.dumps(rows)})")] == ["B"]
    assert run("J.queueOrder(undefined)") == []


# ---- next best action
@needs_node
def test_next_action_for_each_stage():
    assert run('J.nextAction({"total":0})')["action"] == "demo"
    assert run('J.nextAction({"total":3,"analysed":0})')["action"] == "analyse"
    done = run('J.nextAction({"total":3,"analysed":3,"awaiting_review":0})')
    assert done["stage"] == "export" and done["href"] == "#/workbench"


@needs_node
def test_next_action_opens_the_riskiest_finding():
    d = {"total": 3, "analysed": 3, "awaiting_review": 3,
         "queue": [row("LOW-1", "LOW", "LIKELY_VALID"), row("CASE-006", "CRITICAL", "NEEDS_MANUAL_REVIEW")]}
    n = run(f"J.nextAction({json.dumps(d)})")
    assert n["title"] == "Review CASE-006" and n["href"] == "#/finding/CASE-006"


@needs_node
def test_next_action_with_empty_queue_falls_back_to_the_list():
    n = run('J.nextAction({"total":3,"analysed":3,"awaiting_review":3,"queue":[]})')
    assert n["href"] == "#/workbench"


# ---- split bar and score bars
@needs_node
def test_split_percentages():
    s = run('J.split({"LIKELY_FALSE_POSITIVE":1,"NEEDS_MANUAL_REVIEW":1,"LIKELY_VALID":2})')
    assert [x["percent"] for x in s] == [25, 25, 50]
    assert all(x["percent"] == 0 for x in run("J.split({})"))


@needs_node
def test_score_bar_clamps_and_reads_the_threshold_marker():
    t = '{"likely_false_positive.min_fp_confidence":70,"likely_false_positive.min_reference_score":60}'
    assert run(f'J.scoreBar(150,{t},"fp")') == {"total": 100, "percent": 100, "marker": 70}
    assert run(f'J.scoreBar(-5,{t},"ref")') == {"total": 0, "percent": 0, "marker": 60}
    assert run('J.scoreBar("x",null,"fp")')["marker"] is None


# ---- demo script
@needs_node
def test_demo_script_picks_up_to_four_distinct_cases():
    rows = [row("F1", "HIGH", "LIKELY_FALSE_POSITIVE", title="Unused helper never called"),
            row("F2", "HIGH", "LIKELY_FALSE_POSITIVE", title="Hard-coded password literal"),
            row("F3", "HIGH", "LIKELY_FALSE_POSITIVE", title="Data access without authorization check"),
            row("V1", "HIGH", "LIKELY_VALID"), row("N1", "HIGH", "NEEDS_MANUAL_REVIEW"),
            row("D1", "HIGH", "LIKELY_VALID", dup="V1")]
    picks = run(f"J.pickDemoCases({json.dumps(rows)})")
    ids = [p["id"] for p in picks]
    assert ids == ["F1", "F2", "F3", "V1"] and len(set(ids)) == 4


@needs_node
def test_demo_script_falls_back_and_never_repeats():
    rows = [row("F1", "LOW", "LIKELY_FALSE_POSITIVE", title="Something plain"), row("V1", "LOW", "LIKELY_VALID"),
            row("N1", "LOW", "NEEDS_MANUAL_REVIEW")]
    ids = [p["id"] for p in run(f"J.pickDemoCases({json.dumps(rows)})")]
    assert sorted(ids) == ["F1", "N1", "V1"]
    assert run("J.pickDemoCases([])") == []


# ---- wiring in the page (static)
def test_page_loads_the_helpers_before_the_app_and_has_the_new_controls():
    assert HTML.index("/static/journey.js") < HTML.index("/static/app.js")
    for needle in ('id="journey"', 'id="btn-demotour"', 'id="btn-tour"'):
        assert needle in HTML


def test_app_uses_the_helpers_everywhere_the_plan_says():
    for needle in ("PPJ.steps", "PPJ.nextAction", "PPJ.queueOrder", "PPJ.split", "PPJ.scoreBar", "PPJ.pickDemoCases",
                   "refreshJourney()", "startTour(", "demoSteps", "tourSteps"):
        assert needle in JS, needle


def test_tour_covers_the_whole_path():
    for needle in ("false positive", "valid finding", "inconclusive", "Override", "audit trail", "Export"):
        assert needle.lower() in JS.lower(), needle


def test_spotlight_dims_the_page_and_stays_in_the_theme():
    css = (WEB / "app.css").read_text()
    assert ".tour-spot" in css and "9999px" in css
    assert "var(--accent)" in css.split("#journey{")[1]
