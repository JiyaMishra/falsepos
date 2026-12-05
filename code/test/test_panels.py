"""Extra engine fields in the UI: change conditions, look-alikes, stale markers, upload notices, guard wording, override notes."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

WEB = Path(__file__).parents[1] / "src/proofpath/web"
JS = (WEB / "app.js").read_text()
HTML = (WEB / "index.html").read_text()
needs_node = pytest.mark.skipif(not shutil.which("node"), reason="node not installed")


def run(expr):
    code = f"const P=require({json.dumps(str(WEB / 'panels.js'))});console.log(JSON.stringify({expr}));"
    return json.loads(subprocess.run(["node", "-e", code], capture_output=True, text=True, check=True).stdout)


@needs_node
def test_change_conditions_keep_flags_and_handle_missing_fields():
    v = {"change_conditions": [
        {"if_resolved": "The sanitiser source is found", "changes_verdict": True, "label_after": "LIKELY_FALSE_POSITIVE"},
        {"if_resolved": "A comment is added", "changes_verdict": False, "file_path": "A.java", "line": 7}, {"nope": 1}]}
    got = run(f"P.changeConditions({json.dumps(v)})")
    assert [c["changes"] for c in got] == [True, False] and got[0]["labelAfter"] == "LIKELY_FALSE_POSITIVE"
    assert got[1]["file"] == "A.java" and got[1]["line"] == 7
    assert run("P.changeConditions({})") == [] and run("P.changeConditions(null)") == []


@needs_node
def test_look_alikes_are_limited_to_two_and_worded_per_relation():
    v = {"look_alikes": [
        {"case_id": "HIST-006", "relation": "differs", "past_disposition": "LIKELY_VALID", "differing_detail": "the value is bound", "here": "A.java:3"},
        {"case_id": "HIST-001", "relation": "same_deciding_detail"}, {"case_id": "HIST-002", "relation": "same_deciding_detail"}]}
    got = run(f"P.lookAlikes({json.dumps(v)})")
    assert len(got) == 2
    assert got[0]["text"] == "Looks like HIST-006 (LIKELY_VALID), but the value is bound" and got[0]["here"] == "A.java:3"
    assert got[1]["text"] == "Same deciding detail as HIST-001"
    assert run("P.lookAlikes({look_alikes: []})") == []


@needs_node
def test_stale_and_changed_since_review_markers():
    assert run('P.staleInfo({"row":{"stale":true},"review":{"code_changed_since_review":true}})') == {"stale": True, "codeChanged": True}
    assert run("P.staleInfo({})") == {"stale": False, "codeChanged": False}


@needs_node
def test_upload_notice_shows_the_prompt_only_with_ids():
    r = {"loaded": 3, "errors": [], "warnings": ["no code folder named 'event-tiketing'"], "prompt": "Re-scan 2?", "rescan_finding_ids": ["A", "B"]}
    n = run(f"P.uploadNotice({json.dumps(r)})")
    assert n["showPrompt"] and n["rescanIds"] == ["A", "B"] and n["warnings"]
    assert run('P.uploadNotice({"prompt":"x","rescan_finding_ids":[]})')["showPrompt"] is False
    assert run("P.uploadNotice(undefined)")["loaded"] == 0


@needs_node
@pytest.mark.parametrize("cwe,reworded", [("862", True), ("CWE-285", True), ("639", True), ("306", False), ("89", False)])
def test_authentication_guard_never_reads_as_protection_on_access_control(cwe, reworded):
    g = run(f'P.guardWording({{"kind":"AUTHENTICATION"}}, "{cwe}")')
    assert (g["protects"] is False) == reworded
    assert (g["text"] == "identifies the user; does not check access to this record") == reworded


@needs_node
def test_authorization_guard_is_left_alone():
    assert run('P.guardWording({"kind":"AUTHORIZATION"}, "862")')["text"] is None


@needs_node
@pytest.mark.parametrize("action,notes,blocked", [("EDIT", "short", True), ("EDIT", "x" * 10, False), ("EDIT", "   x  ", True),
                                                  ("REJECT", "", True), ("ACCEPT", "", False), ("NEEDS_REVIEW", "", False)])
def test_overrides_need_a_ten_character_note(action, notes, blocked):
    assert (run(f"P.noteProblem({json.dumps(action)}, {json.dumps(notes)})") is not None) == blocked


def test_page_wiring_and_rules():
    assert HTML.index("/static/panels.js") < HTML.index("/static/app.js")
    for needle in ("PPP.changeConditions", "PPP.lookAlikes", "PPP.staleInfo", "PPP.uploadNotice", "PPP.guardWording", "PPP.noteProblem",
                   "rescan-one", "up-rescan", "up-notnow", "Each item is weighed on its own", "code changed since review"):
        assert needle in JS or needle in HTML, needle


def test_rescan_only_runs_from_a_button_and_only_for_the_listed_ids():
    assert 'onclick = async () => { closeModal(); await runAnalysis(n.rescanIds)' in JS
    assert 'id="rescan-one"' in JS and "findingAnalysisButton(d.row, stale)" in JS
    assert "runAnalysis([button.dataset.analyseFinding])" in JS


def test_the_ui_never_computes_a_verdict():
    for banned in ("fp_confidence +", "label =", ".label ="):
        assert banned not in (WEB / "panels.js").read_text()
