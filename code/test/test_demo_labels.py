"""Plain labels (False positive / True positive), no boilerplate lines, and the full Demo."""

from pathlib import Path

from proofpath.core.models import VerdictLabel

WEB = Path(__file__).parents[1] / "src/proofpath/web"
JS, HTML = (WEB / "app.js").read_text(), (WEB / "index.html").read_text()
DEMO = JS[JS.index("function demoSteps"):JS.index("let TOUR_STEPS")]


def test_plain_labels():
    assert VerdictLabel.LIKELY_FALSE_POSITIVE.plain_label == "False positive"
    assert VerdictLabel.LIKELY_VALID.plain_label == "True positive"
    assert VerdictLabel.NEEDS_MANUAL_REVIEW.plain_label == "Needs review"
    assert 'text: "False positive"' in JS and 'text: "True positive"' in JS
    assert "Likely false positive" not in JS and "Likely valid" not in JS


def test_boilerplate_lines_are_gone():
    for gone in ("Scores are decision support", "Decision support only", "Nothing is closed automatically"):
        assert gone not in JS and gone not in HTML
    assert 'class="foot"' not in HTML


def test_demo_button_and_coverage():
    assert 'id="btn-demotour"' in HTML and ">Demo<" in HTML and "Demo script" not in HTML + JS
    for part in ("#journey", "#tour-next", "#tour-verdicts", "#tour-filters", "#tour-verdict", "#tour-paths", "#tour-receipt", "#tour-tryit",
                 "#tour-flip", "#tour-review", "#zip-card", "#ck-card", "#/apps", "#/audit", "#/repos", "#/check", "#/workbench"):
        assert part in DEMO, part


def test_demo_never_decides_anything():
    assert "/review" not in DEMO and "/api/code" not in DEMO and "replace" not in DEMO
    assert "never accepts or closes anything" in DEMO
