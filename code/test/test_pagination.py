"""Long lists show 10 at a time: numbered pages, or load 10 more as you scroll."""

from pathlib import Path

WEB = Path(__file__).parents[1] / "src/proofpath/web"
JS, CSS = (WEB / "app.js").read_text(), (WEB / "app.css").read_text()


def test_pager_is_wired_for_every_list_view():
    assert "const PAGE = 10" in JS and "function paginate(" in JS and "function applyPagination(" in JS
    assert "applyPagination(main)" in JS and "applyPagination(out)" in JS
    assert 'table.t' in JS and 'ol.timeline' in JS


def test_both_modes_exist_and_lazy_loading_uses_scroll_and_a_button():
    for needle in ("IntersectionObserver", "Load ${Math.min(PAGE", "pp-listmode", 'id="pg-prev"', 'id="pg-next"', "aria-current"):
        assert needle in JS, needle
    assert "[hidden]{display:none !important}" in CSS


def test_keyboard_moves_only_over_visible_rows():
    assert JS.count('#wb tr.row:not([hidden])') == 2


def test_dashboard_queue_is_not_capped_and_routes_and_lists_are_paged():
    svc = (Path(__file__).parents[1] / "src/proofpath/app/service.py").read_text()
    assert '!= "reviewed"][:10]' not in svc
    assert 'groups.forEach(rs => paginate(' in JS and "ul.ev" in JS
