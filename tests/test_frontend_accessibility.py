from pathlib import Path

TEMPLATE=Path(__file__).parents[1]/"templates/index.html"
TEXT=TEMPLATE.read_text(encoding="utf-8")

def test_viewport_and_no_zoom_lock():
    assert 'name="viewport"' in TEXT
    assert "user-scalable=no" not in TEXT and "maximum-scale=1" not in TEXT

def test_mobile_touch_targets_and_reduced_motion():
    assert "@media (max-width: 700px)" in TEXT
    assert "min-height:44px" in TEXT
    assert "prefers-reduced-motion: reduce" in TEXT

def test_keyboard_tabs_and_semantics():
    for key in ("ArrowLeft","ArrowRight","Home","End"):
        assert key in TEXT
    for value in ("tablist","tabpanel","aria-selected","aria-hidden"):
        assert value in TEXT

def test_dialog_focus_and_escape():
    for value in ("role', 'dialog'","aria-modal","Escape","returnFocus","focusable"):
        assert value in TEXT

def test_operation_statuses_and_resume():
    for value in ("queued:'ожидает'","running:'выполняется'","completed:'завершено'","error:'ошибка'","refreshOperations()"):
        assert value in TEXT

def test_audit_filters_and_escaping():
    for value in ("audit-filter-admin","audit-filter-share","audit-filter-from","audit-filter-to","audit-filter-result","URLSearchParams","resetAuditFilters"):
        assert value in TEXT
    assert "escapeHtml(text)" in TEXT

def test_skip_link_targets_main_content():
    assert 'class="skip-link" href="#main-content"' in TEXT
    assert 'id="main-content"' in TEXT
