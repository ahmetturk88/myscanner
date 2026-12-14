"""#101 #102 #108 from the example.com domain test: note spacing, Arabic font, ages in years."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_input_notes_have_room_below_the_box():
    assert '.domain-input-panel p{margin:14px 0 0}' in (ROOT / 'static/domain_workspace.css').read_text()
    assert '.site-note{font-size:13.5px;margin:14px 0 0}' in (ROOT / 'static/ssl_workspace.css').read_text()


def test_arabic_text_never_uses_the_wide_mono_space():
    base = (ROOT / 'templates/base.html').read_text()
    assert 'html[lang=ar] body *:lang(ar):not(.rp-url,.rp-url *,code,pre,kbd,samp,input,textarea){font-family:var(--sans)!important}' in base


def test_domain_ages_show_years():
    js = (ROOT / 'static/domain_workspace.js').read_text()
    assert "['Domain age',data.age_days==null?null:span(data.age_days)]" in js
    assert '365.25' in js


def test_report_has_room_below_the_form_on_ip_and_domain():
    """The report box touched the check box (0px); the other tools leave 18px."""
    assert '.domain-workspace>#result-card{margin-top:18px}' in (ROOT / 'static/domain_workspace.css').read_text()
    assert '.ip-workspace>#result-card{margin-top:18px}' in (ROOT / 'static/ip_workspace.css').read_text()
