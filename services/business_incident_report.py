"""MyScanner İşletme incident evidence file (PDF), in Turkish or English (Arabic readers get English, as with the
other reports). Made from what is stored: the public facts, the picture of the page and the dates of each step.
Nothing is fetched here."""
from reportlab.lib.units import cm
from reportlab.platypus import Image, Paragraph, Spacer

from services import business_incident
from services.business_incident_page import CONTENT
from services.business_report import _words
from services.pdf_report_generator import CW, COLORS, SectionHeader, SubHeader, esc, get_styles
from services.report_pdf import _closing, _document, _rows_table

LEGEND = [('danger', 'OPEN', 'The imitation is still followed: it was found, and may be reported and online.'),
          ('safe', 'CLOSED', 'It has been offline for 7 days, or the account was removed.'),
          ('caution', 'FALSE ALARM', 'The company decided it was not an imitation.')]
TONES = {'open': 'red', 'closed': 'green', 'dismissed': 'yellow'}
MAX_SHOT_HEIGHT = 15 * cm


def _date(value, with_time=False):
    if value is None:
        return '—'
    return value.strftime('%d.%m.%Y %H:%M') + ' UTC' if with_time else value.strftime('%d.%m.%Y')


def _shot(incident):
    path = business_incident.shot_path(incident.workspace_id, incident.shot) if incident.shot else None
    if path is None or not path.is_file():
        return None
    try:
        picture = Image(str(path))
        width, height = picture.imageWidth, picture.imageHeight
        scale = min(CW / width, MAX_SHOT_HEIGHT / height)
        picture.drawWidth, picture.drawHeight = width * scale, height * scale
        return picture
    except Exception:
        return None


def generate(incident, company, lang='tr', now=None):
    """The evidence file (BytesIO) of one incident."""
    from datetime import datetime, timezone
    lang = 'tr' if lang == 'tr' else 'en'
    text, t = CONTENT[lang], _words(lang)
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    facts = business_incident.evidence_of(incident)
    number = business_incident.step_number(incident)
    from services.business_brand import social_link
    shown = social_link(incident.platform, incident.target) if incident.kind == 'social' else incident.target
    yes, no, unknown = text['yes'], text['no'], text['unknown']
    report_id = f'MYS-I-{incident.created_at:%y%m%d}-{incident.id}'
    ctx = {'t': t, 'title': text['pdf_title'], 'subtitle': text['pdf_subtitle'], 'meter': text['steps']['found'].upper(),
           'meter_unit': text['step_of'].format(n=number).upper(), 'scanned_label': text['pdf_when'],
           'target_label': text['pdf_target'], 'prepared_label': text['pdf_for'], 'incomplete': False,
           'trust': round(100 * (6 if incident.status == 'closed' else number - 1) / 6),
           'score_display': f'{6 if incident.status == "closed" else number - 1}/6',
           'vcolor': COLORS[TONES.get(incident.status, 'muted')],
           'vlabel': text['statuses'].get(incident.status, incident.status).upper(),
           'url': shown, 'scanned': f'{now:%d.%m.%Y %H:%M} UTC', 'report_id': report_id, 'username': company or 'MyScanner'}
    st = get_styles()
    rows = [(text['facts']['address'] if incident.kind == 'site' else text['facts']['account'], incident.url or shown),
            (text['facts']['platform'] if incident.kind == 'social' else text['kinds']['site'],
             text['platforms'].get(incident.platform, incident.platform) if incident.kind == 'social' else incident.target)]
    if incident.note:
        rows.append((text['facts']['note'], incident.note))
    if incident.kind == 'site' and incident.evidence_at:
        rows += [(text['facts']['resolves'], yes if facts.get('resolves') else no),
                 (text['facts']['live'], yes if facts.get('live') else no)]
        if facts.get('title'):
            rows.append((text['facts']['title'], f'"{facts["title"]}"'))
        rows += [(text['facts']['brand'], yes if facts.get('brand') else no),
                 (text['facts']['asks'], yes if facts.get('asks') else no),
                 (text['facts']['registered'], facts.get('registered') or unknown),
                 (text['facts']['registrar'], facts.get('registrar') or unknown),
                 (text['facts']['abuse_registrar'], facts.get('abuse_registrar') or unknown),
                 (text['facts']['host'], ' · '.join(x for x in (facts.get('host_ip'), facts.get('host_org')) if x) or unknown),
                 (text['facts']['abuse_host'], facts.get('abuse_host') or unknown),
                 (text['facts']['lists'], (incident.listed or '').replace(',', ', ') or text['none']),
                 (text['facts']['collected'], _date(incident.evidence_at, True))]
    story = [SectionHeader(1, text['pdf_summary'], shown), Spacer(1, 12),
             SubHeader(text['evidence_title'], COLORS['accent'], len(rows)),
             _rows_table((text['pdf_field'], text['pdf_value']), rows, (0.34, 0.66), t), Spacer(1, 14)]
    if incident.kind == 'site':
        picture = _shot(incident)
        story.append(SubHeader(text['shot_title'], COLORS['accent']))
        story += [Spacer(1, 6), picture] if picture is not None else [Paragraph(esc(text['shot_none']), st['muted'])]
        story.append(Spacer(1, 14))
    timeline = [(text['steps']['found'], _date(incident.created_at, True)),
                (text['steps']['evidence'], _date(incident.evidence_at, True)),
                (text['steps']['confirmed'], _date(incident.confirmed_at, True)),
                (text['steps']['reported'], _date(incident.reported_at, True)),
                (text['steps']['followed'], _date(incident.checked_at, True)),
                (text['steps']['closed'], _date(incident.closed_at, True))]
    story += [SubHeader(text['pdf_timeline'], COLORS['accent'], 6),
              _rows_table((text['pdf_event'], text['pdf_date']), timeline, (0.34, 0.66), t)]
    if incident.confirmed_at is None:
        story += [Spacer(1, 10), Paragraph(esc(text['pdf_not_confirmed']), st['muted'])]
    limits = text['pdf_limits'] if incident.confirmed_at else text['pdf_limits'].split('. ')[0] + '.'
    story += _closing(2, t, text['pdf_intro'], limits, LEGEND, now)
    return _document(ctx, story, f'MyScanner {text["pdf_title"]} {report_id}')
