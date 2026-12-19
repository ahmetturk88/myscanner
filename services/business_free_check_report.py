"""MyScanner İşletme free check as a PDF, in Turkish or English (Arabic readers get English, as with the other reports).

Made only from the stored result: counts and public facts, never look-alike names. Nothing is scanned here.
"""
from reportlab.platypus import Paragraph, Spacer

from services import business_free_check as free
from services.business_free_check_page import CONTENT
from services.business_report import _words, verdict
from services.pdf_report_generator import COLORS, TONE_COLORS, SectionHeader, StatCards, SubHeader, esc, get_styles, numbered_table
from services.report_pdf import _closing, _document, _rows_table

LEGEND = [('safe', 'GOOD', '80–100: the checks found no important problem.'),
          ('caution', 'NEEDS ATTENTION', '50–79: something should be fixed soon.'),
          ('danger', 'AT RISK', 'Below 50: a serious problem needs action now.')]


def generate(row, lang='tr'):
    """The PDF (BytesIO) of one finished free check."""
    lang = 'tr' if lang == 'tr' else 'en'
    text, t = CONTENT[lang], _words(lang)
    results = free.results_of(row)
    score = free.score(results)
    tone, _ = verdict(score)
    vcol = TONE_COLORS[tone]
    when = row.finished_at or row.created_at
    report_id = f'MYS-F-{when:%y%m%d}-{row.id}'
    shown = free.rows(results, text)
    states = {'bad': COLORS['red'], 'warn': COLORS['yellow'], 'ok': COLORS['green']}
    ctx = {'t': t, 'title': text['pdf_title'], 'subtitle': text['pdf_subtitle'], 'meter': text['score'].upper(),
           'meter_unit': t('OUT OF 100'), 'scanned_label': text['pdf_when'], 'target_label': text['pdf_target'],
           'prepared_label': text['pdf_for'], 'incomplete': score is None, 'trust': score or 0,
           'score_display': str(score) if score is not None else 'N/A', 'vcolor': vcol, 'vlabel': text['verdicts'][tone],
           'url': row.domain, 'scanned': f'{when:%d.%m.%Y %H:%M} UTC', 'report_id': report_id, 'username': 'MyScanner'}
    st = get_styles()
    story = [SectionHeader(1, text['result_title'].upper(), row.domain), Spacer(1, 12),
             StatCards([(text['pdf_cards'][item['key']], item['label'] if item['state'] != 'na' else '—', '',
                         states.get(item['state'], COLORS['muted'])) for item in shown]),
             Spacer(1, 16),
             Paragraph(esc(free.summary(results, text)), st['body']), Spacer(1, 12)]
    table = [(item['name'], item['label'], ' '.join(item['lines'])) for item in shown]
    story += [SubHeader(text['pdf_checks'], COLORS['accent'], len(table)),
              _rows_table((text['pdf_check'], text['pdf_state'], text['pdf_result']), table, (0.24, 0.16, 0.60), t), Spacer(1, 16)]
    todo = free.todo(results, text)
    story.append(SubHeader(text['todo_title'], COLORS['accent'], len(todo) or None))
    story += [numbered_table(todo)] if todo else [Paragraph(esc(text['pdf_nothing']), st['muted'])]
    story += [Spacer(1, 12), SubHeader(text['next_title'], COLORS['accent']), Paragraph(esc(text['next_text']), st['body']),
              Paragraph('https://myscanners.com/isletme', st['muted'])]
    story += _closing(2, t, text['pdf_intro'], text['honest'], LEGEND, when)
    return _document(ctx, story, f'MyScanner {text["pdf_title"]} {report_id}')
