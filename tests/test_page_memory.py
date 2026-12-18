"""Malicious page memory in shadow mode: learn from confirmed kits, match copies, retire stock pages, change nothing."""
from session_login import login_id
import json
import unittest

from bs4 import BeautifulSoup

import test_task_ownership  # noqa: F401  (sets up the test database)
from extensions import db
from models import User
from services import page_memory

KIT = ('Garanti BBVA İnternet Şubesi. Müşteri numaranızı ve şifrenizi girin. Hesabınız güvenlik nedeniyle askıya alındı. '
       'Devam etmek için kart bilgilerinizi doğrulayın. Kart numarası, son kullanma tarihi ve CVV kodunu girin. '
       'Bilgileriniz 256 bit SSL ile korunmaktadır. İşleminiz tamamlandığında size SMS ile onay kodu gönderilecektir. '
       'Bu işlemi 24 saat içinde yapmazsanız hesabınız kalıcı olarak kapatılacaktır. Yardım için müşteri hizmetlerini arayın.')
OTHER = ('Fresh bread and pastries baked every morning in our small family bakery. Visit our shop in the old town for '
         'sourdough, croissants and seasonal cakes. We open at seven and close when the last loaf is sold. Order a '
         'birthday cake two days in advance and we will decorate it the way you like. Gluten free options on Fridays.')


def html(text, fields=('text', 'password')):
    inputs = ''.join(f'<input type="{kind}" name="f{n}">' for n, kind in enumerate(fields))
    blocks = ''.join(f'<div class="row"><span>{part}</span></div>' for part in text.split('. '))
    return f'<html><body><header><img src="l.png"><nav><a>a</a><a>b</a></nav></header><main><form>{inputs}<button>Go</button></form>' \
           f'{blocks}</main><footer><p>x</p></footer></body></html>'


def prints(text, fields=('text', 'password')):
    soup = BeautifulSoup(html(text, fields), 'html.parser')
    visible = ' '.join(soup.get_text(' ').split())
    return page_memory.page_print(soup, visible)


def evidence(url, found, verdict, codes=(), age=20, rank=0, login=True):
    page = {'page_print': found, 'has_password_field': login, 'scam_signals': [], 'forms': []}
    local = {'urlvet': {'rank': rank, 'domain_info': {'age_days': age}}}
    deep = {'page_content': page, 'behavior': {'final_url': url}, 'whois': {'age_days': age}}
    return local, deep, {'verdict': verdict, 'reasons': [{'code': c} for c in codes]}


class FingerprintTests(unittest.TestCase):
    def test_a_copy_with_small_edits_still_matches_and_another_page_does_not(self):
        first = prints(KIT)
        edited = prints(KIT.replace('Garanti BBVA', 'Ziraat Bankası').replace('24 saat', '48 saat'))
        self.assertEqual(first['dom'], edited['dom'])
        self.assertEqual(page_memory.compare(edited, first['text'], first['dom'])[0], 'kit')
        self.assertIsNone(page_memory.compare(prints(OTHER), first['text'], first['dom']))

    def test_a_short_page_or_a_layout_alone_is_never_enough(self):
        self.assertIsNone((prints('Login') or {}).get('text'))
        same_layout = prints(OTHER)
        self.assertIsNone(page_memory.compare({'text': None, 'dom': same_layout['dom']}, None, same_layout['dom']))

    def test_numbers_do_not_change_the_fingerprint(self):
        self.assertEqual(prints(KIT)['text'], prints(KIT.replace('24', '12').replace('256', '128'))['text'])


class StoredTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = test_task_ownership._import_production_app()[1].app
        with cls.app.app_context():
            db.create_all()

    def setUp(self):
        from models import PageMemory, PageMemoryMatch, Scan
        self.context = self.app.app_context()
        self.context.push()
        PageMemory.query.delete()
        PageMemoryMatch.query.delete()
        Scan.query.filter(Scan.url.like('https://%.memory.example/%')).delete(synchronize_session=False)
        User.query.filter(User.email.like('%@memory.invalid')).delete(synchronize_session=False)
        db.session.commit()
        page_memory.forget_cache()
        self.user = User(username='memoryuser', email='u@memory.invalid', password_hash='unused', is_verified=True)
        db.session.add(self.user)
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        self.context.pop()

    def scan(self, url, verdict):
        from models import Scan
        row = Scan(url=url, user_id=self.user.id, status='completed', verdict=verdict, result='x', raw_report='{}')
        db.session.add(row)
        db.session.commit()
        return row.id

    def observe(self, url, found, verdict, **kw):
        local, deep, aggregate = evidence(url, found, verdict, **kw)
        return page_memory.observe(self.scan(url, verdict), url, local, deep, aggregate)

    def test_learns_a_listed_kit_and_records_a_copy_without_changing_it(self):
        from models import PageMemory, PageMemoryMatch, Scan
        self.assertEqual(self.observe('https://a.memory.example/login', prints(KIT), 'malicious', codes=['usom_listed']), 'learned')
        memory = PageMemory.query.one()
        self.assertEqual((memory.domain, memory.source, memory.hits), ('memory.example', 'usom_listed', 1))
        copy = prints(KIT.replace('Garanti BBVA', 'Akbank'))
        local, deep, aggregate = evidence('https://new.other.example/x', copy, 'suspicious')
        scan_id = self.scan('https://b.memory.example/x', 'suspicious')
        self.assertEqual(page_memory.observe(scan_id, 'https://new.other.example/x', local, deep, aggregate), 'matched')
        match = PageMemoryMatch.query.one()
        self.assertEqual((match.scan_id, match.memory_id, match.scanner_verdict, match.how), (scan_id, memory.id, 'suspicious', 'kit'))
        self.assertEqual(db.session.get(Scan, scan_id).verdict, 'suspicious')  # shadow mode: the result is unchanged
        self.assertIsNone(page_memory.observe(scan_id, 'https://new.other.example/x', local, deep, aggregate))  # once per scan

    def test_only_a_listed_kit_on_its_own_address_is_learned(self):
        from models import PageMemory
        self.assertIsNone(self.observe('https://a.memory.example/', prints(KIT), 'high_risk', codes=['usom_listed']))
        self.assertIsNone(self.observe('https://a.memory.example/', prints(KIT), 'malicious', codes=['page_malware']))
        self.assertIsNone(self.observe('https://a.memory.example/', prints(KIT), 'malicious', codes=['usom_listed'], login=False))
        self.assertIsNone(self.observe('https://a.memory.example/', prints(KIT), 'malicious', codes=['usom_listed', 'host_blocked_phishing']))
        local, deep, aggregate = evidence('https://landing.other.example/', prints(KIT), 'malicious', codes=['urlhaus_match'])
        self.assertIsNone(page_memory.observe(self.scan('https://r.memory.example/', 'malicious'), 'https://r.memory.example/',
                                              local, deep, aggregate))  # redirected elsewhere: not the listed page
        self.assertIsNone(self.observe('https://a.memory.example/', prints(KIT), 'malicious', codes=['usom_listed'], age=4000))
        self.assertEqual(PageMemory.query.count(), 0)
        self.assertEqual(self.observe('https://a.memory.example/', prints(KIT), 'malicious', codes=['web_risk_social_engineering']), 'learned')

    def test_a_page_also_on_an_established_site_is_retired(self):
        from models import PageMemory
        self.observe('https://a.memory.example/', prints(KIT), 'malicious', codes=['usom_listed'])
        self.assertEqual(self.observe('https://www.oldbank.example/', prints(KIT), 'harmless', rank=900), 'retired')
        self.assertEqual(PageMemory.query.one().retired, 'oldbank.example')
        self.assertIsNone(self.observe('https://n.other.example/', prints(KIT), 'harmless'))  # no longer matched

    def test_admin_page_deletion_and_pruning(self):
        from datetime import datetime, timedelta, timezone
        from flask import g
        from models import PageMemory, PageMemoryMatch
        self.observe('https://a.memory.example/', prints(KIT), 'malicious', codes=['usom_listed'])
        self.observe('https://n.other.example/', prints(KIT), 'harmless')
        client = self.app.test_client()
        with client.session_transaction() as session:
            session['_user_id'] = login_id(self.user.id)
            session['_fresh'] = True
        self.assertEqual(client.get('/admin/page-memory').status_code, 404)
        self.user.is_admin = True
        db.session.commit()
        g.pop('_login_user', None)
        page = client.get('/admin/page-memory').get_data(as_text=True)
        self.assertIn('Scans that matched one: <b>1</b>', page)
        self.assertIn('memory.example · usom_listed', page)
        from services.saved_reports import clear_history
        clear_history(self.user.id)
        self.assertEqual(PageMemoryMatch.query.count(), 0)
        old = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=181)
        PageMemory.query.update({'last_seen': old})
        db.session.commit()
        self.assertEqual(page_memory.prune(), 1)

    def test_a_broken_report_never_fails_the_scan(self):
        self.assertIsNone(page_memory.observe_safely(1, 'https://x.example/', {'urlvet': 'junk'}, {'page_content': {'page_print': 5}}))


if __name__ == '__main__':
    unittest.main()
