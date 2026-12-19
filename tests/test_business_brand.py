"""MyScanner İşletme brand fingerprint: normalizing, owner-only changes, admin review of names, and what the
look-alike watch does with approved names and official domains. No network."""
from session_login import login_id
import unittest
from datetime import datetime

from bs4 import BeautifulSoup

import test_task_ownership  # noqa: F401  (sets up the test database)
from extensions import db
from models import (AuthRateLimit, BusinessBrandItem, BusinessDomain, BusinessEvent, BusinessLookalike, BusinessMember,
                    BusinessWorkspace, User)
from services import business_brand as brand
from services import business_lookalike as look
from services.business_brand_page import CONTENT

T0 = datetime(2026, 12, 19, 9, 0)


class NormalizeTests(unittest.TestCase):
    def test_names_become_look_alike_labels(self):
        self.assertEqual(brand.normalize_name('  Mağazam   Home '), ('magazamhome', 'Mağazam Home'))
        self.assertEqual(brand.normalize_name('ŞİŞECİ'), ('siseci', 'ŞİŞECİ'))
        for bad, code in (('abc', 'name_short'), ('a b', 'name_short'), ('', 'name_short'), ('x' * 31, 'name_bad'),
                          ('mağaza\u200bm', 'name_bad')):
            with self.assertRaises(brand.BrandError) as raised:
                brand.normalize_name(bad)
            self.assertEqual(str(raised.exception), code, bad)

    def test_phone_numbers(self):
        for typed in ('0532 123 45 67', '+90 (532) 123-45-67', '00905321234567', '532 123 45 67'):
            self.assertEqual(brand.normalize_phone(typed), '+905321234567', typed)
        self.assertEqual(brand.normalize_phone('0850 123 45 67'), '+908501234567')
        self.assertEqual(brand.normalize_phone('444 12 34'), '4441234')
        self.assertEqual(brand.normalize_phone('+44 20 7946 0958'), '+442079460958')
        for bad in ('12345', 'call me', '+0 532', '0532 123 45 67 ext 9', '1' * 20):
            with self.assertRaises(brand.BrandError):
                brand.normalize_phone(bad)

    def test_social_accounts_from_links_or_names(self):
        cases = [
            ('instagram', 'https://www.instagram.com/Magazam/?hl=tr', 'magazam'),
            ('instagram', '@magazam', 'magazam'),
            ('tiktok', 'tiktok.com/@magazam.tr', 'magazam.tr'),
            ('x', 'https://twitter.com/magazam', 'magazam'),
            ('facebook', 'https://m.facebook.com/profile.php?id=1234567', '1234567'),
            ('linkedin', 'https://www.linkedin.com/company/magazam/about', 'company/magazam'),
            ('linkedin', 'magazam', 'company/magazam'),
            ('youtube', 'https://youtube.com/@Magazam', '@magazam'),
            ('youtube', 'youtube.com/channel/UCabc_123', 'channel/ucabc_123'),
            ('telegram', 't.me/magazam_destek', 'magazam_destek'),
        ]
        for platform, typed, handle in cases:
            self.assertEqual(brand.normalize_social(platform, typed), (platform, handle), typed)
        for platform, typed, code in (('instagram', 'https://evil.example/magazam', 'social_host'),
                                      ('instagram', 'instagram.com/', 'social_bad'),
                                      ('instagram', 'mag azam', 'social_bad'),
                                      ('myspace', 'magazam', 'social_bad'),
                                      ('instagram', '<script>', 'social_bad')):
            with self.assertRaises(brand.BrandError) as raised:
                brand.normalize_social(platform, typed)
            self.assertEqual(str(raised.exception), code, typed)

    def test_look_alike_pool_adds_each_brand_name(self):
        names, labels = look.brand_pool('magazam.com.tr', ['kirmizikedi'])
        self.assertEqual(names[:len(look.candidates('magazam.com.tr'))], look.candidates('magazam.com.tr'))
        for expected in ('kirmizikedi.com', 'kirmizikedi.com.tr', 'kirmizikedi-giris.com', 'kirmizkedi.com.tr'):
            self.assertIn(expected, names)
            self.assertEqual(labels[expected], 'kirmizikedi')
        self.assertNotIn('magazam.com.tr', names)
        self.assertEqual(len(names), len(set(names)))

    def test_every_language_has_every_text(self):
        keys = set(CONTENT['en'])
        for lang in ('tr', 'ar'):
            self.assertEqual(set(CONTENT[lang]), keys, lang)
            self.assertEqual(set(CONTENT[lang]['errors']), set(CONTENT['en']['errors']), lang)


class BrandFlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = test_task_ownership._import_production_app()[1].app
        with cls.app.app_context():
            db.create_all()

    def setUp(self):
        self.csrf = self.app.config.get('WTF_CSRF_ENABLED', True)
        self.app.config['WTF_CSRF_ENABLED'] = False  # restored in tearDown: other test files share this app
        self.context = self.app.app_context()
        self.context.push()
        self._clean()
        self.owner = User(username='brandowner', email='owner@brand.invalid', password_hash='unused', is_verified=True)
        self.admin = User(username='brandadmin', email='admin@brand.invalid', password_hash='unused', is_verified=True,
                          is_admin=True)
        self.member = User(username='brandmember', email='member@brand.invalid', password_hash='unused', is_verified=True)
        db.session.add_all([self.owner, self.admin, self.member])
        db.session.commit()
        self.workspace = BusinessWorkspace(owner_id=self.owner.id, name='Magazam')
        db.session.add(self.workspace)
        db.session.commit()
        self.domain = BusinessDomain(workspace_id=self.workspace.id, domain='magazam.com.tr', token='ab' * 16,
                                     verified_at=T0)
        db.session.add(self.domain)
        db.session.add(BusinessMember(workspace_id=self.workspace.id, email=self.member.email, user_id=self.member.id,
                                      token='cd' * 16, accepted_at=T0))
        db.session.commit()

    def tearDown(self):
        self._clean()
        db.session.remove()
        self.context.pop()
        self.app.config['WTF_CSRF_ENABLED'] = self.csrf

    def _clean(self):
        db.session.rollback()
        for model in (BusinessBrandItem, BusinessEvent, BusinessLookalike, BusinessMember, BusinessDomain, BusinessWorkspace):
            model.query.delete()
        AuthRateLimit.query.delete()
        User.query.filter(User.email.like('%@brand.invalid')).delete(synchronize_session=False)
        db.session.commit()

    def client_for(self, user):
        from flask import g
        g.pop('_login_user', None)  # the app context is shared across requests here: forget the last signed-in user
        client = self.app.test_client()
        with client.session_transaction() as session:
            session['_user_id'] = login_id(user)
            session['_fresh'] = True
        return client

    def test_owner_adds_and_removes_facts(self):
        client = self.client_for(self.owner)
        for kind, value, platform in (('name', 'Kırmızı Kedi', ''), ('domain', 'https://kampanya-magazam.com/x', ''),
                                      ('phone', '0850 123 45 67', 'whatsapp'), ('social', '@magazam', 'instagram')):
            response = client.post('/isletme/panel/marka', data={'kind': kind, 'value': value, 'platform': platform})
            self.assertEqual(response.status_code, 302, kind)
        rows = {r.kind: r for r in BusinessBrandItem.query.all()}
        self.assertEqual((rows['name'].value, rows['name'].display, rows['name'].status), ('kirmizikedi', 'Kırmızı Kedi', 'pending'))
        self.assertEqual((rows['domain'].value, rows['domain'].status), ('kampanya-magazam.com', 'approved'))
        self.assertEqual((rows['phone'].value, rows['phone'].platform), ('+908501234567', 'whatsapp'))
        self.assertEqual((rows['social'].value, rows['social'].platform), ('magazam', 'instagram'))
        page = client.get('/isletme/panel/marka')
        self.assertEqual(page.status_code, 200)
        self.assertEqual(page.headers['Cache-Control'], 'private, no-store')
        text = BeautifulSoup(page.data, 'html.parser').get_text(' ')
        for expected in ('Kırmızı Kedi', 'Waiting for approval', 'kampanya-magazam.com', '+908501234567', 'instagram.com/magazam'):
            self.assertIn(expected, text)
        again = client.post('/isletme/panel/marka', data={'kind': 'social', 'value': 'instagram.com/magazam', 'platform': 'instagram'},
                            follow_redirects=True)
        self.assertIn(CONTENT['en']['errors']['duplicate'], again.get_data(as_text=True))
        own = client.post('/isletme/panel/marka', data={'kind': 'domain', 'value': 'magazam.com.tr'}, follow_redirects=True)
        self.assertIn(CONTENT['en']['errors']['duplicate'], own.get_data(as_text=True))
        self.assertEqual(client.post(f"/isletme/panel/marka/{rows['phone'].id}/remove").status_code, 302)
        self.assertIsNone(db.session.get(BusinessBrandItem, rows['phone'].id))

    def test_each_section_holds_ten(self):
        for i in range(brand.PER_KIND):
            brand.add(self.workspace, 'phone', f'+90532123450{i}')
        with self.assertRaises(brand.BrandError) as raised:
            brand.add(self.workspace, 'phone', '+905321234599')
        self.assertEqual(str(raised.exception), 'limit')

    def test_members_may_look_but_not_change_and_others_see_nothing(self):
        row = brand.add(self.workspace, 'phone', '0850 123 45 67')
        member = self.client_for(self.member)
        page = member.get('/isletme/panel/marka')
        self.assertEqual(page.status_code, 200)
        self.assertIn('+908501234567', page.get_data(as_text=True))
        self.assertNotIn('/remove', page.get_data(as_text=True))
        self.assertEqual(member.post('/isletme/panel/marka', data={'kind': 'phone', 'value': '0850 000 00 00'}).status_code, 403)
        self.assertEqual(member.post(f'/isletme/panel/marka/{row.id}/remove').status_code, 403)
        # Another company's owner cannot remove it either: it is not in their workspace.
        stranger = User(username='brandstranger', email='stranger@brand.invalid', password_hash='unused', is_verified=True)
        db.session.add(stranger)
        db.session.commit()
        db.session.add(BusinessWorkspace(owner_id=stranger.id, name='Other'))
        db.session.commit()
        other = self.client_for(stranger)
        self.assertEqual(other.post(f'/isletme/panel/marka/{row.id}/remove').status_code, 404)
        self.assertNotIn('+908501234567', other.get('/isletme/panel/marka').get_data(as_text=True))
        self.assertIsNotNone(db.session.get(BusinessBrandItem, row.id))

    def test_names_wait_for_an_administrator(self):
        row = brand.add(self.workspace, 'name', 'Kırmızı Kedi')
        self.assertEqual(brand.extra_labels(self.domain), [])
        self.assertEqual(self.client_for(self.owner).get('/admin/business-brands').status_code, 404)
        self.assertEqual(self.client_for(self.owner).post(f'/admin/business-brands/{row.id}/approve').status_code, 404)
        admin = self.client_for(self.admin)
        page = admin.get('/admin/business-brands')
        self.assertEqual(page.status_code, 200)
        self.assertIn('kirmizikedi', page.get_data(as_text=True))
        self.assertIn('magazam.com.tr', page.get_data(as_text=True))
        self.assertEqual(admin.post(f'/admin/business-brands/{row.id}/approve').status_code, 302)
        self.assertEqual(db.session.get(BusinessBrandItem, row.id).status, 'approved')
        self.assertEqual(brand.extra_labels(self.domain), ['kirmizikedi'])
        self.assertEqual(admin.post(f'/admin/business-brands/{row.id}/reject').status_code, 302)
        self.assertEqual(brand.extra_labels(self.domain), [])
        self.assertEqual(admin.post(f'/admin/business-brands/{row.id}/delete').status_code, 404)

    def test_brand_names_are_watched_on_the_primary_domain_only(self):
        brand.add(self.workspace, 'name', 'Kırmızı Kedi')
        brand.decide(BusinessBrandItem.query.first().id, True)
        second = BusinessDomain(workspace_id=self.workspace.id, domain='magazam-shop.com', token='ef' * 16, verified_at=T0)
        db.session.add(second)
        db.session.commit()
        self.assertEqual(brand.extra_labels(self.domain), ['kirmizikedi'])
        self.assertEqual(brand.extra_labels(second), [])

    def probes(self, existing, ct=None):
        return {'resolve': lambda name: ['203.0.113.9'] if name in existing else [],
                'inspect': lambda name, label: {'live': False, 'label': label},
                'ct': lambda label: set((ct or {}).get(label, ())),
                'records': lambda name: {'NS': ['ns.example'], 'A': [], 'AAAA': [], 'MX': []},
                'registration': lambda name: {'created': '2015-04-01T00:00:00Z', 'registrar': 'Example'},
                'lists': lambda name: []}

    def test_the_watch_uses_approved_names_and_skips_official_domains(self):
        brand.add(self.workspace, 'name', 'Kırmızı Kedi')
        brand.add(self.workspace, 'domain', 'magazam.com')
        self.domain.lookalike_cursor = 0
        db.session.commit()
        # Pending: the brand name is not watched yet.
        look.run_lookalikes(self.domain, self.probes({'kirmizikedi-giris.com.tr'},
                                                     ct={'kirmizikedi': {'odeme.kirmizikedi-tr.xyz'}}), now=T0)
        self.assertEqual(BusinessLookalike.query.count(), 0)
        brand.decide(BusinessBrandItem.query.filter_by(kind='name').first().id, True)
        self.domain.lookalike_cursor = 0
        db.session.commit()
        found = look.run_lookalikes(self.domain, self.probes({'magazam.com', 'kirmizikedi.com', 'odeme.kirmizikedi-tr.xyz'},
                                                             ct={'kirmizikedi': {'odeme.kirmizikedi-tr.xyz', 'unrelated.com'}}),
                                    now=T0)
        rows = {r.name: r for r in BusinessLookalike.query.all()}
        self.assertEqual(rows['magazam.com'].status, 'mine')  # an official domain: recorded as theirs, no alert
        self.assertEqual(rows['odeme.kirmizikedi-tr.xyz'].source, 'ct')
        self.assertNotIn('unrelated.com', rows)
        names = {p['name'] for code, _, p in found if code == 'lookalike_found'}
        self.assertNotIn('magazam.com', names)
        self.assertIn('odeme.kirmizikedi-tr.xyz', names)

    def test_listing_an_official_domain_claims_an_open_record(self):
        row = BusinessLookalike(domain_id=self.domain.id, name='magazam.net', first_seen=T0, last_seen=T0)
        db.session.add(row)
        db.session.commit()
        brand.add(self.workspace, 'domain', 'magazam.net')
        self.assertEqual(db.session.get(BusinessLookalike, row.id).status, 'mine')

    def test_public_lookups_match_approved_names_but_not_official_domains(self):
        item = brand.add(self.workspace, 'name', 'Kırmızı Kedi')
        brand.add(self.workspace, 'domain', 'magazam.com')
        self.assertEqual(look.watchers('kirmizikedi-destek.com'), [])
        brand.decide(item.id, True)
        self.assertEqual([(d.id, n) for d, n in look.watchers('kirmizikedi-destek.com')],
                         [(self.domain.id, 'kirmizikedi-destek.com')])
        self.assertEqual(look.watchers('magazam.com'), [])
        self.assertEqual([n for _, n in look.watchers('magazam.net')], ['magazam.net'])

    def test_the_fingerprint_for_the_customer_page(self):
        brand.add(self.workspace, 'domain', 'kampanya-magazam.com')
        brand.add(self.workspace, 'phone', '444 12 34')
        brand.add(self.workspace, 'social', 'magazam', 'tiktok')
        facts = brand.official(self.workspace.id)
        self.assertEqual(facts['domains'], ['kampanya-magazam.com', 'magazam.com.tr'])
        self.assertEqual(facts['phones'], ['4441234'])
        self.assertEqual(facts['social'], [('tiktok', 'magazam')])

    def test_account_deletion_removes_the_fingerprint(self):
        from services.account_deletion import _delete_business_data
        brand.add(self.workspace, 'phone', '0850 123 45 67')
        _delete_business_data(self.owner.id, self.owner.email)
        db.session.commit()
        self.assertEqual(BusinessBrandItem.query.count(), 0)

    def test_the_panel_links_to_the_brand_page(self):
        page = self.client_for(self.owner).get('/isletme/panel')
        self.assertIn('/isletme/panel/marka', page.get_data(as_text=True))
        self.assertIn(CONTENT['en']['open'], page.get_data(as_text=True))


if __name__ == '__main__':
    unittest.main()
