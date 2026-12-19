"""MyScanner İşletme incident center: opening incidents, evidence, the six steps, the daily follow-up, reports,
who may see and change an incident, the picture of the page and the evidence file. No network."""
from session_login import login_id
import json
import os
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

from bs4 import BeautifulSoup

import test_task_ownership  # noqa: F401  (sets up the test database)
from extensions import db
from models import (AuthRateLimit, BusinessBrandItem, BusinessDomain, BusinessEvent, BusinessIncident, BusinessLookalike,
                    BusinessMember, BusinessWorkspace, User)
from services import business_brand as brand
from services import business_incident as inc
from services.business_incident_page import CONTENT

T0 = datetime(2026, 12, 19, 9, 0)
SHOT = 'ab' * 16


def fake_probes(live=True, resolves=True, lists=('USOM',), shot=SHOT):
    return {
        'resolve': lambda name: ['203.0.113.9'] if resolves else [],
        'records': lambda name: {'A': ['203.0.113.9'] if resolves else [], 'AAAA': [], 'NS': ['ns1.fakehost.example']},
        'registration': lambda name: {'created': '2026-12-10T00:00:00Z', 'registrar': 'Example Registrar'},
        'inspect': lambda name, label: {'live': live, 'title': 'Magazam Giriş', 'brand': True, 'asks': True},
        'lists': lambda name: list(lists),
        'abuse_domain': lambda name: {'abuse': 'abuse@registrar.example'},
        'abuse_ip': lambda ip: {'org': 'Example Hosting', 'abuse': 'abuse@hosting.example'},
        'shot': lambda incident: shot,
    }


class NormalizeTests(unittest.TestCase):
    def test_site_addresses(self):
        self.assertEqual(inc.normalize_site('magazam-giris.xyz'), ('magazam-giris.xyz', 'https://magazam-giris.xyz/'))
        self.assertEqual(inc.normalize_site('http://Secure.Magazam-Giris.xyz/login?x=1'),
                         ('secure.magazam-giris.xyz', 'http://secure.magazam-giris.xyz/login?x=1'))
        for bad in ('', 'not a url', 'ftp://magazam.xyz/', 'https://localhost/', 'https://10.0.0.1/', 'x' * 600,
                    'javascript:alert(1)'):
            with self.assertRaises(inc.IncidentError, msg=bad):
                inc.normalize_site(bad)

    def test_every_language_has_every_text(self):
        keys = {k for k in CONTENT['en'] if not k.startswith('pdf_')}
        for lang in ('tr', 'ar'):
            self.assertEqual({k for k in CONTENT[lang] if not k.startswith('pdf_')}, keys, lang)
            for group in ('errors', 'notices', 'steps', 'facts', 'statuses', 'kinds'):
                self.assertEqual(set(CONTENT[lang][group]), set(CONTENT['en'][group]), (lang, group))
        self.assertEqual({k for k in CONTENT['tr'] if k.startswith('pdf_')}, {k for k in CONTENT['en'] if k.startswith('pdf_')})


class IncidentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = test_task_ownership._import_production_app()[1].app
        with cls.app.app_context():
            db.create_all()

    def setUp(self):
        self.shots = tempfile.mkdtemp()
        self.env = patch.dict(os.environ, {'SCREENSHOT_DIR': self.shots})
        self.env.start()
        self.csrf = self.app.config.get('WTF_CSRF_ENABLED', True)
        self.app.config['WTF_CSRF_ENABLED'] = False  # restored in tearDown: other test files share this app
        self.context = self.app.app_context()
        self.context.push()
        self._clean()
        self.owner = User(username='incowner', email='owner@incident.invalid', password_hash='unused', is_verified=True)
        self.member = User(username='incmember', email='member@incident.invalid', password_hash='unused', is_verified=True)
        self.stranger = User(username='incstranger', email='stranger@incident.invalid', password_hash='unused', is_verified=True)
        db.session.add_all([self.owner, self.member, self.stranger])
        db.session.commit()
        self.workspace = BusinessWorkspace(owner_id=self.owner.id, name='Magazam')
        db.session.add(self.workspace)
        db.session.commit()
        self.domain = BusinessDomain(workspace_id=self.workspace.id, domain='magazam.com.tr', token='ab' * 16, verified_at=T0)
        db.session.add(self.domain)
        db.session.add(BusinessMember(workspace_id=self.workspace.id, email=self.member.email, user_id=self.member.id,
                                      token='cd' * 16, accepted_at=T0))
        db.session.commit()

    def tearDown(self):
        self._clean()
        db.session.remove()
        self.context.pop()
        self.app.config['WTF_CSRF_ENABLED'] = self.csrf
        self.env.stop()
        shutil.rmtree(self.shots, ignore_errors=True)

    def _clean(self):
        db.session.rollback()
        for model in (BusinessIncident, BusinessBrandItem, BusinessEvent, BusinessLookalike, BusinessMember, BusinessDomain,
                      BusinessWorkspace):
            model.query.delete()
        AuthRateLimit.query.delete()
        User.query.filter(User.email.like('%@incident.invalid')).delete(synchronize_session=False)
        db.session.commit()

    def client_for(self, user):
        from flask import g
        g.pop('_login_user', None)  # the app context is shared across requests here: forget the last signed-in user
        client = self.app.test_client()
        with client.session_transaction() as session:
            session['_user_id'] = login_id(user)
            session['_fresh'] = True
        return client

    def write_shot(self, workspace_id, name=SHOT):
        path = inc.shot_path(workspace_id, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        from PIL import Image
        Image.new('RGB', (40, 30), (200, 30, 30)).save(path, 'JPEG')
        return path

    # ---------------------------------------------------------------- opening

    def test_opening_needs_a_verified_domain_and_refuses_own_addresses(self):
        brand.add(self.workspace, 'domain', 'magazam-kampanya.com')
        brand.add(self.workspace, 'social', '@magazam', 'instagram')
        for text in ('https://magazam.com.tr/x', 'shop.magazam.com.tr', 'magazam-kampanya.com'):
            with self.assertRaises(inc.IncidentError) as raised:
                inc.open_site(self.workspace, text)
            self.assertEqual(str(raised.exception), 'own', text)
        with self.assertRaises(inc.IncidentError) as raised:
            inc.open_social(self.workspace, 'instagram', 'instagram.com/magazam')
        self.assertEqual(str(raised.exception), 'own')
        row = inc.open_site(self.workspace, 'magazam-giris.xyz/login', 'A customer sent it', now=T0)
        self.assertEqual((row.target, row.status, row.evidence_state, row.domain_id), ('magazam-giris.xyz', 'open', 'queued', self.domain.id))
        self.assertEqual(inc.open_site(self.workspace, 'https://magazam-giris.xyz/').id, row.id)  # the same open incident
        self.domain.verified_at = None
        db.session.commit()
        with self.assertRaises(inc.IncidentError) as raised:
            inc.open_site(self.workspace, 'other-fake.xyz')
        self.assertEqual(str(raised.exception), 'no_domain')

    def test_open_incidents_are_limited(self):
        for i in range(inc.OPEN_LIMIT):
            db.session.add(BusinessIncident(workspace_id=self.workspace.id, domain_id=self.domain.id, target=f'fake{i}.xyz'))
        db.session.commit()
        with self.assertRaises(inc.IncidentError) as raised:
            inc.open_site(self.workspace, 'one-more-fake.xyz')
        self.assertEqual(str(raised.exception), 'limit')

    def test_social_incidents_have_the_link_as_evidence(self):
        row = inc.open_social(self.workspace, 'instagram', 'https://instagram.com/magazam_destek', now=T0)
        self.assertEqual((row.kind, row.platform, row.target, row.url), ('social', 'instagram', 'magazam_destek',
                                                                         'https://instagram.com/magazam_destek'))
        self.assertEqual(row.evidence_at, T0)
        subject, body = inc.social_report(row, 'magazam.com.tr', 'Magazam', 'tr')
        self.assertIn('magazam_destek', subject)
        self.assertIn('instagram.com/magazam_destek', body)
        self.assertIn('magazam.com.tr', body)

    # ---------------------------------------------------------------- evidence, steps, follow-up

    def test_evidence_and_the_six_steps(self):
        row = inc.open_site(self.workspace, 'magazam-giris.xyz', now=T0)
        self.assertEqual([key for key, done, _ in inc.steps(row) if done], ['found'])
        self.assertEqual(inc.step_number(row), 2)
        inc.collect_evidence(row, fake_probes(), now=T0)
        facts = inc.evidence_of(row)
        self.assertEqual((facts['live'], facts['brand'], facts['asks'], facts['registered']), (True, True, True, '2026-12-10'))
        self.assertEqual((facts['abuse_registrar'], facts['abuse_host']), ('abuse@registrar.example', 'abuse@hosting.example'))
        self.assertEqual((row.shot, row.listed, row.evidence_state), (SHOT, 'USOM', 'done'))
        self.assertFalse(inc.can_refresh(row, T0 + timedelta(minutes=5)))
        self.assertTrue(inc.can_refresh(row, T0 + timedelta(minutes=11)))
        items = inc.reports(row, 'magazam.com.tr', 'Magazam', 'owner@incident.invalid', 'tr', now=T0)
        self.assertEqual([item['key'] for item in items], ['registrar', 'host', 'google', 'usom'])  # USOM already lists it: last
        self.assertTrue(items[-1]['listed'])
        self.assertIn('magazam-giris[.]xyz', items[0]['body'])
        inc.confirm(row, T0)
        inc.mark_reported(row, T0)
        self.assertEqual(inc.step_number(row), 5)

    def test_a_new_picture_replaces_the_old_one(self):
        row = inc.open_site(self.workspace, 'magazam-giris.xyz', now=T0)
        old = self.write_shot(self.workspace.id, 'cd' * 16)
        row.shot = 'cd' * 16
        db.session.commit()
        inc.collect_evidence(row, fake_probes(), now=T0)
        self.assertEqual(row.shot, SHOT)
        self.assertFalse(old.exists())

    def test_closed_after_seven_days_offline_then_reopened_if_it_returns(self):
        row = inc.open_site(self.workspace, 'magazam-giris.xyz', now=T0)
        inc.collect_evidence(row, fake_probes(), now=T0)
        self.assertEqual(inc.track(row, fake_probes(lists=('USOM', 'Google')), T0 + timedelta(days=1)), ['incident_listed'])
        self.assertEqual(inc.track(row, fake_probes(resolves=False), T0 + timedelta(days=2)), [])
        self.assertEqual(row.gone_since, T0 + timedelta(days=2))
        self.assertEqual(inc.track(row, fake_probes(live=True), T0 + timedelta(days=3)), [])  # back: the count starts again
        self.assertIsNone(row.gone_since)
        inc.track(row, fake_probes(live=False), T0 + timedelta(days=4))
        self.assertEqual(inc.track(row, fake_probes(live=False), T0 + timedelta(days=11)), ['incident_closed'])
        self.assertEqual((row.status, row.watch_until), ('closed', T0 + timedelta(days=41)))
        self.assertIn(row, inc.due(T0 + timedelta(days=12, hours=1)))
        self.assertEqual(inc.track(row, fake_probes(live=True), T0 + timedelta(days=20)), ['incident_returned'])
        self.assertEqual((row.status, row.reopen_count, row.closed_at), ('open', 1, None))
        codes = [e.code for e in BusinessEvent.query.order_by(BusinessEvent.id)]
        self.assertEqual(codes, ['incident_listed', 'incident_closed', 'incident_returned'])
        self.assertEqual(BusinessEvent.query.filter_by(code='incident_returned').first().severity, 'bad')  # an instant alert

    def test_no_conclusion_when_dns_does_not_answer(self):
        row = inc.open_site(self.workspace, 'magazam-giris.xyz', now=T0)
        probes = {**fake_probes(), 'resolve': lambda name: None}
        self.assertEqual(inc.track(row, probes, T0), [])
        self.assertIsNone(row.checked_at)

    def test_only_site_incidents_are_followed_and_watching_ends(self):
        site = inc.open_site(self.workspace, 'magazam-giris.xyz', now=T0)
        inc.open_social(self.workspace, 'tiktok', '@magazam.firsat', now=T0)
        self.assertEqual(inc.due(T0), [site])
        site.status, site.watch_until = 'closed', T0 + timedelta(days=1)
        db.session.commit()
        self.assertEqual(inc.due(T0 + timedelta(days=2)), [])

    # ---------------------------------------------------------------- pages

    def test_owner_flow_through_the_pages(self):
        owner = self.client_for(self.owner)
        with patch('tasks.business_incident_evidence.apply_async') as queued:
            response = owner.post('/isletme/panel/olaylar', data={'kind': 'site', 'value': 'magazam-giris.xyz/login',
                                                                   'note': 'Müşteri gönderdi'})
        self.assertEqual(response.status_code, 302)
        row = BusinessIncident.query.one()
        queued.assert_called_once_with(args=[row.id])
        self.assertTrue(response.headers['Location'].endswith(f'/isletme/panel/olaylar/{row.id}'))
        page = owner.get(f'/isletme/panel/olaylar/{row.id}')
        self.assertEqual(page.headers['Cache-Control'], 'private, no-store')
        self.assertIn(CONTENT['en']['evidence_wait'], page.get_data(as_text=True))
        inc.collect_evidence(row, fake_probes(), now=T0)
        self.write_shot(self.workspace.id)
        html = owner.get(f'/isletme/panel/olaylar/{row.id}').get_data(as_text=True)
        self.assertIn('Magazam Giriş', html)
        self.assertIn(f'/isletme/panel/olaylar/{row.id}/ekran.jpg', html)
        self.assertNotIn('abuse@registrar.example?subject', html)  # reports appear only after the company confirms
        self.assertEqual(owner.post(f'/isletme/panel/olaylar/{row.id}/onayla').status_code, 302)
        html = owner.get(f'/isletme/panel/olaylar/{row.id}').get_data(as_text=True)
        self.assertIn('mailto:abuse%40registrar.example', html)
        self.assertEqual(owner.post(f'/isletme/panel/olaylar/{row.id}/bildirildi').status_code, 302)
        self.assertIsNotNone(db.session.get(BusinessIncident, row.id).reported_at)
        shot = owner.get(f'/isletme/panel/olaylar/{row.id}/ekran.jpg')
        self.assertEqual((shot.status_code, shot.mimetype), (200, 'image/jpeg'))
        self.assertEqual(shot.headers['Cache-Control'], 'private, no-store')
        pdf = owner.get(f'/isletme/panel/olaylar/{row.id}/pdf')
        self.assertEqual(pdf.status_code, 200)
        self.assertTrue(pdf.data.startswith(b'%PDF'))
        listing = owner.get('/isletme/panel/olaylar').get_data(as_text=True)
        self.assertIn('magazam-giris.xyz', listing)
        self.assertEqual(owner.post(f'/isletme/panel/olaylar/{row.id}/yanlis').status_code, 302)
        self.assertEqual(db.session.get(BusinessIncident, row.id).status, 'dismissed')
        self.assertEqual(owner.post(f'/isletme/panel/olaylar/{row.id}/onayla').status_code, 409)
        self.assertEqual(owner.post(f'/isletme/panel/olaylar/{row.id}/sil').status_code, 404)

    def test_a_queue_that_is_down_marks_the_evidence_failed(self):
        owner = self.client_for(self.owner)
        with patch('tasks.business_incident_evidence.apply_async', side_effect=OSError('broker down')):
            owner.post('/isletme/panel/olaylar', data={'kind': 'site', 'value': 'magazam-giris.xyz'})
        row = BusinessIncident.query.one()
        self.assertEqual(row.evidence_state, 'failed')
        page = BeautifulSoup(owner.get(f'/isletme/panel/olaylar/{row.id}').data, 'html.parser').get_text(' ')
        self.assertIn(CONTENT['en']['evidence_failed'], page)

    def test_social_flow(self):
        owner = self.client_for(self.owner)
        owner.post('/isletme/panel/olaylar', data={'kind': 'social', 'platform': 'instagram', 'value': '@magazam_destek'})
        row = BusinessIncident.query.one()
        owner.post(f'/isletme/panel/olaylar/{row.id}/onayla')
        html = owner.get(f'/isletme/panel/olaylar/{row.id}').get_data(as_text=True)
        self.assertIn(CONTENT['en']['social_how'].split(':')[0], BeautifulSoup(html, 'html.parser').get_text(' '))
        self.assertNotIn('ekran.jpg', html)
        self.assertEqual(owner.post(f'/isletme/panel/olaylar/{row.id}/kanit').status_code, 302)  # nothing to fetch for an account
        owner.post(f'/isletme/panel/olaylar/{row.id}/kaldirildi')
        row = db.session.get(BusinessIncident, row.id)
        self.assertEqual((row.status, row.watch_until), ('closed', None))
        pdf = owner.get(f'/isletme/panel/olaylar/{row.id}/pdf?lang=tr')
        self.assertTrue(pdf.data.startswith(b'%PDF'))

    def test_opening_from_the_look_alike_list(self):
        lookalike = BusinessLookalike(domain_id=self.domain.id, name='magazam-odeme.shop', first_seen=T0, last_seen=T0)
        db.session.add(lookalike)
        db.session.commit()
        owner = self.client_for(self.owner)
        self.assertIn(f'/isletme/panel/lookalikes/{lookalike.id}/olay', owner.get('/isletme/panel').get_data(as_text=True))
        with patch('tasks.business_incident_evidence.apply_async'):
            owner.post(f'/isletme/panel/lookalikes/{lookalike.id}/olay')
            owner.post(f'/isletme/panel/lookalikes/{lookalike.id}/olay')
        row = BusinessIncident.query.one()
        self.assertEqual((row.lookalike_id, row.target), (lookalike.id, 'magazam-odeme.shop'))
        inc.mark_reported(row, T0)
        self.assertEqual(db.session.get(BusinessLookalike, lookalike.id).reported_at, T0)

    def test_members_look_others_see_nothing(self):
        row = inc.open_site(self.workspace, 'magazam-giris.xyz', now=T0)
        inc.collect_evidence(row, fake_probes(), now=T0)
        self.write_shot(self.workspace.id)
        member = self.client_for(self.member)
        page = member.get(f'/isletme/panel/olaylar/{row.id}')
        self.assertEqual(page.status_code, 200)
        self.assertNotIn('/onayla', page.get_data(as_text=True))
        self.assertEqual(member.get(f'/isletme/panel/olaylar/{row.id}/ekran.jpg').status_code, 200)
        for action in ('onayla', 'bildirildi', 'yanlis', 'kanit'):
            self.assertEqual(member.post(f'/isletme/panel/olaylar/{row.id}/{action}').status_code, 403, action)
        self.assertEqual(member.post('/isletme/panel/olaylar', data={'kind': 'site', 'value': 'x-fake.xyz'}).status_code, 403)
        stranger = self.client_for(self.stranger)
        for url in (f'/isletme/panel/olaylar/{row.id}', f'/isletme/panel/olaylar/{row.id}/ekran.jpg',
                    f'/isletme/panel/olaylar/{row.id}/pdf'):
            self.assertEqual(stranger.get(url).status_code, 404, url)
        self.assertEqual(stranger.post(f'/isletme/panel/olaylar/{row.id}/yanlis').status_code, 404)
        self.assertNotIn('magazam-giris.xyz', stranger.get('/isletme/panel/olaylar').get_data(as_text=True))

    def test_pdf_in_both_languages_and_without_evidence(self):
        from services.business_incident_report import generate
        row = inc.open_site(self.workspace, 'magazam-giris.xyz', now=T0)
        self.assertTrue(generate(row, 'Magazam', 'tr', now=T0).getvalue().startswith(b'%PDF'))
        inc.collect_evidence(row, fake_probes(), now=T0)
        self.write_shot(self.workspace.id)
        inc.confirm(row, T0)
        for lang in ('tr', 'en', 'ar'):
            self.assertTrue(generate(row, 'Magazam', lang, now=T0).getvalue().startswith(b'%PDF'), lang)

    def test_account_deletion_removes_incidents_and_pictures(self):
        from services.account_deletion import _delete_business_data
        row = inc.open_site(self.workspace, 'magazam-giris.xyz', now=T0)
        path = self.write_shot(self.workspace.id)
        row.shot = SHOT
        db.session.commit()
        _delete_business_data(self.owner.id, self.owner.email)
        db.session.commit()
        self.assertEqual(BusinessIncident.query.count(), 0)
        self.assertFalse(path.exists())

    def test_the_worker_tasks(self):
        import tasks
        row = inc.open_site(self.workspace, 'magazam-giris.xyz', now=T0)
        with patch('services.business_incident._probes', return_value=fake_probes()):
            tasks.business_incident_evidence.run(row.id)
            db.session.expire_all()
            self.assertEqual(db.session.get(BusinessIncident, row.id).evidence_state, 'done')
            result = tasks.business_incident_due.run()
        self.assertEqual(result, {'followed': 0})  # checked when the evidence was read: not due again for a day
        self.assertEqual(tasks.business_incident_evidence.run(999999), {'found': False})


if __name__ == '__main__':
    unittest.main()
