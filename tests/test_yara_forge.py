"""YARA Forge rules in shadow mode: only licensed repositories, compiled before use, matches recorded and nothing changed."""
from session_login import login_id
import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import test_task_ownership  # noqa: F401  (sets up the test database)
from extensions import db
from models import User
from services import yara_forge

MARKER = b'MYSCANNER-YARA-TEST-' + b'q7Zx' * 4


def section(name, licence, rules):
    body = '\n'.join(f'rule {name}_{n} {{\n  meta:\n    description = "test rule"\n    author = "tester"\n    score = {60 + n}\n'
                     f'  strings:\n    $a = "{MARKER.decode()}"\n  condition:\n    $a\n}}' for n in range(rules))
    return (f'/*\n * YARA Rule Set\n * Repository Name: {name}\n * Repository: https://github.com/example/{name}\n'
            f' * Retrieval Date: 2026-12-01\n * Number of Rules: {rules}\n * LICENSE\n *\n * {licence}\n */\n{body}\n')


PACKAGE = ('/*\n * YARA-Forge YARA Rule Package\n */\nimport "pe"\nimport "math"\n\n'
           + section('Good', 'MIT License\n *\n * Copyright (c) 2024 Someone', 3)
           + section('Drl', 'Detection Rule License (DRL) 1.1\n * Permission is hereby granted', 2)
           + section('Bsd', 'Redistribution and use in source and binary forms, with or without\n * modification, are permitted', 1)
           + section('Closed', 'NO LICENSE SET', 4)
           + section('Noncom', 'Creative Commons Attribution-NonCommercial 4.0 International', 2)
           + section('Gpl', 'GNU GENERAL PUBLIC LICENSE Version 2. This program is distributed... proprietary programs', 1))


def package_zip(text=PACKAGE):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w') as archive:
        archive.writestr('packages/core/yara-rules-core.yar', text)
    return stream.getvalue()


class FakeResponse:
    def __init__(self, data, status=200):
        self.data, self.status_code = data, status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def iter_content(self, size):
        for at in range(0, len(self.data), size):
            yield self.data[at:at + size]


class FakeSession:
    def __init__(self, data, status=200):
        self.response = FakeResponse(data, status)

    def get(self, url, **kw):
        assert url == yara_forge.PACKAGE_URL
        return self.response


class Workspace(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {'YARA_FORGE_PATH': str(Path(self.folder.name) / 'rules.yar')})
        self.env.start()
        yara_forge._loaded.update(mtime=None, rules=None)

    def tearDown(self):
        self.env.stop()
        self.folder.cleanup()
        yara_forge._loaded.update(mtime=None, rules=None)


class SelectTests(Workspace):
    def test_only_licensed_repositories_are_kept(self):
        source, used, skipped = yara_forge.select(PACKAGE)
        self.assertEqual([(r['repo'], r['licence'], r['rules']) for r in used],
                         [('Good', 'MIT', 3), ('Drl', 'DRL-1.1', 2), ('Bsd', 'BSD', 1), ('Gpl', 'GPL', 1)])
        self.assertEqual([r['repo'] for r in skipped], ['Closed', 'Noncom'])
        self.assertIn('import "pe"', source)
        self.assertNotIn('Closed_0', source)
        self.assertNotIn('Noncom_0', source)

    def test_licence_names(self):
        self.assertEqual(yara_forge.licence('MIT License\nPermission is hereby granted'), 'MIT')
        self.assertIsNone(yara_forge.licence('All rights reserved'))
        self.assertIsNone(yara_forge.licence('Elastic License 2.0'))


class RefreshTests(Workspace):
    def test_refresh_writes_a_compiled_copy_and_scans(self):
        with patch.object(yara_forge, 'MIN_RULES', 5):
            self.assertEqual(yara_forge.refresh(FakeSession(package_zip())), {'rules': 7, 'repositories': 4, 'skipped': 2})
        info = json.loads(yara_forge.info_path().read_text())
        self.assertEqual(info['rules'], 7)
        self.assertTrue(yara_forge.fresh())
        found = yara_forge.scan(b'header ' + MARKER + b' trailer')
        self.assertEqual(len(found), 7)
        self.assertEqual(found[0]['score'], 62)
        self.assertEqual(yara_forge.scan(b'nothing here'), [])

    def test_a_bad_package_keeps_the_old_copy(self):
        with patch.object(yara_forge, 'MIN_RULES', 5):
            yara_forge.refresh(FakeSession(package_zip()))
            before = yara_forge.source_path().read_text()
            broken = PACKAGE.replace('condition:\n    $a\n}', 'condition:\n    $missing\n}', 1)
            with self.assertRaises(yara_forge.RulesError):
                yara_forge.refresh(FakeSession(package_zip(broken)))
            with self.assertRaises(yara_forge.RulesError):
                yara_forge.refresh(FakeSession(b'not a zip'))
            with self.assertRaises(yara_forge.RulesError):
                yara_forge.refresh(FakeSession(b'', status=404))
        with self.assertRaises(yara_forge.RulesError):
            yara_forge.refresh(FakeSession(package_zip()))  # 7 rules is below the real minimum
        self.assertEqual(yara_forge.source_path().read_text(), before)

    def test_no_rules_means_no_scan(self):
        self.assertIsNone(yara_forge.scan(MARKER))


class StoredTests(Workspace):
    @classmethod
    def setUpClass(cls):
        cls.app = test_task_ownership._import_production_app()[1].app
        with cls.app.app_context():
            db.create_all()

    def setUp(self):
        super().setUp()
        from models import YaraHit
        self.context = self.app.app_context()
        self.context.push()
        YaraHit.query.delete()
        User.query.filter(User.email.like('%@yara.invalid')).delete(synchronize_session=False)
        db.session.commit()
        with patch.object(yara_forge, 'MIN_RULES', 5):
            yara_forge.refresh(FakeSession(package_zip()))

    def tearDown(self):
        db.session.remove()
        self.context.pop()
        super().tearDown()

    def test_a_match_is_recorded_and_the_report_is_unchanged(self):
        from models import YaraHit
        report = {'verdict': 'not_found', 'file_type': {'actual_type': 'pe'}}
        before = json.dumps(report, sort_keys=True)
        self.assertEqual(yara_forge.observe(b'x' + MARKER, report), 7)
        self.assertEqual(json.dumps(report, sort_keys=True), before)
        row = YaraHit.query.one()
        self.assertEqual((row.file_type, row.scanner_verdict, row.top_score), ('pe', 'not_found', 62))
        self.assertEqual(len(json.loads(row.rules)), 7)
        self.assertIsNone(yara_forge.observe(b'clean file', report))
        self.assertIsNone(yara_forge.observe(b'x' + MARKER, 'not a report'))  # never raises
        self.assertEqual(YaraHit.query.count(), 1)

    def test_admin_page_and_pruning(self):
        from datetime import datetime, timedelta, timezone
        from models import YaraHit
        yara_forge.observe(b'x' + MARKER, {'verdict': 'not_found', 'file_type': {'actual_type': 'pe'}})
        user = User(username='yarauser', email='u@yara.invalid', password_hash='unused', is_verified=True)
        db.session.add(user)
        db.session.commit()
        client = self.app.test_client()
        with client.session_transaction() as session:
            session['_user_id'] = login_id(user.id)
            session['_fresh'] = True
        self.assertEqual(client.get('/admin/yara').status_code, 404)
        user.is_admin = True
        db.session.commit()
        from flask import g
        g.pop('_login_user', None)
        page = client.get('/admin/yara').get_data(as_text=True)
        self.assertIn('Files they matched: <b>1</b>', page)
        self.assertIn('Good_2', page)
        self.assertIn('DRL-1.1', page)
        self.assertIn('Closed', page)
        YaraHit.query.update({'created_at': datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=91)})
        db.session.commit()
        self.assertEqual(yara_forge.prune(), 1)


if __name__ == '__main__':
    unittest.main()
