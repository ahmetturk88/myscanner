"""QR codes read from a picture on our server (the app's own reader failed on many photos)."""
from session_login import login_id
import io
import unittest

import test_task_ownership  # noqa: F401  (sets up the test database)
from extensions import db
from models import User


def qr_picture(text):
    import zxingcpp
    from PIL import Image
    code = zxingcpp.create_barcode(text, zxingcpp.BarcodeFormat.QRCode)
    img = zxingcpp.write_barcode_to_image(code, scale=8)
    height, width = img.shape[:2]
    qr = Image.frombuffer('L', (width, height), bytes(memoryview(img)), 'raw', 'L', 0, 1)
    photo = Image.new('RGB', (900, 1200), 'white')
    photo.paste(qr.resize((300, 300)), (300, 450))
    out = io.BytesIO()
    photo.save(out, 'JPEG', quality=80)
    return out.getvalue()


class QRImageTests(unittest.TestCase):
    def test_codes_are_read_and_a_picture_without_one_says_so(self):
        from services.qr_image import QRImageError, codes_in
        self.assertEqual(codes_in(qr_picture('https://cepteqr.com/hallmenu')), ['https://cepteqr.com/hallmenu'])
        blank = io.BytesIO()
        from PIL import Image
        Image.new('RGB', (400, 400), 'gray').save(blank, 'PNG')
        self.assertEqual(codes_in(blank.getvalue()), [])
        with self.assertRaises(QRImageError):
            codes_in(b'not a picture')

    def test_endpoint(self):
        app = test_task_ownership._import_production_app()[1].app
        with app.app_context():
            db.create_all()
            User.query.filter_by(email='q@qr.invalid').delete()
            from models import AuthRateLimit
            AuthRateLimit.query.delete()
            db.session.commit()
            user = User(username='qruser', email='q@qr.invalid', password_hash='unused', is_verified=True)
            db.session.add(user)
            db.session.commit()
            client = app.test_client()
            with client.session_transaction() as session:
                session['_user_id'] = login_id(user.id)
                session['_fresh'] = True
            from flask import g
            g.pop('csrf_token', None)
            page = client.get('/message-check').get_data(as_text=True)
            token = page.split('name="csrf-token" content="')[1].split('"')[0]
            found = client.post('/api/qr-image', data={'image': (io.BytesIO(qr_picture('https://example.com/a')), 'code.jpg')},
                                headers={'X-CSRFToken': token}, content_type='multipart/form-data').get_json()
            self.assertEqual(found, {'codes': ['https://example.com/a'], 'found': True})
            bad = client.post('/api/qr-image', data={'image': (io.BytesIO(b'nope'), 'x.jpg')}, headers={'X-CSRFToken': token},
                              content_type='multipart/form-data')
            self.assertEqual(bad.status_code, 400)
            db.session.remove()


if __name__ == '__main__':
    unittest.main()
