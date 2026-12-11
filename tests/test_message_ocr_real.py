"""The real Tesseract reads made-up message screenshots (tests/fixtures/ocr, made by a browser; example.invalid
never resolves). dark-frame-ar is a whole phone screen in a dark photo viewer: a message bubble in the middle
of a large black frame. Read with one threshold for the whole picture, its text vanished and the check called
a scam "no signs found"; it must come out whole, with the link the screenshot wrapped put back together."""
import shutil
import subprocess
import unittest
from pathlib import Path

from services import message_ocr as ocr

FIXTURES = Path(__file__).parent / 'fixtures' / 'ocr'


def _languages():
    if not shutil.which('tesseract'):
        return set()
    done = subprocess.run(['tesseract', '--list-langs'], capture_output=True, text=True, check=False)
    return set((done.stdout + done.stderr).split())


@unittest.skipUnless({'ara', 'tur', 'eng'} <= _languages(), 'Tesseract with Arabic, Turkish and English is not installed')
class RealOcrTests(unittest.TestCase):
    CASES = {
        'dark-frame-ar.png': ('https://bank-verify.example.invalid', 'حسابك', 'التفعيل'),
        'light-ar.png': ('https://bank-verify.example.invalid', 'حسابك', 'التفعيل'),
        'dark-tr.png': ('https://kargo-takip.example.invalid/onay', 'Kargonuz', 'ücret'),
        'light-en.png': ('https://secure-login.example.invalid', 'account', 'locked'),
    }

    def test_each_screenshot_is_read_whole(self):
        for name, expected in self.CASES.items():
            with self.subTest(name):
                text = ocr.read_text((FIXTURES / name).read_bytes())
                for part in expected:
                    self.assertIn(part, text)

    def test_the_dark_frame_is_why_both_thresholds_are_tried(self):
        import tempfile
        image = ocr._prepare((FIXTURES / 'dark-frame-ar.png').read_bytes())
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'shot.png'
            image.save(path)
            whole, by_area = (ocr.letters(ocr._tesseract(path, method)) for method in ocr.METHODS)
        self.assertLess(whole, ocr.MIN_LETTERS)  # one threshold for the whole picture: the bubble is lost
        self.assertGreater(by_area, 60)


if __name__ == '__main__':
    unittest.main()
