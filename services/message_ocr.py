"""Read the text of a message screenshot on our own server (Tesseract), for the message check.

The image is checked (a single PNG, JPEG or WebP frame, at most 8 MB and 20 million pixels), turned grey,
inverted when it is a dark-mode screenshot and enlarged when small, then read by Tesseract
in Turkish, English and Arabic, twice: once with one black/white threshold for the whole picture and once
with a threshold for each area (Sauvola). A whole-screen dark screenshot (a message bubble inside a large black
frame) loses the bubble's text with the first and keeps it with the second; the reading with more words wins.
Fewer than a few letters is "no text": the check never judges a message it could not read. It is handled in a temporary folder that is deleted at once;
it is never kept, logged or sent anywhere else.

Tesseract runs with hard limits (memory, CPU time, one thread) and at most two readings at
once per server process; a third is told to try again instead of queueing up.
"""
import io
import re
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path

MAX_BYTES = 8 * 1024 * 1024
MAX_PIXELS = 20_000_000
FORMATS = {'PNG', 'JPEG', 'WEBP'}
LANGUAGES = 'tur+eng+ara'
TIMEOUT = 25
MEMORY = 768 * 1024 * 1024  # bytes of address space Tesseract may use
CPU_SECONDS = 30
_SLOTS = threading.BoundedSemaphore(2)
WAIT = 5  # seconds to wait for a free slot
# Tesseract's thresholding_method: 0 = one threshold for the whole image (Otsu), 2 = one per area (Sauvola).
METHODS = ('0', '2')
MIN_LETTERS = 8  # letters in words of two or more: less is the screen around a message, not a message
_WORD = re.compile(r'[^\W\d_]{2,}')
_MARKS = re.compile('[\u200e\u200f\u202a-\u202e\u2066-\u2069]')
# A link the screenshot wrapped onto the next line: "https://bank-" ... "verify.example.com/x".
_CUT_LINK = re.compile(r'((?:https?://|www\.)[^\s]*[-./])$', re.I)
_REST = re.compile(r'^[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+(?:/[^\s]*)?$', re.I)
# "www.site." then "com/x": only a common ending, so "Visit www.site." and a new sentence are left apart
_REST_AFTER_DOT = re.compile(r'^(?:com|net|org|info|biz|tr|io|co|app|xyz|online|site|shop|top|me)(?:[./][^\s]*)?$')


class OCRError(Exception):
    """A readable reason: bad_image, too_large, busy, unavailable or no_text."""


def available():
    return shutil.which('tesseract') is not None


def _prepare(data):
    from PIL import Image, ImageOps, ImageStat
    if len(data) > MAX_BYTES:
        raise OCRError('too_large')
    try:
        with Image.open(io.BytesIO(data)) as probe:
            if probe.format not in FORMATS or getattr(probe, 'n_frames', 1) != 1:
                raise OCRError('bad_image')  # animated images are not screenshots
            if probe.width * probe.height > MAX_PIXELS:
                raise OCRError('too_large')
            probe.verify()
        image = Image.open(io.BytesIO(data))
        image = ImageOps.exif_transpose(image).convert('L')
    except OCRError:
        raise
    except Exception:
        raise OCRError('bad_image') from None
    if ImageStat.Stat(image).mean[0] < 110:  # dark mode: light text on a dark background
        image = ImageOps.invert(image)
    if image.width < 1100:  # small screenshots read much better enlarged
        scale = min(3, 1100 / max(image.width, 1), (MAX_PIXELS / max(image.width * image.height, 1)) ** 0.5)
        image = image.resize((int(image.width * scale), int(image.height * scale)))
    return ImageOps.autocontrast(image)


def _command(path, method='0'):
    """Tesseract under hard limits. prlimit (util-linux) sets them in the child, which is safe in a threaded
    server, unlike a Python preexec_fn."""
    command = ['tesseract', str(path), 'stdout', '-l', LANGUAGES, '--psm', '6', '-c', f'thresholding_method={method}']
    limiter = shutil.which('prlimit')
    if limiter:
        command = [limiter, f'--as={MEMORY}', f'--cpu={CPU_SECONDS}', '--core=0', '--'] + command
    return command


def _tesseract(path, method='0'):
    import os
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'OMP_THREAD_LIMIT': '1', 'LANG': 'C.UTF-8'}
    try:
        done = subprocess.run(_command(path, method), capture_output=True, timeout=TIMEOUT, check=False, env=env,
                              stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        raise OCRError('unavailable') from None
    if done.returncode != 0:
        raise OCRError('unavailable')
    return done.stdout.decode('utf-8', 'replace')


def letters(text):
    """How much real writing a reading holds: the letters in its words of two letters or more."""
    return sum(len(word) for word in _WORD.findall(text or ''))


def _clean(text):
    lines = [' '.join(_MARKS.sub('', line).split()) for line in (text or '').splitlines()]
    return [line for line in lines if line]


def join_cut_links(lines):
    """Put a link back together when the screenshot wrapped it: "https://bank-" at the end of a word on one line and
    "verify.example.com" on the next become "https://bank-verify.example.com", so the link itself gets checked."""
    lines = [line.split(' ') for line in lines]
    for row, words in enumerate(lines[:-1]):
        for col, word in enumerate(words):
            cut = _CUT_LINK.search(word)
            if not cut:
                continue
            following = lines[row + 1]
            for other, rest in enumerate(following):
                if _REST.match(rest) or (word.endswith('.') and _REST_AFTER_DOT.match(rest)):
                    words[col] = word + rest
                    del following[other]
                    break
    return [' '.join(words) for words in lines if words]


def read_text(data, run=None):
    """The text in a screenshot. `run(path, method)` replaces the Tesseract call in tests."""
    image = _prepare(data)
    if run is None and not available():
        raise OCRError('unavailable')
    if not _SLOTS.acquire(timeout=WAIT):
        raise OCRError('busy')
    try:
        with tempfile.TemporaryDirectory(prefix='msg-ocr-') as folder:
            path = Path(folder) / 'message.png'
            image.save(path)
            readings = [_clean((run or _tesseract)(path, method)) for method in METHODS]
    finally:
        _SLOTS.release()
    best = max(readings, key=lambda lines: letters('\n'.join(lines)))  # the first one on a tie
    text = '\n'.join(join_cut_links(best)).strip()
    if letters(text) < MIN_LETTERS:
        raise OCRError('no_text')
    return text[:6000]
