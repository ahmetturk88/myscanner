"""Page previews: captured by the worker, served only to the scan owner.

The worker asks the url.vet browser (already behind the provider egress
gateway) for a PNG, re-encodes it as a bounded JPEG and stores it next to
the reports. The viewer's browser only ever loads it from MyScanner, so no
third party learns which URL was scanned or who looked at it.
"""
import io
import json
import logging
import os
import time
from pathlib import Path

import requests

logger = logging.getLogger(__name__)

PNG_SIGNATURE = b'\x89PNG\r\n\x1a\n'
MAX_DOWNLOAD_BYTES = 8 * 1024 * 1024
MAX_SOURCE_PIXELS = 1920 * 4320
PREVIEW_WIDTH = 1366
PREVIEW_MAX_HEIGHT = 2048
CAPTURE_TIMEOUT = (5, 45)
RETENTION_DAYS = 30


def screenshot_dir():
    configured = os.environ.get('SCREENSHOT_DIR')
    return Path(configured) if configured else Path(__file__).resolve().parents[1] / 'reports' / 'screenshots'


def screenshot_path(scan_id):
    return screenshot_dir() / f'{int(scan_id)}.jpg'


def _download(url, base_url):
    with requests.get(f'{base_url.rstrip("/")}/api/v1/screenshot', params={'url': url},
                      timeout=CAPTURE_TIMEOUT, stream=True, allow_redirects=False) as response:
        if response.status_code != 200:
            logger.warning('Screenshot provider returned HTTP %s', response.status_code)
            return None
        content = bytearray()
        for chunk in response.iter_content(64 * 1024):
            content.extend(chunk)
            if len(content) > MAX_DOWNLOAD_BYTES:
                return None
    return bytes(content)


def rendered_text(url, base_url=None):
    """The visible text the preview browser saw on url (title first), or None. Never raises."""
    base_url = base_url or os.environ.get('URLVET_URL')
    if not base_url:
        return None
    try:
        with requests.get(f'{base_url.rstrip("/")}/api/v1/rendered-text', params={'url': url},
                          timeout=CAPTURE_TIMEOUT, allow_redirects=False, stream=True) as response:
            if response.status_code != 200:
                return None
            content = bytearray()
            deadline = time.monotonic() + CAPTURE_TIMEOUT[1]
            for chunk in response.iter_content(8192):
                if time.monotonic() > deadline or len(content) + len(chunk) > 64 * 1024:
                    return None
                content.extend(chunk)
            payload = json.loads(content)
            text = payload.get('text') if isinstance(payload, dict) else None
        return text if isinstance(text, str) else None
    except (requests.RequestException, ValueError, AttributeError):
        return None


def add_rendered_text(url, deep, base_url=None, rendered=False):
    """Add the text the preview browser saw. rendered=True right after a screenshot, when that text
    is already saved and costs one local read: then every page gets it (hbhdyw.com showed 417
    characters of menu without scripts, and its "GK Slots" games only with them). Otherwise only a
    page that was empty without scripts asks the browser to render it."""
    page = deep.get('page_content') if isinstance(deep, dict) else None
    if not isinstance(page, dict) or (not rendered and (page.get('visible_text_length') or 0) >= 80):
        return
    from services.url_analyzer import apply_rendered_text
    behavior = deep.get('behavior') if isinstance(deep.get('behavior'), dict) else {}
    final = behavior.get('final_url') if isinstance(behavior.get('final_url'), str) else url
    apply_rendered_text(page, final, rendered_text(url, base_url), start_url=url)


def _to_jpeg(png):
    from PIL import Image
    if not png.startswith(PNG_SIGNATURE):
        return None
    with Image.open(io.BytesIO(png)) as image:
        if image.format != 'PNG' or image.width * image.height > MAX_SOURCE_PIXELS:
            return None
        image = image.convert('RGB')
        image.thumbnail((PREVIEW_WIDTH, PREVIEW_MAX_HEIGHT))
        output = io.BytesIO()
        image.save(output, 'JPEG', quality=80, optimize=True)
    return output.getvalue()


def capture_screenshot(url, scan_id, base_url=None, target=None):
    """Store a preview for scan_id (or at target). Never raises: a missing preview is not a finding."""
    base_url = base_url or os.environ.get('URLVET_URL')
    if not base_url:
        return False
    try:
        png = _download(url, base_url)
        jpeg = _to_jpeg(png) if png else None
        if not jpeg:
            if png:
                logger.warning('Screenshot rejected: not a bounded PNG; scan_id=%s', scan_id)
            return False
        target = target or screenshot_path(scan_id)
        target.parent.mkdir(parents=True, exist_ok=True)
        partial = target.with_suffix('.partial')
        partial.write_bytes(jpeg)
        os.replace(partial, target)
        return True
    except Exception as error:
        logger.warning('Screenshot unavailable; scan_id=%s; error=%s', scan_id, type(error).__name__)
        return False


def prune_screenshots(days=RETENTION_DAYS):
    directory = screenshot_dir()
    if not directory.is_dir():
        return 0
    cutoff, removed = time.time() - days * 86400, 0
    for path in directory.glob('*.jpg'):
        try:
            if path.stat().st_mtime < cutoff:
                path.unlink()
                removed += 1
        except OSError:
            continue
    return removed


def remove_screenshot(scan_id):
    screenshot_path(scan_id).unlink(missing_ok=True)


# Website checks keep their preview under the owner's number and a random name: only the owner is served it.
_SITE_NAME = __import__('re').compile(r'^[0-9a-f]{32}$')


def site_screenshot_path(user_id, name):
    if not _SITE_NAME.match(str(name)):
        return None
    return screenshot_dir() / f'site-{int(user_id)}-{name}.jpg'


def capture_site_screenshot(url, user_id, base_url=None, seen=None):
    """A preview of a checked website, or None. Never raises. An adult page's preview is deleted at once.
    seen (a dict) receives the text the browser drew, as seen['text'], for the site check to judge again."""
    import secrets
    if '://' not in str(url):
        url = f'https://{url}/'
    name = secrets.token_hex(16)
    target = site_screenshot_path(user_id, name)
    if not capture_screenshot(url, f'site:{int(user_id)}', base_url=base_url, target=target):
        return None
    from services.scam_content import adult_content
    try:
        text = rendered_text(url, base_url)
        if isinstance(seen, dict) and isinstance(text, str):
            seen['text'] = text
        if text and adult_content(text):
            target.unlink(missing_ok=True)
            return None
    except Exception:
        pass
    return name


def remove_site_screenshots(user_id, before=None):
    """One person's website previews (all, or those taken before a datetime): history cleared or account deleted."""
    directory = screenshot_dir()
    if not directory.is_dir():
        return
    if before is not None and before.tzinfo is None:  # stored times are naive UTC
        from datetime import timezone
        before = before.replace(tzinfo=timezone.utc)
    cutoff = before.timestamp() if before is not None else None
    for path in directory.glob(f'site-{int(user_id)}-*.jpg'):
        try:
            if cutoff is None or path.stat().st_mtime < cutoff:
                path.unlink(missing_ok=True)
        except OSError:
            continue
