"""QR codes in a picture, read on our server with zxing-cpp (the phone's own reader failed on some images).

The picture is read in memory and dropped: it is never written to disk, kept or sent anywhere. Only the text inside
the codes comes back.
"""
import io

MAX_BYTES = 8 * 1024 * 1024
MAX_PIXELS = 40_000_000
MAX_CODES = 5


class QRImageError(Exception):
    """too_large or bad_image."""


def codes_in(data):
    """[text of each QR code in the image], [] when there is none."""
    if not data:
        raise QRImageError('bad_image')
    if len(data) > MAX_BYTES:
        raise QRImageError('too_large')
    try:
        from PIL import Image, ImageOps
        import zxingcpp
        with Image.open(io.BytesIO(data)) as probe:
            if probe.width * probe.height > MAX_PIXELS:
                raise QRImageError('too_large')
            probe.seek(0)
            image = ImageOps.exif_transpose(probe).convert('RGB')
    except QRImageError:
        raise
    except Exception:
        raise QRImageError('bad_image') from None
    found = []
    for attempt in (image, ImageOps.grayscale(image)):
        try:
            codes = zxingcpp.read_barcodes(attempt, formats=zxingcpp.BarcodeFormat.QRCode)
        except Exception:
            codes = []
        for code in codes:
            text = (code.text or '').strip()[:2000]
            if text and text not in found:
                found.append(text)
        if found:
            break
    return found[:MAX_CODES]
