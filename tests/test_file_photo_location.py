"""A photo's location is never kept, only that it is there (file-evidence-v7)."""
import io
import json
import subprocess
from unittest.mock import patch

from PIL import Image
from PIL.TiffImagePlugin import IFDRational as R

from services.file_deep_analyzer import PATTERN_SCOPE, FileDeepAnalyzer
from services.file_report_view import plain_file_report


def photo(location=True, width=400):
    exif = Image.Exif()
    exif[0x010F] = 'ExampleCam'
    exif[0x9A01] = b'\x00'  # a maker's own numbered field
    exif[0xA431] = 'SN-EXAMPLE-1'  # body serial number
    if location:  # a made-up place
        exif[0x8825] = {0: b'\x02\x02\x00\x00', 1: 'N', 2: (R(1, 1), R(2, 1), R(3, 1)), 3: 'E', 4: (R(4, 1), R(5, 1), R(6, 1))}
    out = io.BytesIO()
    Image.new('RGB', (width, 300), (90, 90, 90)).save(out, 'JPEG', exif=exif)
    return out.getvalue()


def test_a_phone_photo_with_a_location_is_checked_and_the_place_is_not_kept():
    result = FileDeepAnalyzer().comprehensive_analysis(photo(width=6000), 'IMG_0001.jpg')
    text = json.dumps(result)  # the task queue stores it as JSON; bytes used to crash the check
    meta = result['metadata']
    assert meta['has_location'] is True and 'gps_data' not in meta
    assert meta['exif_data'] == {'Make': 'ExampleCam'}
    assert 'SN-EXAMPLE' not in text and 'GPS' not in text
    assert not any('steganography' in s for s in meta['suspicious'])  # phones take photos over 5000 px


def test_a_photo_without_a_location_says_so():
    assert FileDeepAnalyzer().comprehensive_analysis(photo(location=False), 'IMG_0002.jpg')['metadata']['has_location'] is False


def test_exiftool_keeps_no_location_serial_or_server_path():
    output = json.dumps([{'SourceFile': '/tmp/tmpabc.jpg', 'Directory': '/tmp', 'FileName': 'tmpabc.jpg', 'Make': 'ExampleCam',
                          'GPSLatitude': '1 deg 2\' 3.00" N', 'GPSPosition': '1, 4', 'SerialNumber': 'SN-EXAMPLE-1', 'City': 'Example'}])
    done = subprocess.CompletedProcess([], 0, stdout=output, stderr='')
    with patch('services.file_deep_analyzer.subprocess.run', return_value=done):
        result = FileDeepAnalyzer(use_exiftool=True).extract_metadata_via_exiftool(b'fixture', 'IMG.jpg')
    assert result['data'] == {'Make': 'ExampleCam'} and result['has_location'] is True


def test_the_summary_tells_the_user_to_remove_the_location_before_sharing():
    base = {'verdict': 'not_found', 'filename': 'IMG_0001.jpg', 'file_type': {'actual_type': 'jpg'}}
    plain = plain_file_report({**base, 'metadata': {'is_image': True, 'has_location': True}})
    assert any(r['title'] == 'The photo shows where it was taken' for r in plain['reasons'])
    assert plain['actions'][0].startswith('Before you share this photo, remove its location')
    assert {'name': 'Location in the photo', 'state': 'info', 'result': 'Included'} in plain['checks']
    none = plain_file_report({**base, 'metadata': {'is_image': True, 'has_location': False}})
    assert {'name': 'Location in the photo', 'state': 'ok', 'result': 'None'} in none['checks']
    assert not any('location' in a for a in none['actions'])


def test_saved_reports_lose_a_location_kept_before_this_fix():
    import importlib.util
    spec = importlib.util.spec_from_file_location('scrub', 'migrations/versions/c5e1a7d3b9f2_scrub_photo_locations.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    report = {'metadata': {'gps_data': {'GPSLatitude': "(1.0, 2.0, 3.0)"}, 'exif_data': {'Make': 'ExampleCam', 'BodySerialNumber': 'SN-1'}},
              'exiftool_data': {'data': {'SourceFile': '/tmp/x.jpg', 'GPSPosition': '1, 4', 'Make': 'ExampleCam'}}}
    assert module.scrub(report) is True
    assert report == {'metadata': {'exif_data': {'Make': 'ExampleCam'}, 'has_location': True},
                      'exiftool_data': {'data': {'Make': 'ExampleCam'}}}
    assert module.scrub(report) is False


def test_a_photo_keeps_only_plain_camera_fields():
    output = json.dumps([{'Make': 'ExampleCam', 'Model': 'X1', 'BlueTRC': '(Binary data 32 bytes)', 'XiaomiSettings': '{}', 'GPSPosition': '1, 4'}])
    done = subprocess.CompletedProcess([], 0, stdout=output, stderr='')
    with patch('services.file_deep_analyzer.subprocess.run', return_value=done):
        result = FileDeepAnalyzer(use_exiftool=True).comprehensive_analysis(photo(), 'IMG_0003.jpg')
    assert result['exiftool_data']['data'] == {'Make': 'ExampleCam', 'Model': 'X1'}
    assert result['metadata']['has_location'] is True


def test_a_photo_gets_photo_advice_and_no_link_row():
    plain = plain_file_report({'verdict': 'not_found', 'filename': 'IMG_0004.jpg', 'file_type': {'actual_type': 'jpg', 'is_image': True},
                               'metadata': {'is_image': True, 'has_location': False, 'ioc_scope': PATTERN_SCOPE}})
    assert not any('macros' in a for a in plain['actions'])
    assert any('A normal photo can’t run programs' in a for a in plain['actions'])
    assert not any(c['name'] == 'Links inside' for c in plain['checks'])
    document = plain_file_report({'verdict': 'not_found', 'filename': 'blob.bin', 'file_type': {'actual_type': 'unknown'},
                                  'metadata': {'ioc_scope': PATTERN_SCOPE}})
    assert {'name': 'Links inside', 'state': 'na', 'result': 'Not checked'} in document['checks']


def test_a_local_detection_is_not_called_missing_reputation():
    from services.file_threat_intel import FileThreatIntel
    scanner = FileThreatIntel.__new__(FileThreatIntel)
    scanner.mb_client = None
    local = {'security_score': 0, 'verdict': 'malicious', 'eicar': True,
             'recommendations': ['This is the EICAR antivirus test file. It is harmless by design.']}
    result = scanner._merge_results(local, {'status': 'not_found', 'is_malicious': False}, 'eicar.txt', b'x')
    assert result['eicar'] is True
    assert result['recommendations'][0].startswith('This is the EICAR')
    assert not any('unavailable' in r for r in result['recommendations'])


def test_a_small_file_size_is_shown_in_the_readers_language():
    from services.report_i18n import translate_plain
    plain = {'headline': 'x', 'url': {'prefix': '', 'host': 'eicar.txt', 'rest': ' · 68 bytes'}}
    assert translate_plain(plain, 'ar')['url']['rest'] == ' · 68 بايت'
    assert translate_plain(plain, 'tr')['url']['rest'] == ' · 68 bayt'
    assert plain['url']['rest'] == ' · 68 bytes'
