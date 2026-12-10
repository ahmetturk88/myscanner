"""Windows shortcuts (.lnk) and scripts (.ps1 .bat .vbs .js .hta ...): what they would do if opened.

Read-only: nothing is executed. A shortcut is parsed from its binary layout (MS-SHLLINK);
a script is read as text. Encoded PowerShell commands (-EncodedCommand) are decoded once and
read the same way. Results use the format inspector shape (services.format_inspectors), and
every title and detail is a fixed template so the report can translate it.
"""
import base64
import binascii
import re
import struct
from urllib.parse import urlparse

POLICY = 'script-inspection-v1'
MAX_SCRIPT = 2 * 1024 * 1024
MAX_SHORTCUT = 1024 * 1024
MAX_STRING = 4096
MAX_LIST = 8

LNK_HEADER = b'L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F'
SCRIPT_EXTENSIONS = {'ps1', 'psm1', 'bat', 'cmd', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh', 'hta', 'sct'}

# Programs a shortcut has no business starting when it pretends to be a document.
COMMAND_RUNNERS = {
    'powershell.exe', 'pwsh.exe', 'cmd.exe', 'mshta.exe', 'wscript.exe', 'cscript.exe', 'rundll32.exe', 'regsvr32.exe',
    'msiexec.exe', 'certutil.exe', 'bitsadmin.exe', 'curl.exe', 'conhost.exe', 'forfiles.exe', 'schtasks.exe', 'wmic.exe',
    'msbuild.exe', 'explorer.exe', 'bash.exe', 'wsl.exe', 'installutil.exe', 'regasm.exe', 'odbcconf.exe', 'hh.exe',
}
_URL = re.compile(r'''https?://[^\s'"<>()`^|;,]+''', re.I)
_DOWNLOAD = re.compile(
    r'Invoke-WebRequest|\biwr\b|\bwget\b|\bcurl(?:\.exe)?\s|DownloadString|DownloadFile|DownloadData|Net\.WebClient|'
    r'Start-BitsTransfer|bitsadmin\b.*?/transfer|certutil\b.*?-urlcache|MSXML2\.(?:Server)?XMLHTTP|WinHttp\.WinHttpRequest|'
    r'URLDownloadToFile|Invoke-RestMethod|\birm\b|'
    r'\b(?:mshta|regsvr32|rundll32|msiexec)(?:\.exe)?\b[^\n]*?https?://', re.I)
_EXECUTE = re.compile(
    r'Invoke-Expression|\biex\b|Start-Process|\bsaps\b|WScript\.Shell|Shell\.Application|ShellExecute|\.Run\s*\(|\.Exec\s*\(|'
    r'\bmshta\b|\brundll32\b|\bregsvr32\b|\bmsiexec\b|\bstart\s+""|\bstart\s+/b\b|\bcmd(?:\.exe)?\s+/[ck]\b|'
    r'(?:^|[&|(]\s*)start\s+[^\s(]|(?<![/\w.-])powershell(?:\.exe)?\b', re.I | re.M)
_ENCODED = re.compile(r'(?:^|\s)-e(?:c|nc|ncodedcommand|ncoded)?\s+([A-Za-z0-9+/]{20,}={0,2})', re.I)
_FROM_BASE64 = re.compile(r'FromBase64String|\[Convert\]::FromBase64|base64\s+-d|atob\s*\(', re.I)
_PERSIST = re.compile(r'CurrentVersion\\+Run(?:Once)?\b|schtasks(?:\.exe)?\s+/create|Register-ScheduledTask|New-ScheduledTask|'
                      r'\\Start Menu\\Programs\\Startup|shell:startup', re.I)
_DEFENDER = re.compile(r'Set-MpPreference|Add-MpPreference|DisableRealtimeMonitoring|ExclusionPath|'
                       r'\bsc(?:\.exe)?\s+(?:stop|config)\s+WinDefend', re.I)
_HIDDEN = re.compile(r'-w(?:indowstyle)?\s+(?:hidden|1)\b|-ExecutionPolicy\s+Bypass|-ep\s+bypass|\bvbHide\b|\.Run\b[^\n]*?,\s*0\s*(?:,\s*(?:false|true)\b|\)|$)', re.I | re.M)


def _finding(level, title, detail):
    return {'level': level, 'title': title, 'detail': detail}


def _host(url):
    try:
        return (urlparse(url).hostname or '').lower().rstrip('.')
    except ValueError:
        return ''


def _hosts(urls):
    seen = []
    for url in urls:
        host = _host(url)
        if host and host not in seen:
            seen.append(host)
    return seen


def _obfuscation(text):
    """Why the text looks deliberately scrambled, or ''."""
    if '#@~^' in text:  # Microsoft Script Encoder (.vbe, .jse)
        return 'script encoder'
    if len(re.findall(r'\[char\]\s*0?x?[0-9a-f]+', text, re.I)) >= 15 or len(re.findall(r'\bchrw?\s*\(\s*\d+', text, re.I)) >= 15:
        return 'char codes'
    if len(re.findall(r'String\.fromCharCode', text)) >= 3 or len(re.findall(r'\d+\s*,', text)) >= 300 and 'fromCharCode' in text:
        return 'char codes'
    if len(re.findall(r'(?<=\w)\^(?=\w)', text)) >= 8:
        return 'carets'
    if len(re.findall(r'%[A-Za-z_]\w*:~-?\d+,-?\d+%', text)) >= 5:
        return 'substrings'
    if len(re.findall(r'(?:\$\w+\s*\+\s*){6,}', text)) >= 1 or len(re.findall(r"'\s*\+\s*'", text)) >= 25:
        return 'split strings'
    if _FROM_BASE64.search(text) and re.search(r'[A-Za-z0-9+/]{200,}={0,2}', text):
        return 'base64'
    if re.search(r'[A-Za-z0-9+/]{2000,}', text):
        return 'base64'
    return ''


def decode_encoded_command(text):
    """The decoded text of every PowerShell -EncodedCommand argument (UTF-16LE base64)."""
    decoded = []
    for match in _ENCODED.finditer(text[:MAX_SCRIPT]):
        blob = match.group(1)
        try:
            raw = base64.b64decode(blob + '=' * (-len(blob) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        for encoding in ('utf-16-le', 'utf-8'):
            try:
                value = raw.decode(encoding)
            except UnicodeDecodeError:
                continue
            if value and sum(ch.isprintable() or ch in '\r\n\t' for ch in value) / len(value) > 0.95:
                decoded.append(value[:MAX_STRING])
                break
    return decoded[:4]


def behaviour(text):
    """What a command or script does: {'download', 'execute', 'encoded', 'decoded', 'obfuscation', 'persist', 'defender', 'hidden', 'urls'}."""
    text = text[:MAX_SCRIPT]
    decoded = decode_encoded_command(text)
    whole = text + '\n' + '\n'.join(decoded)
    urls = []
    for url in _URL.findall(whole):
        url = url.rstrip('.\'")]}')
        if url not in urls:
            urls.append(url)
    return {'download': bool(_DOWNLOAD.search(whole)), 'execute': bool(_EXECUTE.search(whole)), 'encoded': bool(decoded),
            'decoded': decoded, 'obfuscation': _obfuscation(whole), 'persist': bool(_PERSIST.search(whole)),
            'defender': bool(_DEFENDER.search(whole)), 'hidden': bool(_HIDDEN.search(whole)), 'urls': urls[:200]}


def _behaviour_findings(seen, subject):
    """Findings for what the code does; subject is 'script' or 'shortcut'."""
    findings, hosts = [], _hosts(seen['urls'])
    if seen['download'] and (seen['execute'] or seen['encoded']):
        findings.append(_finding('warn', 'It downloads and runs a program',
                                 f'The {subject} fetches a file from {hosts[0]} and starts it. This is how most malware gets onto a computer.' if hosts
                                 else f'The {subject} fetches a file from the internet and starts it. This is how most malware gets onto a computer.'))
    elif seen['download']:
        findings.append(_finding('warn', 'It downloads files',
                                 f'The {subject} fetches files from {hosts[0]}.' if hosts else f'The {subject} fetches files from the internet.'))
    if seen['encoded']:
        findings.append(_finding('warn', 'The command is scrambled',
                                 'It hides its real command in encoded text, a trick to get past security filters. We decoded it to check what it does.'))
    elif seen['obfuscation']:
        findings.append(_finding('warn', 'It hides its code', f'The {subject} scrambles its commands, a trick used to get past security filters.'))
    if seen['defender']:
        findings.append(_finding('warn', 'It tries to switch off protection', 'It changes Windows Defender settings, as malware does to avoid being caught.'))
    if seen['persist']:
        findings.append(_finding('warn', 'It starts itself with Windows', 'It sets itself to run every time the computer starts.'))
    if seen['hidden'] and (seen['download'] or seen['encoded'] or seen['obfuscation']):
        findings.append(_finding('warn', 'It runs out of sight', 'It hides its window or skips PowerShell’s safety settings so you don’t see what it does.'))
    return findings


def _result(seen):
    return ('Downloads and runs' if seen['download'] and (seen['execute'] or seen['encoded']) else 'Downloads files' if seen['download']
            else 'Hidden commands' if seen['encoded'] or seen['obfuscation'] else 'Turns off protection' if seen['defender']
            else 'Starts with Windows' if seen['persist'] else None)


# ---------------------------------------------------------------- scripts

def _script_text(content):
    data = content[:MAX_SCRIPT]
    if data.startswith((b'\xff\xfe', b'\xfe\xff')):
        return data.decode('utf-16', 'replace')
    if len(data) > 64 and data[1:64:2].count(0) > 24:  # UTF-16LE without a byte order mark
        return data.decode('utf-16-le', 'replace')
    return data.decode('utf-8-sig', 'replace')


def inspect_script(content, extension):
    text = _script_text(content)
    seen = behaviour(text)
    findings = _behaviour_findings(seen, 'script')
    hosts = _hosts(seen['urls'])
    if not findings:
        if seen['execute']:
            findings.append(_finding('info', 'It runs commands', 'Scripts like this can change your computer. Run it only if you wrote it or trust who sent it.'))
        if hosts:
            findings.append(_finding('info', 'It contains links', f'1 site is linked: {hosts[0]}.' if len(hosts) == 1
                                     else f'{len(hosts)} sites are linked, for example {hosts[0]}.'))
    result = _result(seen)
    review = any(f['level'] == 'warn' for f in findings)
    return {'format': 'script', 'status': 'assessed', 'policy': POLICY,
            'facts': {'language': extension, 'downloads': seen['download'], 'runs_commands': seen['execute'],
                      'encoded_command': seen['encoded'], 'decoded': [d[:500] for d in seen['decoded']],
                      'obfuscation': seen['obfuscation'] or None, 'persistence': seen['persist'], 'defender_changes': seen['defender'],
                      'hidden_window': seen['hidden'], 'linked_sites': hosts[:MAX_LIST]},
            'urls': seen['urls'], 'findings': findings, 'raises_review': review,
            'row': {'name': 'Script behaviour', 'state': 'warn' if review else 'info' if seen['execute'] else 'ok',
                    'result': result or ('Runs commands' if seen['execute'] else 'Nothing risky')}}


# ---------------------------------------------------------------- shortcuts

def is_shortcut(content):
    return content[:20] == LNK_HEADER


def _cstring(data, at, unicode=False):
    if at <= 0 or at >= len(data):
        return ''
    if unicode:
        end = at
        while end + 1 < len(data) and data[end:end + 2] != b'\0\0' and end - at < MAX_STRING * 2:
            end += 2
        return data[at:end].decode('utf-16-le', 'replace')
    end = data.find(b'\0', at, at + MAX_STRING)
    return data[at:end if end >= 0 else at + MAX_STRING].decode('cp1252', 'replace')


def _id_list_names(data):
    """File names in the target's ID list (shell items): their long Unicode names, else short ANSI names."""
    names = []
    for match in re.finditer(rb'(?:[\x20-\x7e]\x00){3,}\x00\x00', data):
        names.append(match.group()[:-2].decode('utf-16-le', 'replace'))
    if not names:
        names = [m.group().decode('ascii') for m in re.finditer(rb'[\x21-\x7e][\x20-\x7e]{2,}(?=\x00)', data)]
    return [n for n in names if '.' in n or ':' in n or '\\' in n]


def parse_shortcut(content):
    """{'target', 'arguments', 'working_dir', 'icon', 'name', 'relative_path', 'show'} from an MS-SHLLINK file. Raises ValueError."""
    data = content[:MAX_SHORTCUT]
    if not is_shortcut(data) or len(data) < 76:
        raise ValueError('not a shortcut')
    flags, show = struct.unpack_from('<I', data, 20)[0], struct.unpack_from('<I', data, 60)[0]
    at, unicode, target, id_names = 76, bool(flags & 0x80), '', []
    try:
        if flags & 0x01:  # HasLinkTargetIDList
            size = struct.unpack_from('<H', data, at)[0]
            id_names = _id_list_names(data[at + 2:at + 2 + size])
            at += 2 + size
        if flags & 0x02:  # HasLinkInfo
            size, header = struct.unpack_from('<II', data, at)
            info = data[at:at + size]
            base_offset, suffix_offset = struct.unpack_from('<I', info, 16)[0], struct.unpack_from('<I', info, 24)[0]
            if header >= 0x24 and len(info) >= 36:
                target = _cstring(info, struct.unpack_from('<I', info, 28)[0], unicode=True)
            target = target or _cstring(info, base_offset) + _cstring(info, suffix_offset)
            at += size
        strings = {}
        for bit, key in ((0x04, 'name'), (0x08, 'relative_path'), (0x10, 'working_dir'), (0x20, 'arguments'), (0x40, 'icon')):
            if flags & bit:
                count = struct.unpack_from('<H', data, at)[0]
                width = 2 if unicode else 1
                raw = data[at + 2:at + 2 + count * width]
                strings[key] = raw.decode('utf-16-le' if unicode else 'cp1252', 'replace')
                at += 2 + count * width
    except struct.error as error:
        raise ValueError('truncated shortcut') from error
    if not target:
        target = strings.get('relative_path') or ('\\'.join(id_names) if id_names else '')
    return {'target': target[:MAX_STRING], 'arguments': strings.get('arguments', '')[:MAX_SCRIPT],
            'working_dir': strings.get('working_dir', '')[:MAX_STRING], 'icon': strings.get('icon', '')[:MAX_STRING],
            'name': strings.get('name', '')[:MAX_STRING], 'relative_path': strings.get('relative_path', '')[:MAX_STRING],
            'show': {1: 'normal', 3: 'maximised', 7: 'minimised'}.get(show, 'normal')}


def _program(path):
    return re.split(r'[\\/]', path.strip().strip('"'))[-1].lower()


def inspect_shortcut(content):
    try:
        link = parse_shortcut(content)
    except ValueError:
        return {'format': 'shortcut', 'status': 'unavailable', 'error': 'Shortcut unreadable', 'facts': {}, 'findings': [],
                'raises_review': False, 'row': {'name': 'Shortcut target', 'state': 'na', 'result': 'Not checked'}}
    program = _program(link['target'] or link['relative_path'])
    runner = program if program in COMMAND_RUNNERS else None
    arguments = link['arguments']
    seen = behaviour(link['target'] + ' ' + arguments)
    if runner:
        seen['execute'] = True  # the shortcut itself starts the command
    findings = []
    if runner and (arguments.strip() or program != 'explorer.exe'):
        findings.append(_finding('warn', 'The shortcut runs a command',
                                 f'Opening it starts {runner} instead of a document. Scammers send shortcuts like this to install malware.'))
    findings += _behaviour_findings(seen, 'shortcut')
    padded = bool(re.search(r'\s{50,}', arguments)) or len(arguments) > 1000
    if padded and runner:
        findings.append(_finding('warn', 'The command is pushed out of view',
                                 'Its command is padded with spaces or made very long, so Windows’ properties window doesn’t show it.'))
    looks_like = re.search(r'\.(pdf|docx?|xlsx?|jpe?g|png|txt)\b', link['icon'], re.I)
    if looks_like and runner:
        findings.append(_finding('warn', 'It borrows a document’s icon', 'It shows the icon of a document so you think you’re opening a file.'))
    if not findings:
        findings.append(_finding('info', 'It opens another file',
                                 f'This shortcut opens {program}.' if program else 'This shortcut opens another file or folder.'))
    review = any(f['level'] == 'warn' for f in findings)
    result = _result(seen) or ('Runs a command' if runner else 'Opens a file')
    return {'format': 'shortcut', 'status': 'assessed', 'policy': POLICY,
            'facts': {'target': link['target'][:500], 'arguments': arguments[:1000], 'working_dir': link['working_dir'][:300],
                      'icon': link['icon'][:300], 'window': link['show'], 'runs': runner, 'downloads': seen['download'],
                      'encoded_command': seen['encoded'], 'decoded': [d[:500] for d in seen['decoded']],
                      'linked_sites': _hosts(seen['urls'])[:MAX_LIST]},
            'urls': seen['urls'], 'findings': findings, 'raises_review': review,
            'row': {'name': 'Shortcut target', 'state': 'warn' if review else 'info', 'result': result}}


# ---------------------------------------------------------------- OneNote sections and virtual disks

# FileDataStoreObject (MS-ONESTORE 2.6.13): a GUID, a 64-bit length, 12 reserved bytes, then the embedded file.
ONENOTE_FILE = bytes.fromhex('e716e3bd65261145a4c48d4d0b7a9eac')
MAX_EMBEDDED = 20
RISKY_NAMES = re.compile(r'\.(exe|scr|com|pif|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|sct|lnk|msi|cpl|dll|jar|iso|img|vhdx?|chm)$', re.I)


def _embedded_names(data):
    """File names stored as UTF-16 text in a OneNote section."""
    names = []
    for match in re.finditer(rb'(?:[\x20-\x7e]\x00){3,120}', data[:50 * 1024 * 1024]):
        text = match.group().decode('utf-16-le', 'replace')
        if re.search(r'\.[A-Za-z0-9]{2,5}$', text) and not re.search(r'[\\/:*?"<>|]', text) and text not in names:
            names.append(text)
        if len(names) >= 200:
            break
    return names


def _embedded_kind(blob):
    """'program', 'shortcut', 'script' or None for an embedded file's bytes."""
    if blob[:2] == b'MZ':
        return 'program'
    if is_shortcut(blob):
        return 'shortcut'
    if b'\x00' not in blob[:4096] or blob[:2] in (b'\xff\xfe', b'\xfe\xff'):
        seen = behaviour(_script_text(blob))
        if seen['download'] or seen['encoded'] or seen['obfuscation'] or seen['defender'] or seen['persist']:
            return 'script'
    return None


def inspect_onenote(content):
    data = content[:50 * 1024 * 1024]
    blobs, at = [], data.find(ONENOTE_FILE)
    while at >= 0 and len(blobs) < MAX_EMBEDDED:
        try:
            size = struct.unpack_from('<Q', data, at + 16)[0]
        except struct.error:
            break
        start = at + 36
        if 0 < size <= len(data) - start:
            blobs.append(data[start:start + size])
        at = data.find(ONENOTE_FILE, start + max(size, 0) if 0 < size <= len(data) - start else start)
    names = [n for n in _embedded_names(data) if RISKY_NAMES.search(n)]
    findings, urls, kinds = [], [], []
    for blob in blobs:
        kind = _embedded_kind(blob)
        if not kind:
            continue
        kinds.append(kind)
        inner = inspect_shortcut(blob) if kind == 'shortcut' else inspect_script(blob, 'txt') if kind == 'script' else None
        if inner:
            findings += [f for f in inner.get('findings') or [] if f['level'] == 'warn' and f not in findings]
            urls += [u for u in inner.get('urls') or [] if u not in urls]
    # A risky name alone may be page text ("run setup.exe"); it counts when a file that isn't a picture,
    # PDF or Office document is embedded too.
    media = (b'\x89PNG', b'\xff\xd8', b'GIF8', b'BM', b'%PDF', b'PK\x03\x04', b'\xd0\xcf\x11\xe0', b'RIFF', b'\x00\x00\x00')
    hidden = bool(kinds) or (bool(names) and any(not blob.startswith(media) for blob in blobs))
    if hidden:
        shown = names[0][:120] if names else ''
        findings.insert(0, _finding('warn', 'The notebook hides a program',
                                    f'“{shown}” is hidden inside this OneNote page, usually behind a fake “Click to view” button. Opening it runs it.'
                                    if shown else
                                    'A program is hidden inside this OneNote page, usually behind a fake “Click to view” button. Opening it runs it.'))
    elif blobs:
        findings.append(_finding('info', 'It has attachments', 'The page holds embedded files; none of them is a program.'))
    return {'format': 'onenote', 'status': 'assessed', 'policy': POLICY,
            'facts': {'embedded_files': len(blobs), 'program_kinds': sorted(set(kinds)), 'risky_names': names[:MAX_LIST]},
            'urls': urls[:200], 'findings': findings, 'raises_review': hidden,
            'row': {'name': 'Embedded files', 'state': 'warn' if hidden else 'ok',
                    'result': 'Program hidden' if hidden else 'No programs'}}


def inspect_virtual_disk(content):
    """A VHD or VHDX file: its contents are not opened here."""
    return {'format': 'virtual_disk', 'status': 'assessed', 'policy': POLICY,
            'facts': {'kind': 'vhdx' if content[:8] == b'vhdxfile' else 'vhd'}, 'urls': [],
            'findings': [_finding('warn', 'It is a virtual disk',
                                  'Virtual disks are almost never sent to people. Scammers use them to hide programs from email filters. '
                                  'We can’t look inside this one.')],
            'raises_review': True, 'row': {'name': 'Disk contents', 'state': 'warn', 'result': 'Not opened'}}
