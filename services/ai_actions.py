"""Buttons under the general assistant's answers (#139).

The assistant cannot scan anything itself, so its answers end with buttons that
open the right MyScanner tool. A button only opens the tool, with the box filled
in at most; the user still taps the tool's own button (#86).

Two sources, both checked here on the server:
- the user's own message: links, email addresses and IP addresses found with
  fixed rules (services/input_kind.py), never by the AI;
- the AI's suggestion: one "TOOLS:" line naming tools from a fixed list. It can
  name a tool but never fill a box or add a link, so a tricked answer can at worst
  suggest the wrong tool.
"""
import ipaddress
import re

from services.domain_analyzer import site_input_problem
from services.input_kind import classify

MAX_ACTIONS = 3
FILL_LIMIT = 500
TOOLS = ('url', 'site', 'file', 'email', 'ip', 'domain', 'ssl', 'subdomain', 'qr', 'password', 'message', 'contact')
# What each found item opens. A bare name in a chat is usually a link someone was sent, so it
# goes to the URL scanner, which takes names too.
KIND_TOOL = {'url': 'url', 'domain': 'url', 'email': 'email', 'ip': 'ip'}
# Names that look like domains but are file names.
FILE_ENDINGS = {'pdf', 'exe', 'apk', 'zip', 'rar', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'jpg', 'jpeg',
                'png', 'gif', 'webp', 'heic', 'mp3', 'mp4', 'mov', 'js', 'py', 'json', 'csv', 'html', 'htm', 'msi', 'bat',
                'scr', 'dmg', 'iso', 'svg'}
_EDGES = re.compile(r'^[\s"“”«»\'‘’`(\[{<،؛؟.,;:!?]+|[\s"“”«»\'‘’`)\]}>،؛؟.,;:!?]+$')
# "TOOL:" too: the model wrote the singular once, and the line showed in the answer (#140).
_TOOLS_LINE = re.compile(r'(?im)^[ \t]*TOOLS?[ \t]*:(.*)$')


def _checkable(kind, value):
    """False for private, reserved or malformed targets: no button for something the tool won't check."""
    if kind == 'ip':
        try:
            return ipaddress.ip_address(value.strip('[]')).is_global
        except ValueError:
            return False
    host = value.rsplit('@', 1)[1] if kind == 'email' else value
    if kind == 'domain' and host.rsplit('.', 1)[-1].lower() in FILE_ENDINGS:
        return False
    return site_input_problem(host) is None


def from_message(message):
    """Buttons for the links, email addresses and IP addresses in the user's own message."""
    actions, seen = [], set()
    for token in (message or '').split():
        value = _EDGES.sub('', token)[:FILL_LIMIT]
        if value.lower().startswith('mailto:'):
            value = value[7:].split('?', 1)[0]
        kind = classify(value)
        if kind not in KIND_TOOL or not _checkable(kind, value) or value.lower() in seen:
            continue
        seen.add(value.lower())
        actions.append({'tool': KIND_TOOL[kind], 'fill': value.lower() if kind == 'email' else value})
        if len(actions) == MAX_ACTIONS:
            break
    return actions


def split_reply(text):
    """(answer without its TOOLS line, tools named there that are on the list)."""
    named = []
    for match in _TOOLS_LINE.finditer(text):
        # Only whole words on the list count; anything else on the line (a link, an address) is dropped.
        for name in re.split(r'[\s,;]+', match.group(1).lower()):
            if name in TOOLS and name not in named:
                named.append(name)
    return _TOOLS_LINE.sub('', text).strip(), named


def combine(found, named):
    """The message's own items first, then the tools the AI named, at most three buttons."""
    actions = list(found)
    for name in named:
        if len(actions) == MAX_ACTIONS:
            break
        if not any(action['tool'] == name for action in actions):
            actions.append({'tool': name})
    return actions[:MAX_ACTIONS]
