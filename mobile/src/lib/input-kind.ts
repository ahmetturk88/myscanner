/**
 * What was typed into a tool's box, and the tool it belongs to (#92). An IP address in the link box, a
 * domain in the IP box or an email address in a domain box is not checked: the box says what it is and
 * offers the right tool, filled in, where nothing starts until the person taps the button.
 * The same rules as the server (services/input_kind.py) and the website (static/input_kind.js);
 * tests/input_kind_cases.json keeps the three in step (scripts/test-input-kind.cjs).
 * A link whose host is an IP address (http://1.2.3.4/login) stays a link: that is itself a warning sign.
 */
export type Kind = 'empty' | 'ip' | 'bad_ip' | 'email' | 'url' | 'domain' | 'text' | 'other';
export type Home = 'ip' | 'email' | 'url' | 'domain' | 'message';

const SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;
const EMAIL = /^[^\s@/:]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/i;
const DOMAIN = /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\.?$/i;
const HOST_THEN_MORE = /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}(?::\d{1,5})?[/?#]/i;
const IPV4_THEN_MORE = /^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?[/?#]/;
const IPV4_PORT = /^\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}$/;
const IPV4_LIKE = /^\d+(?:\.\d+){1,}$/;
const IPV6_LIKE = /^\[?[0-9a-f:.]*:[0-9a-f:.]*\]?$/i;

function isIPv4(text: string) {
  const parts = text.split('.');
  return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255 && (p === '0' || p[0] !== '0'));
}
function isIPv6(text: string) {
  if (!/^[0-9a-f:.]+$/i.test(text) || text.split('::').length > 2) return false;
  let groups = text.split(':');
  const last = groups[groups.length - 1];
  let need = 8;
  if (last.includes('.')) { if (!isIPv4(last)) return false; groups = groups.slice(0, -1); need = 6; }
  const filled = groups.filter((g) => g !== '');
  if (!filled.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return false;
  if (text.includes('::')) return filled.length < need && !/:::/.test(text)
    && !(text.startsWith(':') && !text.startsWith('::')) && !(text.endsWith(':') && !text.endsWith('::'));
  return filled.length === need && groups.length === need;
}

export function classify(value: unknown): Kind {
  let text = typeof value === 'string' ? value.trim() : '';
  if (!text) return 'empty';
  if (/\s/.test(text)) return 'text';
  if (/^mailto:/i.test(text)) text = text.slice(7).split('?')[0];
  if (SCHEME.test(text) || /^www\./i.test(text) || HOST_THEN_MORE.test(text) || IPV4_THEN_MORE.test(text) || IPV4_PORT.test(text)) return 'url';
  const bare = text.startsWith('[') && text.endsWith(']') ? text.slice(1, -1) : text;
  if (isIPv4(bare) || isIPv6(bare)) return 'ip';
  if (IPV4_LIKE.test(text) || (IPV6_LIKE.test(text) && (text.match(/:/g) || []).length >= 2)) return 'bad_ip';
  if (EMAIL.test(text)) return 'email';
  if (DOMAIN.test(text)) return 'domain';
  return 'other';
}

const ACCEPTS: Record<string, Kind[]> = {
  url: ['url', 'domain'], ip: ['ip'], email: ['email'], domain: ['domain', 'url'], subdomain: ['domain', 'url'], ssl: ['domain', 'url'], site: ['domain', 'url'],
};
const HOME: Partial<Record<Kind, Home>> = { ip: 'ip', bad_ip: 'ip', email: 'email', url: 'url', domain: 'domain', text: 'message' };

/** Null when `value` suits `tool`; otherwise the kind found and the tool it belongs to (null: not a valid IP address). */
export function mismatch(tool: string, value: string): { kind: Kind; home: Home | null } | null {
  const accepts = ACCEPTS[tool];
  if (!accepts) return null;
  const kind = classify(value);
  if (accepts.includes(kind) || kind === 'empty' || kind === 'other') return null;
  if (kind === 'bad_ip') return tool === 'ip' || tool === 'url' ? { kind, home: null } : null;
  if (kind === 'text' && tool !== 'url') return null;
  const home = HOME[kind]!;
  return accepts.includes(home as Kind) ? null : { kind, home };
}
