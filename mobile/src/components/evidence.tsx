import * as Clipboard from 'expo-clipboard';
import * as Haptics from '@/lib/haptics';
import { useEffect, useState } from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';
import Animated, { FadeIn, LinearTransition, useAnimatedStyle, useSharedValue, withTiming } from 'react-native-reanimated';

import { Icon } from '@/components/icon';
import { enter, PressableScale } from '@/components/motion';
import { AR_NOUNS, arabicCount, fill, lang, t } from '@/lib/i18n';
import { getSettings } from '@/lib/settings';
import { colors, fonts } from '@/lib/theme';
import { sideways, track } from '@/lib/direction';

// Page markup, images and internal bookkeeping: noise in a phone report, and sometimes megabytes.
const HIDDEN = /(^|_)(html|base64|screenshot|image|status_url|task_id|csrf|receipt)($|_)|^plain$|^result_html$|^schema_version$|^verdict_icon$|^is_likely_benign$|^benign_reasons$|^recommendations$|^saved_id$|^(lat|lon|latitude|longitude)$/i;
// The verdict is the big card above; the raw word ('reported', 'not_found') only contradicted it.
const TOP_HIDDEN = new Set(['verdict']);
const PAGE = 20;
const LONG = 280;

const NAMES = /\b(ip|ipv4|ipv6|dns|tls|ssl|mx|spf|dkim|dmarc|url|urls|ct|asn|http|https|tcp|rdap|whois|sha256|sha1|md5|id|ttl|cname|aaaa|txt|ns|soa|caa|ptr|osint|api|uri|cn|san|ocsp)\b/gi;
export const humanize = (key: string) => {
  const words = key.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_-]+/g, ' ').trim();
  return (words.charAt(0).toUpperCase() + words.slice(1)).replace(NAMES, (m) => m.toUpperCase());
};

type Node = unknown;
const isObject = (v: Node): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const empty = (v: Node) => v === null || v === undefined || v === '' || (Array.isArray(v) && !v.length) || (isObject(v) && !Object.keys(v).length);

/** Entries worth showing: no hidden keys, no blank values. */
function entries(value: Record<string, unknown>) {
  return Object.entries(value).filter(([k, v]) => !HIDDEN.test(k) && !empty(v));
}

/** A friendly title for one item of a list (a hostname, a record type, a source name). */
function itemTitle(item: Node, index: number) {
  if (isObject(item)) {
    for (const key of ['hostname', 'host', 'subdomain', 'name', 'domain', 'source', 'engine', 'provider', 'type', 'title', 'url', 'action', 'code', 'check', 'value']) {
      const v = item[key];
      if (typeof v === 'string' && v.trim()) return v.length > 60 ? `${v.slice(0, 60)}…` : v;
    }
  }
  return fill('Item {n}', { n: index + 1 });
}

// Inside the evidence everything is English, left to right, in every language: field names, values, counts and
// dates read as one language (the section title and a note above it say so in the reader's language).
function count(value: Node) {
  if (Array.isArray(value)) return value.length === 1 ? '1 item' : fill('{n} items', { n: value.length });
  if (isObject(value)) { const n = entries(value).length; return n === 1 ? '1 field' : fill('{n} fields', { n }); }
  return '';
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const NUMBER = 'en-US';
// Emoji and symbols some analyzers put in front of their notes (🛡️, 🚩, ✅).
const EMOJI = /^(?:[\u2190-\u21FF\u2300-\u27BF\u2B00-\u2BFF]|\uD83C[\uDC00-\uDFFF]|\uD83D[\uDC00-\uDFFF]|\uD83E[\uDD00-\uDFFF]|\uFE0F|\u200D|\s)+/;

function span(days: number) {
  if (days < 60) return days === 1 ? '1 day' : fill('{n} days', { n: days });
  return days < 730 ? fill('{n} months', { n: Math.floor(days / 30) }) : fill('{n} years', { n: Math.floor(days / 365) });
}

// Status words read with a capital ('Completed'); names and address parts never do ('com', 'https').
const STATUS = new Set(['completed', 'complete', 'partial', 'unavailable', 'unknown', 'found', 'missing', 'present', 'absent', 'valid', 'invalid',
  'harmless', 'malicious', 'suspicious', 'clean', 'safe', 'unsafe', 'failed', 'fail', 'passed', 'pass', 'skipped', 'error', 'pending', 'none',
  'low', 'medium', 'high', 'critical', 'info', 'warning', 'observed', 'blocked', 'assessed', 'enabled', 'disabled', 'expired', 'active',
  'inactive', 'listed', 'unlisted', 'verified', 'unverified', 'timeout', 'success', 'denied', 'allowed', 'open', 'closed', 'secure', 'insecure']);
const IDENTIFIER = /(^|_)(asn|id|port|year|version|code|serial|number)$/i;
const STATUS_FIELD = /(^|_)(status|state|verdict|level|risk|result|severity|rating|outcome|classification)$/i;

/** A value as a person would write it: dates, day counts and status words made readable. */
export function readable(value: Node, key = ''): string {
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (typeof value === 'number') {
    if (/(^|_)days?($|_)|^domain_age$/i.test(key) && Number.isInteger(value)) {
      if (value < 0) return /until|remaining|left/i.test(key) ? fill('Passed {span} ago', { span: span(-value) }) : fill('{span} ago', { span: span(-value) });
      return value >= 60 ? fill('{n} days ({span})', { n: value.toLocaleString(NUMBER), span: span(value) }) : span(value);
    }
    if (IDENTIFIER.test(key)) return String(value);  // AS15169, port 8080: names, not amounts
    return value.toLocaleString(NUMBER, { maximumFractionDigits: 2 });
  }
  let text = String(value).replace(EMOJI, '');
  const date = text.match(/^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})[^Z+-]*(Z|[+-]\d{2}:?\d{2})?)?$/);
  if (date) {
    const [, y, m, d, hh, mm] = date;
    return `${Number(d)} ${MONTHS[Number(m) - 1] ?? m} ${y}` + (hh ? `, ${hh}:${mm} UTC` : '');
  }
  if (/^[A-Z0-9-]+(\.[A-Z0-9-]+)+\.?$/.test(text) && /[A-Z]/.test(text)) return text.toLowerCase();  // HOST.NAME.COM
  if (/^[a-z]+(_[a-z]+)+$/.test(text) || (/^[a-z]{2,20}$/.test(text) && (STATUS.has(text) || STATUS_FIELD.test(key))) || /^[A-Z]{6,}(_[A-Z]+)*$/.test(text)) {
    text = text.replace(/_/g, ' ').toLowerCase();  // status words: high_risk, partial, UNKNOWN
    return text.charAt(0).toUpperCase() + text.slice(1);
  }
  return text;
}

function Value({ value, field = '' }: { value: Node; field?: string }) {
  const [all, setAll] = useState(false);
  if (value === null || value === undefined) return <Text style={[st.value, { color: colors.faint }]}>—</Text>;
  if (Array.isArray(value)) {
    // A short list reads best one item per line, not joined with commas.
    return <View style={{ gap: 4 }}>{value.map((v, i) => <Value key={i} value={v} field={field} />)}</View>;
  }
  // Yes/No stays neutral: whether "Yes" is good depends on the question.
  const text = readable(value, field);
  // Long unbroken strings (keys, hashes, encoded data) read better in the mono font.
  const mono = /^[A-Za-z0-9+/=_-]{24,}$/.test(text);
  const long = text.length > LONG;
  return (
    <Text selectable style={[st.value, mono && { fontFamily: fonts.mono, fontSize: 12.5 }]}>
      {long && !all ? `${text.slice(0, LONG)}… ` : text}
      {long ? <Text onPress={() => setAll(!all)} style={{ color: colors.cyan, fontFamily: fonts.semibold }}>{all ? `  ${t('Show less')}` : t('Show all')}</Text> : null}
    </Text>
  );
}

/** Opens and closes with a turning chevron; children render only while open. */
function Group({ title, meta, depth, children, initiallyOpen = false }: { title: string; meta?: string; depth: number; children: () => React.ReactNode; initiallyOpen?: boolean }) {
  const [open, setOpen] = useState(initiallyOpen);
  const turn = useSharedValue(initiallyOpen ? 1 : 0);
  useEffect(() => { turn.value = withTiming(open ? 1 : 0, { duration: 220 }); }, [open, turn]);
  // Inside the evidence the layout is always left to right, so the chevron turns the left-to-right way.
  const chevron = useAnimatedStyle(() => ({ transform: [{ rotate: `${turn.value * 90}deg` }] }));
  return (
    <Animated.View layout={LinearTransition.duration(220)} style={[depth > 0 && st.nested]}>
      <Pressable accessibilityRole="button" accessibilityState={{ expanded: open }} onPress={() => { Haptics.selectionAsync().catch(() => {}); setOpen(!open); }}
        style={({ pressed }) => [st.groupHead, pressed && { opacity: 0.7 }]}>
        <Animated.View style={chevron}><Icon name="chevron" size={15} color={open ? colors.cyan : colors.faint} stroke={2.4} ltr /></Animated.View>
        <Text style={[st.groupTitle, depth === 0 && { fontSize: 15.5, color: colors.text }]} numberOfLines={2}>{title}</Text>
        {meta ? <Text style={st.meta}>{meta}</Text> : null}
      </Pressable>
      {open ? <Animated.View entering={FadeIn.duration(260)} style={{ gap: 2, paddingLeft: 6 }}>{children()}</Animated.View> : null}
    </Animated.View>
  );
}

/** A long list shows its first page, then more on request. */
function Paged<T>({ items, render }: { items: T[]; render: (item: T, index: number) => React.ReactNode }) {
  const [shown, setShown] = useState(PAGE);
  return (
    <>
      {items.slice(0, shown).map(render)}
      {items.length > shown ? (
        <Pressable onPress={() => setShown(shown + PAGE * 2)} style={st.more}>
          <Text style={{ color: colors.cyan, fontSize: 13.5, fontFamily: fonts.semibold }}>{t('Show {n} more', { n: Math.min(items.length - shown, PAGE * 2) })}</Text>
        </Pressable>
      ) : null}
    </>
  );
}

// A check as one line ('URL structure: Completed'), not a group that repeats its name inside.
const TITLE_KEYS = ['name', 'check', 'title', 'source', 'engine', 'provider'];
const STATE_KEYS = ['status', 'state', 'result', 'verdict', 'value'];
function asRow(item: Node): [string, string, unknown] | null {
  if (!isObject(item)) return null;
  const kept = entries(item);
  if (kept.length !== 2) return null;
  const title = kept.find(([k, v]) => TITLE_KEYS.includes(k) && typeof v === 'string');
  const result = kept.find(([k, v]) => STATE_KEYS.includes(k) && !isObject(v) && !Array.isArray(v));
  return title && result ? [String(title[1]), result[0], result[1]] : null;
}

/** Objects and long lists open as groups; short lists of plain values stay inline. */
const nested = (v: Node) => isObject(v) || (Array.isArray(v) && !(v.every((x) => !isObject(x) && !Array.isArray(x)) && v.length <= 4));

/** Plain values first, then the groups, so a value never looks like part of the group above it. */
function ordered(items: [string, unknown][]) {
  return [...items.filter(([, v]) => !nested(v)), ...items.filter(([, v]) => nested(v))];
}

function Tree({ value, depth }: { value: Node; depth: number }) {
  if (Array.isArray(value)) {
    const items = value.filter((v) => !empty(v));
    if (items.every((v) => !isObject(v) && !Array.isArray(v))) {
      return (
        <View style={st.chips}>
          <Paged items={items} render={(v, i) => <View key={i} style={st.chip}><Text selectable style={st.chipText}>{readable(v)}</Text></View>} />
        </View>
      );
    }
    return (
      <Paged items={items} render={(item, i) => asRow(item)
        ? <Row key={i} name={asRow(item)![0]} field={asRow(item)![1]} value={asRow(item)![2]} />
        : (isObject(item) || Array.isArray(item)
        ? <Group key={i} title={itemTitle(item, i)} meta={count(item)} depth={depth + 1}>{() => <Tree value={item} depth={depth + 1} />}</Group>
        : <Row key={i} name={fill('Item {n}', { n: i + 1 })} value={item} />)} />
    );
  }
  if (isObject(value)) {
    return (
      <Paged items={ordered(entries(value))} render={([key, v]) => nested(v)
        ? <Group key={key} title={humanize(key)} meta={count(v)} depth={depth + 1}>{() => <Tree value={v} depth={depth + 1} />}</Group>
        : <Row key={key} name={humanize(key)} field={key} value={v} />} />
    );
  }
  return <Value value={value} />;
}

function Row({ name, value, field }: { name: string; value: Node; field?: string }) {
  return (
    <View style={st.row}>
      <Text style={st.key}>{name}</Text>
      <View style={{ flex: 1 }}><Value value={value} field={field} /></View>
    </View>
  );
}

type Score = { value: number; label: string; note: string; coverage: boolean };
// Server labels, each translated with a literal string.
const LABELS: Record<string, () => string> = {
  'Evidence index': () => t('Evidence index'), 'Source coverage': () => t('Source coverage'),
  'Metadata coverage': () => t('Metadata coverage'), 'Inspection coverage': () => t('Inspection coverage'),
  'Observation coverage': () => t('Observation coverage'), 'Local heuristic index': () => t('Local heuristic index'),
  'Overall assessment index': () => t('Overall assessment index'), 'Completion index': () => t('Completion index'),
};
const COVERAGE = /coverage|completion/i;
const pct = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 100 ? Math.round(v) : null);

/** The same number the website shows above each tool's technical evidence, with what it means. */
export function evidenceScore(data: Record<string, unknown>): Score | null {
  if (data.eicar === true) return null;  // the harmless test file: a red 0 read as danger
  const strength = isObject(data.local_strength) ? pct(data.local_strength.score) : null;
  if (strength !== null) return { value: strength, label: t('Strength index'), note: t('How hard the password is to guess. Higher is stronger.'), coverage: false };
  const url = isObject(data.aggregate_assessment) ? data.aggregate_assessment : null;
  const a = url ?? (isObject(data.assessment) ? data.assessment : isObject(data.verification_coverage) ? data.verification_coverage : null);
  const value = a ? pct(a.score) : null;
  if (!a || value === null) return null;
  const named = typeof a.label === 'string' && LABELS[a.label] ? a.label
    : isObject(data.verification_coverage) && a === data.verification_coverage ? 'Completion index'
    : typeof data.email === 'string' ? 'Overall assessment index'
    : typeof data.filename === 'string' ? 'Local heuristic index' : 'Evidence index';
  const coverage = COVERAGE.test(named);
  return { value, label: LABELS[named](), coverage,
    note: coverage ? t('How many checks returned an answer. Coverage is not a safety score.') : t('Warning signs and missing checks lower it. It is not a probability of safety.') };
}

function ScoreMeter({ score }: { score: Score }) {
  const color = score.coverage ? colors.cyan : score.value >= 75 ? colors.green : score.value >= 40 ? colors.amber : colors.red;
  const fill = useSharedValue(0);
  useEffect(() => { fill.value = withTiming(score.value, { duration: 900 }); }, [score.value, fill]);
  const bar = useAnimatedStyle(() => ({ width: `${fill.value}%` }));
  return (
    <View style={st.score} accessibilityLabel={`${score.label}: ${score.value}/100`}>
      <View style={{ flexDirection: 'row', alignItems: 'baseline', justifyContent: 'space-between', gap: 10 }}>
        <Text style={st.scoreLabel}>{score.label.toUpperCase()}</Text>
        <Text style={{ color, fontFamily: fonts.bold, fontSize: 24 }}>{score.value}<Text style={{ color: colors.faint, fontSize: 13, fontFamily: fonts.regular }}>/100</Text></Text>
      </View>
      <View style={st.track}><Animated.View style={[st.fill, { backgroundColor: color }, bar]} /></View>
      <Text style={st.scoreNote}>{score.note}</Text>
    </View>
  );
}

/** Everything the check collected, browsable in the app. Closed until asked for. */
export function Evidence({ data, start = 0, title = t('Full technical evidence') }: { data: Record<string, unknown> | null | undefined; start?: number; title?: string }) {
  const [open, setOpen] = useState(() => getSettings().evidenceOpen);
  const [copied, setCopied] = useState(false);
  const turn = useSharedValue(open ? 1 : 0);
  useEffect(() => { turn.value = withTiming(open ? 1 : 0, { duration: 260 }); }, [open, turn]);
  const chevron = useAnimatedStyle(() => ({ transform: [{ rotate: `${(90 + turn.value * 180) * sideways}deg` }] }));
  if (!isObject(data)) return null;
  const view = Object.fromEntries(Object.entries(data).filter(([k]) => !TOP_HIDDEN.has(k)));
  const sections = entries(view);
  if (!sections.length) return null;
  const score = evidenceScore(data);

  async function copy() {
    const clean = JSON.stringify(data, (k, v) => (k && HIDDEN.test(k) ? undefined : v), 2);
    await Clipboard.setStringAsync(clean).catch(() => {});
    Haptics.notificationAsync(Haptics.NotificationFeedbackType.Success).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 2200);
  }

  return (
    <Animated.View entering={enter(start)} layout={LinearTransition.duration(260)} style={st.card}>
      <PressableScale scale={0.99} accessibilityLabel={open ? t('Hide the technical evidence') : t('Show the technical evidence')} onPress={() => setOpen(!open)} style={st.head}>
        <View style={st.badge}><Icon name="code" size={19} color={colors.cyan} /></View>
        <View style={{ flex: 1, gap: 2 }}>
          <Text style={{ color: colors.text, fontSize: 17, fontFamily: fonts.bold }}>{title}</Text>
          <Text style={{ color: colors.faint, fontSize: 12.5, fontFamily: fonts.regular }}>
            {lang() === 'ar' ? `${arabicCount(sections.length, AR_NOUNS.section)} · نتائج خام` : t('{n} sections · raw findings', { n: sections.length })}
          </Text>
        </View>
        <Animated.View style={chevron}><Icon name="chevron" size={18} color={colors.soft} stroke={2.4} /></Animated.View>
      </PressableScale>
      {score ? <ScoreMeter score={score} /> : null}
      {open && lang() !== 'en' ? <Text style={st.english}>{t('For experts, shown in its original technical language (English).')}</Text> : null}
      {open ? (
        <Animated.View entering={FadeIn.duration(300)} style={{ gap: 4 }}>
          <Pressable onPress={copy} style={({ pressed }) => [st.copy, pressed && { opacity: 0.7 }]}>
            <Icon name={copied ? 'check' : 'copy'} size={15} color={copied ? colors.green : colors.cyan} />
            <Text style={{ color: copied ? colors.green : colors.cyan, fontSize: 13, fontFamily: fonts.semibold }}>{copied ? t('Copied as JSON') : t('Copy all as JSON')}</Text>
          </Pressable>
          <View style={st.ltr}><Tree value={view} depth={-1} /></View>
        </Animated.View>
      ) : null}
    </Animated.View>
  );
}

const LTR = { writingDirection: 'ltr', textAlign: 'left' } as const;
const st = StyleSheet.create({
  ltr: { direction: 'ltr', gap: 2 },
  english: { color: colors.faint, fontSize: 12.5, lineHeight: 19, fontFamily: fonts.regular },
  card: { gap: 12, padding: 16, borderRadius: 22, borderWidth: 1, borderColor: colors.line, backgroundColor: 'rgba(10,18,29,.94)', overflow: 'hidden' },
  head: { flexDirection: 'row', alignItems: 'center', gap: 12 },
  badge: { width: 40, height: 40, borderRadius: 13, alignItems: 'center', justifyContent: 'center', backgroundColor: 'rgba(119,220,255,.08)', borderWidth: 1, borderColor: 'rgba(119,220,255,.3)' },
  copy: { alignSelf: 'flex-start', flexDirection: 'row', alignItems: 'center', gap: 7, paddingVertical: 7, paddingHorizontal: 11, marginBottom: 6, borderRadius: 999, borderWidth: 1, borderColor: 'rgba(119,220,255,.3)', backgroundColor: 'rgba(119,220,255,.06)' },
  nested: { borderLeftWidth: 1, borderLeftColor: 'rgba(145,188,220,.16)', marginLeft: 6, paddingLeft: 8 },
  groupHead: { flexDirection: 'row', alignItems: 'center', gap: 8, paddingVertical: 10 },
  groupTitle: { flex: 1, color: colors.soft, fontSize: 14.5, fontFamily: fonts.semibold, ...LTR },
  meta: { color: colors.faint, fontSize: 11.5, fontFamily: fonts.mono },
  row: { flexDirection: 'row', gap: 12, paddingVertical: 8, borderBottomWidth: 1, borderBottomColor: 'rgba(145,188,220,.08)' },
  key: { width: '40%', color: colors.faint, fontSize: 13, lineHeight: 20, fontFamily: fonts.regular, ...LTR },
  value: { color: colors.text, fontSize: 14, lineHeight: 20, fontFamily: fonts.medium, ...LTR },
  chips: { flexDirection: 'row', flexWrap: 'wrap', gap: 6, paddingVertical: 6 },
  chip: { paddingVertical: 5, paddingHorizontal: 10, borderRadius: 8, backgroundColor: 'rgba(19,36,58,.9)', borderWidth: 1, borderColor: colors.line },
  chipText: { color: colors.soft, fontSize: 12.5, fontFamily: fonts.mono, ...LTR },
  more: { alignSelf: 'flex-start', paddingVertical: 9, paddingHorizontal: 4 },
  score: { gap: 8, padding: 14, borderRadius: 16, borderWidth: 1, borderColor: colors.line, backgroundColor: 'rgba(16,27,43,.82)' },
  scoreLabel: { flex: 1, color: colors.soft, fontFamily: fonts.mono, fontSize: 11, letterSpacing: track(1.6) },
  scoreNote: { color: colors.faint, fontFamily: fonts.regular, fontSize: 12, lineHeight: 17 },
  track: { height: 6, borderRadius: 6, overflow: 'hidden', backgroundColor: 'rgba(145,188,220,.14)' },
  fill: { height: '100%', borderRadius: 6 },
});
