/**
 * Right-to-left layout for Arabic. React Native mirrors rows, margins, paddings and absolute left/right by
 * itself once the app runs right-to-left; what it cannot know is handled here: arrows written as text,
 * icons that point a way, and sideways movement (translateX).
 *
 * The phone switches the direction only when the app starts, so after choosing Arabic (or leaving it) the
 * words change at once and the layout follows the next time MyScanner is opened.
 */
import { I18nManager, Platform } from 'react-native';

import type { Language } from '@/lib/settings';

/** True while the app is laid out right-to-left. */
export const rtl = I18nManager.isRTL;

/** Letter spacing for Latin text only: Android measures spaced Arabic wrongly and breaks a heading that fits. */
export const track = (value: number) => (rtl ? 0 : value);

// A bracketed Latin list ('(A, AAAA, MX)'), web addresses, defanged ones ('hxxps://example[.]com'), host names, IP addresses and signed numbers inside a
// sentence. The website's AI answers use the same pattern (static/ai_assistant.js; cases in tests/bidi_cases.json).
const ADDRESS = /\((?=[^()؀-ۿ]*[a-z0-9])[^()؀-ۿ⁦-⁩]+\)|(?:h(?:tt|xx)ps?:\/\/|www\.)[^\s\u2066-\u2069]+|[\w.+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,24}|(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:\/\d{1,3})?(?![\w:])|(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?(?![\w])|[a-z0-9-]+(?:(?:\.|\[\.\])[a-z0-9-]+)*(?:\.|\[\.\])[a-z]{2,24}(?:\/[^\s\u2066-\u2069]*)?|(?<![\w.-])-\d+(?:\.\d+)?/gi;
const TRAILING = /[.,;:!?)»"'’،؛؟]+$/;

/**
 * In an Arabic sentence an address is kept left to right as one piece (Unicode isolates), so 'https://example.com/a'
 * never shows as '/https://example.com/a' or 'example/.com'. A full stop after it stays with the sentence.
 */
export function isolate(text: string) {
  if (!rtl || !text) return text;
  return text.replace(ADDRESS, (match) => {
    const trail = match.startsWith('(') ? '' : match.match(TRAILING)?.[0] ?? '';
    const core = trail ? match.slice(0, -trail.length) : match;
    return core ? `\u2066${core}\u2069${trail}` : match;
  });
}

/** A short value (a company, a yes/no) keeps its own direction: 'Cloudflare, Inc.' never shows as '.Cloudflare, Inc'. */
export const own = (text: string) => (rtl && text ? `\u2068${text}\u2069` : text);

/**
 * Android sets a line's direction from its first letter and ignores writingDirection, so an Arabic line
 * that starts with 'YARA' or 'PDF' was laid out left to right. An invisible mark in front fixes it.
 */
export const directed = (text: string, rightToLeft: boolean) => (text ? (rightToLeft ? '\u200F' : '\u200E') + text : text);

/** -1 when sideways movement must be reversed (right-to-left), otherwise 1. */
export const sideways = rtl ? -1 : 1;

/** An arrow written as text, pointing the reading way ("next" points left in Arabic). */
export function arrow(text: string) {
  return rtl ? text.replace(/[→←]/g, (a) => (a === '→' ? '←' : '→')) : text;
}

/** Ask the phone for the layout direction of `language`; it applies from the next start. */
export function applyDirection(language: Language) {
  if (Platform.OS === 'web') return;
  const want = language === 'ar';
  I18nManager.allowRTL(want);
  I18nManager.forceRTL(want);
}

/** True when the chosen language needs the other direction than the one in effect: the app must be reopened. */
export function directionPending(language: Language) {
  return Platform.OS !== 'web' && (language === 'ar') !== rtl;
}
