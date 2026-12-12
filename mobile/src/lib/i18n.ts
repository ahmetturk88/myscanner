/**
 * UI translations. English source strings are the keys: t('Scan link') returns the
 * Turkish or Arabic text when the app is in that language, otherwise the English text.
 * `{name}` placeholders are filled from `vars` in both languages.
 * Run `npm run i18n:check` after adding strings: every literal passed to t() needs an entry in TR and AR.
 */
import { AR } from '@/lib/i18n-ar';
import { TR } from '@/lib/i18n-tr';
import { getSettings, useSettings } from '@/lib/settings';

export type Lang = 'en' | 'tr' | 'ar';

const asLang = (value: string): Lang => (value === 'tr' || value === 'ar' ? value : 'en');
const DICTIONARIES: Record<Lang, Record<string, string> | null> = { en: null, tr: TR, ar: AR };

/** The language the UI is shown in right now. */
export function lang(): Lang {
  return asLang(getSettings().language);
}

/** Same as lang(), as a hook that re-renders when the language changes. */
export function useLang(): Lang {
  return asLang(useSettings().language);
}

export function t(english: string, vars?: Record<string, string | number>): string {
  return fill(DICTIONARIES[lang()]?.[english] ?? english, vars);
}

/** `{name}` placeholders filled, with no translation: the technical evidence stays in English in every language. */
export function fill(text: string, vars?: Record<string, string | number>): string {
  if (!vars) return text;
  return text.replace(/\{(\w+)\}/g, (match, name: string) => (name in vars ? String(vars[name]) : match));
}

/**
 * A number with its noun in Arabic grammar: 1 and 2 have their own words, 3 to 10 take the plural,
 * 11 and up the singular with tanween ('دقيقة واحدة', 'دقيقتين', '5 دقائق', '14 دقيقة').
 */
export function arabicCount(n: number, [one, two, few, many]: readonly [string, string, string, string]) {
  if (n === 1) return one;
  if (n === 2) return two;
  const rest = n % 100;
  return `${n} ${rest >= 3 && rest <= 10 ? few : many}`;
}

export const AR_NOUNS = {
  minute: ['دقيقة واحدة', 'دقيقتين', 'دقائق', 'دقيقة'],
  hour: ['ساعة واحدة', 'ساعتين', 'ساعات', 'ساعة'],
  day: ['يوم واحد', 'يومين', 'أيام', 'يومًا'],
  section: ['قسم واحد', 'قسمين', 'أقسام', 'قسمًا'],
} as const;

/** Locale for numbers, dates and letter case. Arabic keeps Western digits, as the website does. */
export function locale() {
  const current = lang();
  return current === 'tr' ? 'tr-TR' : current === 'ar' ? 'ar-u-nu-latn' : 'en-US';
}

/** Upper case that respects Turkish letters (i → İ). Use it for kickers and mono labels. */
export function upper(text: string) {
  return text.toLocaleUpperCase(locale());
}

/** First letter in upper case, the rest unchanged. */
export function capitalize(text: string) {
  return text.charAt(0).toLocaleUpperCase(locale()) + text.slice(1);
}
