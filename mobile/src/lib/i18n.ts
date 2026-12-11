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
  const text = DICTIONARIES[lang()]?.[english] ?? english;
  if (!vars) return text;
  return text.replace(/\{(\w+)\}/g, (match, name: string) => (name in vars ? String(vars[name]) : match));
}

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
