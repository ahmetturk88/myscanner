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
