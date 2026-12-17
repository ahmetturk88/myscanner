/**
 * The "What happened?" guides (#141). Their text comes from the server (/help), in the app's language,
 * so it can be corrected without a new app build. Ticks on the steps stay on this phone only.
 */
import * as SecureStore from 'expo-secure-store';
import { Platform } from 'react-native';

import { request } from '@/lib/api';
import { lang } from '@/lib/i18n';

export type HelpBranch = { label: string; steps: string[] };
export type HelpSection = { heading: string; steps?: string[]; branches?: HelpBranch[] };
export type HelpGuide = { slug: string; icon: string; title: string; summary: string; sections: HelpSection[]; avoid: string[]; tools: string[] };
export type HelpIndex = { title: string; intro: string; calm: string; checklist_note: string; clear: string; read: string;
  avoid: string; tools: string; others: string; back: string; report_link: string };
export type HelpList = { index: HelpIndex; guides: Pick<HelpGuide, 'slug' | 'icon' | 'title' | 'summary'>[] };

const SLUG = /^[a-z-]{1,40}$/;
const lists = new Map<string, Promise<HelpList>>();

/** The guide list in the app's language, asked once per language while the app runs. */
export function loadGuides(): Promise<HelpList> {
  const code = lang();
  let list = lists.get(code);
  if (!list) {
    list = request<HelpList>(`/help?lang=${code}`);
    list.catch(() => lists.delete(code));  // a failed load is asked again next time
    lists.set(code, list);
  }
  return list;
}

export async function loadGuide(slug: string): Promise<{ index: HelpIndex; guide: HelpGuide; tools: Record<string, string> }> {
  if (!SLUG.test(slug)) throw new Error('unknown guide');
  return request(`/help/${slug}?lang=${lang()}`);
}

/** A guide's title once the list has loaded, for the assistant's buttons; null before that. */
const titles = new Map<string, string>();
export function rememberTitles(list: HelpList) {
  titles.clear();
  for (const guide of list.guides) titles.set(guide.slug, guide.title);
}
export function guideTitle(slug: string) {
  return titles.get(slug) ?? null;
}

// ---------------------------------------------------------------- ticks, on this phone only

const key = (slug: string) => `myscanner.help.${slug}`;
const store = Platform.OS === 'web'
  ? { get: async (k: string) => globalThis.localStorage?.getItem(k) ?? null, set: async (k: string, v: string) => globalThis.localStorage?.setItem(k, v),
      remove: async (k: string) => globalThis.localStorage?.removeItem(k) }
  : { get: (k: string) => SecureStore.getItemAsync(k), set: (k: string, v: string) => SecureStore.setItemAsync(k, v),
      remove: (k: string) => SecureStore.deleteItemAsync(k) };

export async function loadTicks(slug: string): Promise<string[]> {
  if (!SLUG.test(slug)) return [];
  try {
    const value = JSON.parse((await store.get(key(slug))) || '[]');
    return Array.isArray(value) ? value.filter((v) => typeof v === 'string').slice(0, 200) : [];
  } catch {
    return [];
  }
}

export async function saveTicks(slug: string, ticks: string[]) {
  if (!SLUG.test(slug)) return;
  try {
    if (ticks.length) await store.set(key(slug), JSON.stringify(ticks));
    else await store.remove(key(slug));
  } catch { /* not saved: the ticks last while the screen is open */ }
}
