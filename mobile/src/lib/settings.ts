/**
 * App preferences, kept on the device. Small and synchronous to read: the
 * values load once at start-up and every screen subscribes to changes.
 */
import * as SecureStore from 'expo-secure-store';
import { useSyncExternalStore } from 'react';
import { Platform } from 'react-native';

export type Language = 'en' | 'tr' | 'ar';
export type Settings = {
  /** Vibration on results, taps and errors. */
  haptics: boolean;
  /** Open "Full technical evidence" by default (for technical users). */
  evidenceOpen: boolean;
  /** English and Turkish ship today; Arabic is listed as coming soon. */
  language: Language;
  /** The newest app build the user chose to update later; its prompt is not shown again. */
  skippedBuild: number;
  /** The oldest build the server last said it supports, so start-up needn't wait for it. */
  minBuild: number;
  /** The message check's simple view: large text, one short answer and a way to ask family. */
  simpleView: boolean;
  /** Safety reminders three times a day (lib/reminders.ts); off until the user turns them on. */
  reminders: boolean;
  /** Whether the reminders card was already shown, so it is offered once. */
  remindersAsked: boolean;
  /** Ask for the fingerprint or the phone's screen lock when the app opens (lib/lock.ts). */
  appLock: boolean;
  /** Message checks start as fully private (no AI at all). */
  privateByDefault: boolean;
  /** Offer to check a link the user copied, when the app opens. Off by default: it reads the clipboard. */
  clipboardSuggest: boolean;
  /** A notification when a check finishes while the app is in the background (lib/notify-done.ts). */
  notifyDone: boolean;
};

const KEY = 'myscanner.settings';
const DEFAULTS: Settings = { haptics: true, evidenceOpen: false, language: 'en', skippedBuild: 0, minBuild: 0, simpleView: false, reminders: false, remindersAsked: false,
  appLock: false, privateByDefault: false, clipboardSuggest: false, notifyDone: false };

/** The phone's own language on a first start: Turkish and Arabic phones start in their language, others in English. */
function phoneLanguage(): Language {
  try {
    const phone = Intl.DateTimeFormat().resolvedOptions().locale.toLowerCase();
    return phone.startsWith('tr') ? 'tr' : phone.startsWith('ar') ? 'ar' : 'en';
  } catch {
    return 'en';
  }
}
let current: Settings = DEFAULTS;
/** False until the saved settings have been read (the first screen waits for it). */
let ready = false;
const listeners = new Set<() => void>();

const store = Platform.OS === 'web'
  ? { get: async () => globalThis.localStorage?.getItem(KEY) ?? null, set: async (v: string) => globalThis.localStorage?.setItem(KEY, v) }
  : { get: () => SecureStore.getItemAsync(KEY), set: (v: string) => SecureStore.setItemAsync(KEY, v) };

export async function loadSettings() {
  try {
    const saved = JSON.parse((await store.get()) || '{}');
    current = {
      haptics: typeof saved.haptics === 'boolean' ? saved.haptics : DEFAULTS.haptics,
      evidenceOpen: typeof saved.evidenceOpen === 'boolean' ? saved.evidenceOpen : DEFAULTS.evidenceOpen,
      language: saved.language === 'tr' || saved.language === 'en' || saved.language === 'ar' ? saved.language : phoneLanguage(),
      skippedBuild: Number.isInteger(saved.skippedBuild) ? saved.skippedBuild : 0,
      minBuild: Number.isInteger(saved.minBuild) ? saved.minBuild : 0,
      simpleView: saved.simpleView === true,
      reminders: saved.reminders === true,
      remindersAsked: saved.remindersAsked === true,
      appLock: saved.appLock === true,
      privateByDefault: saved.privateByDefault === true,
      clipboardSuggest: saved.clipboardSuggest === true,
      notifyDone: saved.notifyDone === true,
    };
  } catch {
    current = { ...DEFAULTS, language: phoneLanguage() };
  }
  ready = true;
  listeners.forEach((l) => l());
}

export function getSettings() {
  return current;
}

export function updateSettings(change: Partial<Settings>) {
  current = { ...current, ...change };
  listeners.forEach((l) => l());
  store.set(JSON.stringify(current)).catch(() => {});
}

const subscribe = (listener: () => void) => { listeners.add(listener); return () => { listeners.delete(listener); }; };

export function useSettings() {
  return useSyncExternalStore(subscribe, getSettings, getSettings);
}

const isReady = () => ready;

/** True once loadSettings() has finished. */
export function useSettingsReady() {
  return useSyncExternalStore(subscribe, isReady, isReady);
}
