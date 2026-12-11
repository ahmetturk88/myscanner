/**
 * Password check on this phone, the same way the website does it (static/password_workspace.js):
 * - strength is estimated here with zxcvbn 4.4.2 (the same file the website loads);
 * - the leak check sends only the first five characters of the password's SHA-1 hash straight to
 *   Have I Been Pwned, with padding, and compares the rest here;
 * - MyScanner receives only the results: length, strength rank, guesses, pattern kinds, leak count.
 * The password and its hash never reach MyScanner.
 */
import * as Crypto from 'expo-crypto';

import words from '@/lib/password-words.json';

const KINDS = new Set(['dictionary', 'spatial', 'repeat', 'sequence', 'regex', 'date']);

export type PasswordSummary = {
  length: number;
  rank: number | null;
  guesses_log10: number | null;
  patterns: string[];
  pwned: { status: 'found'; count: number } | { status: 'not_found' | 'unavailable' | 'skipped' };
};

type Match = { pattern: string; dictionary_name?: string; matched_word?: string };

/** zxcvbn is about 800 kB; it is loaded the first time a password is checked, not when the app starts. */
function zxcvbn(password: string, inputs: string[]): { score: number; guesses_log10: number; sequence: Match[] } {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const estimate = require('zxcvbn') as (p: string, i?: string[]) => { score: number; guesses_log10: number; sequence: Match[] };
  return estimate(password, inputs);
}

export function estimate(password: string, hints: string[]) {
  const personal = new Set(hints.map((h) => String(h).toLowerCase()).filter((h) => h.length >= 3));
  const result = zxcvbn(password, [...personal, ...words.turkish]);
  const patterns = new Set<string>();
  for (const match of result.sequence || []) {
    let kind = match.pattern;
    if (kind === 'dictionary' && match.dictionary_name === 'user_inputs') {
      kind = personal.has(String(match.matched_word || '').toLowerCase()) ? 'personal' : 'turkish';
    }
    if (KINDS.has(kind) || kind === 'turkish' || kind === 'personal') patterns.add(kind);
  }
  return { rank: result.score, guesses_log10: Math.round(result.guesses_log10 * 100) / 100, patterns: [...patterns].sort() };
}

export async function breach(password: string, fetchFn: typeof fetch = fetch): Promise<PasswordSummary['pwned']> {
  try {
    const hash = (await Crypto.digestStringAsync(Crypto.CryptoDigestAlgorithm.SHA1, password)).toUpperCase();
    const prefix = hash.slice(0, 5);
    const suffix = hash.slice(5);
    const response = await fetchFn(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: { 'Add-Padding': 'true' }, credentials: 'omit', cache: 'no-store',
    });
    if (!response.ok) return { status: 'unavailable' };
    for (const line of (await response.text()).split('\n')) {
      const [tail, count] = line.trim().split(':');
      if (tail && tail.toUpperCase() === suffix) {
        const n = parseInt(count, 10);
        return n > 0 ? { status: 'found', count: n } : { status: 'not_found' };
      }
    }
    return { status: 'not_found' };
  } catch {
    return { status: 'unavailable' };
  }
}

/** What is sent to MyScanner: results only. */
export async function measurePassword(password: string, hints: string[] = []): Promise<PasswordSummary> {
  const local = estimate(password, hints);
  return {
    length: Math.min(128, Array.from(password).length),
    rank: local.rank,
    guesses_log10: local.guesses_log10,
    patterns: local.patterns,
    pwned: await breach(password),
  };
}
