/**
 * The screenshot a message check read, kept ON THIS PHONE ONLY so the reader can see what they checked, after the
 * check and from the history. The server never keeps it (it reads the text and deletes the image). Each copy is named
 * by its saved report and goes with it: deleting the report, clearing the history or signing out removes it.
 */
import { Directory, File, Paths } from 'expo-file-system';
import { Platform } from 'react-native';

const folder = () => new Directory(Paths.document, 'checked-screenshots');
const fileFor = (reportId: number) => new File(folder(), `${Math.trunc(reportId)}.img`);

export async function keepShot(reportId: unknown, uri: string) {
  if (Platform.OS === 'web' || typeof reportId !== 'number' || !Number.isSafeInteger(reportId) || reportId <= 0) return;
  try {
    const dir = folder();
    if (!dir.exists) dir.create({ intermediates: true });
    const target = fileFor(reportId);
    if (target.exists) target.delete();
    await new File(uri).copy(target);
  } catch {
    // only a convenience: the report is saved either way
  }
}

/** The local copy's uri for this report, or null (checked on another phone, or deleted). */
export function shotFor(reportId: number): string | null {
  if (Platform.OS === 'web') return null;
  try {
    const file = fileFor(reportId);
    return file.exists ? file.uri : null;
  } catch {
    return null;
  }
}

export function dropShot(reportId: number) {
  if (Platform.OS === 'web') return;
  try { const file = fileFor(reportId); if (file.exists) file.delete(); } catch { /* nothing to remove */ }
}

/** Every kept screenshot: when the whole history is deleted, or on sign-out. */
export function dropAllShots() {
  if (Platform.OS === 'web') return;
  try { const dir = folder(); if (dir.exists) dir.delete(); } catch { /* nothing to remove */ }
}
