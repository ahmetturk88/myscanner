import { reloadAppAsync } from 'expo';
import * as SecureStore from 'expo-secure-store';
import { Platform } from 'react-native';

import { applyDirection, directionPending } from '@/lib/direction';
import type { Language } from '@/lib/settings';

const TRIED = 'myscanner.direction-tried';

/**
 * When the chosen language needs the other reading direction (Arabic on a first start, or a new choice in
 * Settings), set it and restart the app once so the layout follows at once. True when a restart was asked for.
 * The language it was tried for is remembered, so a phone that refuses the change is never restarted twice.
 */
export async function settleDirection(language: Language) {
  if (Platform.OS === 'web') return false;
  try {
    if (!directionPending(language)) {
      await SecureStore.deleteItemAsync(TRIED);
      return false;
    }
    if ((await SecureStore.getItemAsync(TRIED)) === language) return false;
    await SecureStore.setItemAsync(TRIED, language);
    applyDirection(language);
    await reloadAppAsync('Apply the reading direction of the chosen language');
    return true;
  } catch {
    return false;
  }
}
