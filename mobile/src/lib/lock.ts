/**
 * App lock: the phone's own fingerprint, face or screen lock (PIN, pattern, password) before the app shows anything.
 * Nothing is stored by MyScanner: Android checks it and only answers yes or no.
 */
import * as LocalAuthentication from 'expo-local-authentication';
import { Platform } from 'react-native';

import { t } from '@/lib/i18n';

/** True when the phone has a fingerprint, a face or at least a screen lock set up. */
export async function canLock() {
  if (Platform.OS === 'web') return false;
  try {
    return (await LocalAuthentication.getEnrolledLevelAsync()) !== LocalAuthentication.SecurityLevel.NONE;
  } catch {
    return false;
  }
}

export async function unlock() {
  try {
    const result = await LocalAuthentication.authenticateAsync({
      promptMessage: t('Unlock MyScanner'), cancelLabel: t('Cancel'), disableDeviceFallback: false,
    });
    return result.success;
  } catch {
    return false;
  }
}
