/**
 * "Your report is ready": a notification when a check finishes while the app is in the background.
 * Made on the phone itself (no push token, nothing sent anywhere), and it never says what was checked or the
 * result, because the lock screen shows it to anyone. A tap opens the history.
 */
import { Notifications } from '@/lib/notifications';
import { AppState, Platform } from 'react-native';

import { t } from '@/lib/i18n';
import { getSettings } from '@/lib/settings';

const CHANNEL = 'check-results';

/** Asks for permission (only after the user turned the setting on). */
export async function allowResultNotifications() {
  if (Platform.OS === 'web' || !Notifications) return false;
  if (Platform.OS === 'android') {
    await Notifications.setNotificationChannelAsync(CHANNEL, {
      name: t('Finished checks'), description: t('A note when a check finishes while you are in another app.'),
      importance: Notifications.AndroidImportance.DEFAULT,
    });
  }
  const current = await Notifications.getPermissionsAsync();
  if (current.granted) return true;
  if (!current.canAskAgain) return false;
  return (await Notifications.requestPermissionsAsync()).granted;
}

export async function notifyIfAway() {
  try {
    if (Platform.OS === 'web' || !Notifications || !getSettings().notifyDone || AppState.currentState === 'active') return;
    if (!(await Notifications.getPermissionsAsync()).granted) return;
    await Notifications.scheduleNotificationAsync({
      content: { title: t('Your report is ready'), body: t('Open MyScanner to see the result.'), data: { route: '/history' } },
      trigger: Platform.OS === 'android' ? { channelId: CHANNEL } : null,
    });
  } catch {
    // a missed note never breaks the check
  }
}
