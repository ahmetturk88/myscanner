/**
 * expo-notifications, when this build has it. Expo Go (SDK 53 and later) can't load it on Android: importing it
 * throws and stopped the whole app. In Expo Go the app runs without reminders or "report ready" notes; the real app
 * (EAS build) has them.
 */
import Constants, { ExecutionEnvironment } from 'expo-constants';
import type * as NotificationsModule from 'expo-notifications';

export const notificationsAvailable = Constants.executionEnvironment !== ExecutionEnvironment.StoreClient;

// eslint-disable-next-line @typescript-eslint/no-require-imports
export const Notifications: typeof NotificationsModule | null = notificationsAvailable ? require('expo-notifications') : null;

/** The notification the user last tapped, or null (always null where notifications aren't available). */
export const useLastNotificationResponse: () => NotificationsModule.NotificationResponse | null | undefined =
  Notifications ? Notifications.useLastNotificationResponse : () => null;
