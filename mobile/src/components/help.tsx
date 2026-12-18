import { StyleSheet } from 'react-native';

import { type IconName } from '@/components/icon';
import { colors, fonts } from '@/lib/theme';

/** The guide's icon name from the server, or a shield when the app has no such icon. */
const ICONS: Record<string, IconName> = { send: 'send', link: 'link', phone: 'alert', user: 'user', key: 'key', shield: 'shield' };
export const guideIcon = (name: string): IconName => ICONS[name] ?? 'shield';

export const helpStyles = StyleSheet.create({
  calm: { padding: 14, borderRadius: 14, borderWidth: 1, borderColor: 'rgba(94,234,212,.3)', backgroundColor: 'rgba(94,234,212,.06)' },
  calmText: { color: colors.text, fontSize: 14.5, lineHeight: 22, fontFamily: fonts.regular },
  card: { flexDirection: 'row', alignItems: 'center', gap: 14, padding: 16, borderRadius: 16, borderWidth: 1, borderColor: colors.line, backgroundColor: 'rgba(16,35,58,.6)' },
  icon: { width: 42, height: 42, borderRadius: 12, alignItems: 'center', justifyContent: 'center', backgroundColor: 'rgba(119,220,255,.1)' },
  title: { color: colors.text, fontSize: 15.5, lineHeight: 22, fontFamily: fonts.bold },
  detail: { color: colors.muted, fontSize: 13.5, lineHeight: 20, fontFamily: fonts.regular },
  section: { gap: 10 },
  heading: { color: colors.text, fontSize: 18, lineHeight: 26, fontFamily: fonts.bold },
  step: { flexDirection: 'row', alignItems: 'flex-start', gap: 12, padding: 12, borderRadius: 12, borderWidth: 1, borderColor: 'rgba(145,188,220,.16)' },
  box: { width: 22, height: 22, marginTop: 1, borderRadius: 6, borderWidth: 1.5, borderColor: '#5eead4', alignItems: 'center', justifyContent: 'center' },
  boxOn: { backgroundColor: '#5eead4' },
  stepText: { flex: 1, color: colors.text, fontSize: 15, lineHeight: 23, fontFamily: fonts.regular },
  stepDone: { color: colors.faint, textDecorationLine: 'line-through' },
  branch: { borderRadius: 14, borderWidth: 1, borderColor: 'rgba(145,188,220,.22)', overflow: 'hidden' },
  branchHead: { flexDirection: 'row', alignItems: 'center', gap: 10, padding: 14 },
  branchLabel: { flex: 1, color: colors.text, fontSize: 15, lineHeight: 22, fontFamily: fonts.bold },
  branchBody: { gap: 8, paddingHorizontal: 10, paddingBottom: 12 },
  avoid: { flexDirection: 'row', alignItems: 'flex-start', gap: 10 },
  note: { color: colors.faint, fontSize: 13, lineHeight: 19, fontFamily: fonts.regular },
});

