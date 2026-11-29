import { useEffect, useRef, useState } from 'react';
import { AppState, StyleSheet, Text, View } from 'react-native';

import { Icon } from '@/components/icon';
import { Button } from '@/components/ui';
import { t } from '@/lib/i18n';
import { unlock } from '@/lib/lock';
import { useSettings } from '@/lib/settings';
import { colors, fonts } from '@/lib/theme';

/** Away this long, and the lock comes back (switching apps for a moment doesn't ask again). */
const GRACE_MS = 30_000;

/** Covers the whole app until the phone's fingerprint, face or screen lock says yes. */
export function LockGate() {
  const { appLock } = useSettings();
  const [locked, setLocked] = useState(appLock);
  const left = useRef<number | null>(null);
  const asking = useRef(false);

  const ask = async () => {
    if (asking.current) return;
    asking.current = true;
    try { if (await unlock()) setLocked(false); } finally { asking.current = false; }
  };

  useEffect(() => {
    if (!appLock) return;
    const sub = AppState.addEventListener('change', (state) => {
      if (state === 'background') left.current = Date.now();
      if (state === 'active' && left.current !== null && Date.now() - left.current > GRACE_MS) setLocked(true);
    });
    return () => sub.remove();
  }, [appLock]);

  useEffect(() => { if (appLock && locked) ask(); }, [appLock, locked]);

  if (!appLock || !locked) return null;
  return (
    <View style={[StyleSheet.absoluteFill, s.wrap]}>
      <View style={s.icon}><Icon name="lock" size={34} color={colors.cyan} /></View>
      <Text style={s.title}>{t('MyScanner is locked')}</Text>
      <Text style={s.text}>{t('Use your fingerprint or your phone’s screen lock to open it.')}</Text>
      <View style={{ alignSelf: 'stretch' }}><Button label={t('Unlock')} icon="lock" onPress={ask} /></View>
    </View>
  );
}

const s = StyleSheet.create({
  wrap: { zIndex: 1000, elevation: 1000, backgroundColor: colors.bg, alignItems: 'center', justifyContent: 'center', gap: 14, padding: 32 },
  icon: { width: 80, height: 80, borderRadius: 26, alignItems: 'center', justifyContent: 'center', backgroundColor: 'rgba(119,220,255,.08)',
    borderWidth: 1, borderColor: 'rgba(119,220,255,.3)' },
  title: { color: colors.text, fontSize: 22, fontFamily: fonts.bold },
  text: { color: colors.soft, fontSize: 15, lineHeight: 22, textAlign: 'center', fontFamily: fonts.regular },
});
