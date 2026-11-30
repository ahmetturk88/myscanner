import { Image } from 'expo-image';
import { useState } from 'react';
import { Modal, Pressable, StyleSheet, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { Icon } from '@/components/icon';
import { PressableScale } from '@/components/motion';
import { t } from '@/lib/i18n';
import { colors, fonts } from '@/lib/theme';

/** "Show the screenshot we checked": a small button, a thumbnail, and the whole picture on a tap. From this phone only. */
export function ShotButton({ uri }: { uri: string }) {
  const [open, setOpen] = useState(false);
  const [full, setFull] = useState(false);
  const insets = useSafeAreaInsets();
  return (
    <View style={{ gap: 10 }}>
      <PressableScale accessibilityLabel={open ? t('Hide the screenshot') : t('Show the screenshot we checked')} onPress={() => setOpen(!open)} style={s.button}>
        <Icon name="image" size={16} color={colors.cyan} />
        <Text style={s.label}>{open ? t('Hide the screenshot') : t('Show the screenshot we checked')}</Text>
        <Icon name="chevron" size={14} color={colors.faint} />
      </PressableScale>
      {open ? (
        <Pressable accessibilityRole="imagebutton" accessibilityLabel={t('Open the screenshot full size')} onPress={() => setFull(true)}>
          <Image source={{ uri }} style={s.thumb} contentFit="cover" contentPosition="top" />
          <Text style={s.note}>{t('Kept only on this phone. Tap to see it full size.')}</Text>
        </Pressable>
      ) : null}
      <Modal visible={full} animationType="fade" onRequestClose={() => setFull(false)} transparent statusBarTranslucent>
        <View style={[s.backdrop, { paddingTop: insets.top + 8, paddingBottom: insets.bottom + 8 }]}>
          <Pressable accessibilityLabel={t('Close')} onPress={() => setFull(false)} style={s.close}><Icon name="close" color="#fff" /></Pressable>
          <Image source={{ uri }} style={{ flex: 1 }} contentFit="contain" />
        </View>
      </Modal>
    </View>
  );
}

const s = StyleSheet.create({
  button: { flexDirection: 'row', alignItems: 'center', gap: 8, alignSelf: 'flex-start', paddingVertical: 9, paddingHorizontal: 14,
    borderRadius: 999, borderWidth: 1, borderColor: 'rgba(119,220,255,.3)', backgroundColor: 'rgba(119,220,255,.06)' },
  label: { color: colors.text, fontSize: 13.5, fontFamily: fonts.semibold },
  thumb: { width: '100%', height: 220, borderRadius: 18, borderWidth: 1, borderColor: colors.line, backgroundColor: '#0b1422' },
  note: { color: colors.faint, fontSize: 12, marginTop: 6, fontFamily: fonts.regular },
  backdrop: { flex: 1, backgroundColor: 'rgba(2,6,12,.96)', paddingHorizontal: 12, gap: 8 },
  close: { alignSelf: 'flex-end', width: 44, height: 44, borderRadius: 22, alignItems: 'center', justifyContent: 'center', backgroundColor: 'rgba(255,255,255,.08)' },
});
