import { useState } from 'react';
import { StyleSheet, Text, View } from 'react-native';
import Animated from 'react-native-reanimated';

import { Icon, type IconName } from '@/components/icon';
import { enter } from '@/components/motion';
import { Screen } from '@/components/screen';
import { Button, ErrorText, Muted } from '@/components/ui';
import { SITE } from '@/lib/api';
import { lang, t } from '@/lib/i18n';
import { openLink } from '@/lib/open-link';
import { colors, fonts } from '@/lib/theme';

/** MyScanner Business (İşletme in Turkish), introduced in the app; it is set up and used on the website for now. */
export default function Business() {
  const [error, setError] = useState<string | null>(null);
  const points: [IconName, string, string][] = [
    ['mail', t('Email and domain security'), t('We check your domain’s email protection (SPF, DMARC), its certificate and the spam blocklists automatically, every day and every week.')],
    ['bell', t('Alerts when something changes'), t('Your site goes down, a certificate is about to expire or a record changes: you hear about it by email or Telegram.')],
    ['globe', t('Look-alike domains'), t('We look for new names that resemble yours and could be used to imitate your company.')],
    ['doc', t('A monthly report'), t('A short report for you and your team, with what changed and what to fix first.')],
  ];
  const open = () => {
    setError(null);
    openLink(`${SITE}/isletme${lang() === 'tr' ? '?lang=tr' : '?lang=en'}`).catch((e: any) => setError(e?.message ?? null));
  };
  return (
    <Screen back title={t('MyScanner Business')} eyebrow={t('For businesses')} largeTitle={t('Protect your company’s domain.')}
      subtitle={t('Free early access. You set it up and use it on the website, with the same account.')}>
      {points.map(([icon, title, detail], i) => (
        <Animated.View key={title} entering={enter(i + 1)} style={s.card}>
          <View style={s.icon}><Icon name={icon} size={20} color={colors.cyan} /></View>
          <View style={{ flex: 1, gap: 4 }}>
            <Text style={s.title}>{title}</Text>
            <Text style={s.detail}>{detail}</Text>
          </View>
        </Animated.View>
      ))}
      <Animated.View entering={enter(6)} style={{ gap: 10 }}>
        <Button label={t('Open MyScanner Business')} icon="external" onPress={open} />
        <ErrorText>{error}</ErrorText>
        <Muted>{t('Only domains you prove are yours are checked. The app will manage it too in a later version.')}</Muted>
      </Animated.View>
    </Screen>
  );
}

const s = StyleSheet.create({
  card: { flexDirection: 'row', gap: 14, padding: 16, borderRadius: 20, borderWidth: 1, borderColor: colors.line, backgroundColor: 'rgba(14,24,37,.9)' },
  icon: { width: 42, height: 42, borderRadius: 14, alignItems: 'center', justifyContent: 'center', backgroundColor: 'rgba(119,220,255,.08)',
    borderWidth: 1, borderColor: 'rgba(119,220,255,.2)' },
  title: { color: colors.text, fontSize: 16, fontFamily: fonts.bold },
  detail: { color: colors.soft, fontSize: 14, lineHeight: 21, fontFamily: fonts.regular },
});
