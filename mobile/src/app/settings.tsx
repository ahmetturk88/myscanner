import Constants from 'expo-constants';
import { router } from 'expo-router';
import { useEffect, useState } from 'react';
import { Alert, Platform, StyleSheet, Switch, Text, View } from 'react-native';

import { Icon, type IconName } from '@/components/icon';
import { PressableScale } from '@/components/motion';
import { Screen } from '@/components/screen';
import { api, SITE } from '@/lib/api';
import * as Haptics from '@/lib/haptics';
import { lang, t, upper } from '@/lib/i18n';
import { openLink } from '@/lib/open-link';
import { canLock, unlock } from '@/lib/lock';
import { allowResultNotifications } from '@/lib/notify-done';
import { dropAllShots } from '@/lib/shots';
import { setReminders } from '@/lib/reminders';
import { type Language, updateSettings, useSettings } from '@/lib/settings';
import { colors, fonts } from '@/lib/theme';
import { applyDirection, directionPending } from '@/lib/direction';

const languages = (): { code: Language; name: string; native: string; ready: boolean }[] => [
  { code: 'en', name: t('English'), native: 'English', ready: true },
  { code: 'tr', name: t('Turkish'), native: 'Türkçe', ready: true },
  { code: 'ar', name: t('Arabic'), native: 'العربية', ready: true },
];

/** Switch the language. The app redraws from its first screen, so come back here. */
function choose(code: Language) {
  updateSettings({ language: code });
  applyDirection(code);
  setTimeout(() => router.navigate('/settings'), 0);
}

// No entrance animations here: a short, static list opens fastest while the screen slides in.
function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <View style={{ gap: 8 }}>
      <Text style={s.section}>{upper(title)}</Text>
      <View style={s.card}>{children}</View>
    </View>
  );
}

function Toggle({ icon, label, hint, value, onChange, last }: { icon: IconName; label: string; hint: string; value: boolean; onChange: (v: boolean) => void; last?: boolean }) {
  return (
    <View style={[s.row, !last && s.line]}>
      <View style={s.icon}><Icon name={icon} size={17} color={colors.cyan} /></View>
      <View style={{ flex: 1, gap: 2 }}>
        <Text style={s.label}>{label}</Text>
        <Text style={s.hint}>{hint}</Text>
      </View>
      <Switch value={value} onValueChange={(v) => { onChange(v); if (v) Haptics.selectionAsync().catch(() => {}); }}
        trackColor={{ false: '#22344a', true: 'rgba(94,234,212,.55)' }} thumbColor={value ? colors.teal : '#93a7bf'} />
    </View>
  );
}

function Link({ icon, label, path, last }: { icon: IconName; label: string; path: string; last?: boolean }) {
  // Open the page in the app's language (the Turkish privacy page is the KVKK notice).
  return (
    <PressableScale scale={0.98} onPress={() => openLink(`${SITE}${path}?lang=${lang()}`)} style={[s.row, !last && s.line]}>
      <View style={s.icon}><Icon name={icon} size={17} color={colors.cyan} /></View>
      <Text style={[s.label, { flex: 1 }]}>{label}</Text>
      <Icon name="external" size={15} color={colors.faint} />
    </PressableScale>
  );
}

/** Turning the lock on or off asks for the fingerprint or screen lock first, so nobody else can switch it off. */
async function toggleLock(on: boolean) {
  if (on && !(await canLock())) {
    Alert.alert(t('Set up a screen lock first'), t('Add a fingerprint, face or PIN in your phone’s settings, then turn this on.'));
    return;
  }
  if (await unlock()) updateSettings({ appLock: on });
}

async function toggleNotify(on: boolean) {
  if (!on) { updateSettings({ notifyDone: false }); return; }
  if (await allowResultNotifications().catch(() => false)) updateSettings({ notifyDone: true });
  else Alert.alert(t('Notifications are off'), t('Allow notifications for MyScanner in your phone’s settings, then try again.'));
}

const KEEP = (): { days: number | null; label: string }[] => [
  { days: null, label: t('Standard') }, { days: 30, label: t('30 days') }, { days: 90, label: t('90 days') }, { days: 365, label: t('1 year') },
];

/** How long the history is kept, and deleting all of it. Kept on the server, so it applies to the website too. */
function HistorySection() {
  const [days, setDays] = useState<number | null | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => { api.historySettings().then((d) => setDays(d.days)).catch((e: any) => setError(e.message)); }, []);
  const choose = (value: number | null) => {
    const before = days;
    setDays(value); setError(null);
    api.setHistoryDays(value).catch((e: any) => { setDays(before); setError(e.message); });
  };
  const clear = () => Alert.alert(t('Delete all your history?'), t('Every report from every tool is deleted, on the website too. This can’t be undone.'), [
    { text: t('Cancel'), style: 'cancel' },
    { text: t('Delete'), style: 'destructive', onPress: () => {
      api.clearHistory().then((d) => { dropAllShots(); Alert.alert(t('History deleted'), t('{n} reports were deleted.', { n: d.deleted })); }).catch((e: any) => setError(e.message));
    } },
  ]);
  const OPTIONS = KEEP();
  return (
    <Section title={t('History')}>
      <View style={[s.row, s.line, { flexDirection: 'column', alignItems: 'stretch', gap: 10 }]}>
        <View style={{ gap: 2 }}>
          <Text style={s.label}>{t('Delete reports automatically after')}</Text>
          <Text style={s.hint}>{t('Standard: link and website reports stay; other tools’ reports go after a year.')}</Text>
        </View>
        <View style={{ flexDirection: 'row', flexWrap: 'wrap', gap: 8 }}>
          {OPTIONS.map((o) => {
            const on = days === o.days;
            return (
              <PressableScale key={String(o.days)} disabled={days === undefined} accessibilityLabel={o.label}
                onPress={() => { if (!on) choose(o.days); }} style={[s.chip, on && s.chipOn]}>
                <Text style={[s.chipText, on && { color: colors.text }]}>{o.label}</Text>
              </PressableScale>
            );
          })}
        </View>
        {error ? <Text style={[s.hint, { color: colors.red }]}>{error}</Text> : null}
      </View>
      <PressableScale scale={0.98} onPress={clear} style={s.row}>
        <View style={[s.icon, { borderColor: 'rgba(248,113,113,.35)', backgroundColor: 'rgba(248,113,113,.07)' }]}><Icon name="trash" size={17} color={colors.red} /></View>
        <Text style={[s.label, { flex: 1, color: '#fca5a5' }]}>{t('Delete all history')}</Text>
      </PressableScale>
    </Section>
  );
}

export default function SettingsScreen() {
  const settings = useSettings();
  const LANGUAGES = languages();
  return (
    <Screen back title={t('Settings')} eyebrow={t('Preferences')} largeTitle={t('Settings')} subtitle={t('Saved on this phone, except how long your history is kept.')}>
      <Section title={t('Language')}>
        {LANGUAGES.map((lang, i) => {
          const selected = settings.language === lang.code;
          return (
            <PressableScale key={lang.code} scale={0.98} disabled={!lang.ready} accessibilityLabel={lang.name}
              onPress={() => { if (!selected) choose(lang.code); }} style={[s.row, i < LANGUAGES.length - 1 && s.line, !lang.ready && { opacity: 0.55 }]}>
              <View style={[s.radio, selected && { borderColor: colors.teal }]}>{selected ? <View style={s.radioDot} /> : null}</View>
              <View style={{ flex: 1, gap: 2 }}>
                <Text style={[s.label, { writingDirection: lang.code === 'ar' ? 'rtl' : 'ltr' }]}>{lang.native}</Text>
                {lang.native !== lang.name ? <Text style={s.hint}>{lang.name}</Text> : null}
              </View>
              {!lang.ready ? <View style={s.soon}><Text style={s.soonText}>{t('COMING SOON')}</Text></View> : null}
            </PressableScale>
          );
        })}
      </Section>
      <Text style={[s.hint, { marginTop: -6, paddingHorizontal: 4 }]}>
        {t('Your choice switches the whole app, reports included. The AI assistant answers in the language you write in.')}
      </Text>
      {directionPending(settings.language) ? (
        <View style={s.notice}><Text style={[s.label, { color: colors.text }]}>{t('Close MyScanner and open it again to turn the layout to the new reading direction.')}</Text></View>
      ) : null}

      <Section title={t('Experience')}>
        <Toggle icon="vibrate" label={t('Vibration')} hint={t('A short buzz when a result arrives and on taps.')}
          value={settings.haptics} onChange={(v) => updateSettings({ haptics: v })} />
        <Toggle icon="code" label={t('Show technical evidence')} hint={t('Open the full evidence under every report by default.')}
          value={settings.evidenceOpen} onChange={(v) => updateSettings({ evidenceOpen: v })} last={Platform.OS === 'web'} />
        {Platform.OS !== 'web' ? (
          <Toggle icon="bell" label={t('Safety reminders')} hint={t('Three short tips a day: morning, afternoon and evening. Never at night.')}
            value={settings.reminders} onChange={(v) => { setReminders(v).catch(() => {}); }} />
        ) : null}
        {Platform.OS !== 'web' ? (
          <Toggle icon="bell" label={t('When a check finishes')} hint={t('A notification if you left the app while it was checking. It never says what you checked.')}
            value={settings.notifyDone} onChange={(v) => { toggleNotify(v).catch(() => {}); }} last />
        ) : null}
      </Section>

      <Section title={t('Security and privacy')}>
        {Platform.OS !== 'web' ? (
          <Toggle icon="lock" label={t('App lock')} hint={t('Ask for your fingerprint or the phone’s screen lock when MyScanner opens.')}
            value={settings.appLock} onChange={(v) => { toggleLock(v).catch(() => {}); }} />
        ) : null}
        <Toggle icon="shield" label={t('Private message checks')} hint={t('Message checks start as fully private: no AI, only our rules and link scans. You can still change it per check.')}
          value={settings.privateByDefault} onChange={(v) => updateSettings({ privateByDefault: v })} />
        <Toggle icon="paste" label={t('Offer to check copied links')} hint={t('When you open the app, a link you copied is offered for checking. The app reads the clipboard only then.')}
          value={settings.clipboardSuggest} onChange={(v) => updateSettings({ clipboardSuggest: v })} last />
      </Section>

      <HistorySection />

      <Section title={t('About')}>
        <Link icon="shield" label={t('Privacy policy')} path="/privacy" />
        <Link icon="doc" label={t('Terms of service')} path="/terms" />
        <Link icon="mail" label={t('Contact and feedback')} path="/contact" last />
      </Section>
      <View style={{ alignItems: 'center', gap: 4, marginTop: 4 }}>
        <Text style={{ color: colors.soft, fontSize: 13, fontFamily: fonts.semibold }}>MyScanner {Constants.expoConfig?.version ?? ''}</Text>
        <Text style={s.hint}>{t('Made to check before you click.')}</Text>
      </View>
    </Screen>
  );
}

const s = StyleSheet.create({
  section: { color: colors.faint, fontFamily: fonts.mono, fontSize: 11.5, letterSpacing: 1.8, paddingHorizontal: 4 },
  card: { paddingHorizontal: 16, borderRadius: 22, borderWidth: 1, borderColor: colors.line, backgroundColor: '#0e1825' },
  row: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingVertical: 14 },
  line: { borderBottomWidth: 1, borderBottomColor: 'rgba(145,188,220,.1)' },
  icon: { width: 34, height: 34, borderRadius: 11, alignItems: 'center', justifyContent: 'center', backgroundColor: 'rgba(119,220,255,.07)', borderWidth: 1, borderColor: 'rgba(119,220,255,.2)' },
  label: { color: colors.text, fontSize: 15, fontFamily: fonts.medium },
  hint: { color: colors.faint, fontSize: 12.5, lineHeight: 18, fontFamily: fonts.regular },
  radio: { width: 22, height: 22, borderRadius: 11, borderWidth: 2, borderColor: colors.line2, alignItems: 'center', justifyContent: 'center' },
  radioDot: { width: 10, height: 10, borderRadius: 5, backgroundColor: colors.teal },
  chip: { paddingVertical: 8, paddingHorizontal: 14, borderRadius: 999, borderWidth: 1, borderColor: colors.line2 },
  chipOn: { borderColor: colors.teal, backgroundColor: 'rgba(94,234,212,.12)' },
  chipText: { color: colors.soft, fontSize: 13.5, fontFamily: fonts.semibold },
  notice: { padding: 14, borderRadius: 14, borderWidth: 1, borderColor: 'rgba(103,232,249,.35)', backgroundColor: 'rgba(103,232,249,.07)' },
  soon: { paddingVertical: 4, paddingHorizontal: 8, borderRadius: 999, borderWidth: 1, borderColor: colors.line2 },
  soonText: { color: colors.soft, fontSize: 9.5, letterSpacing: 1, fontFamily: fonts.monoBold },
});
