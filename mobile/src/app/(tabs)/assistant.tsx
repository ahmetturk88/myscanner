import { LinearGradient } from 'expo-linear-gradient';
import { router } from 'expo-router';
import { useEffect, useRef, useState } from 'react';
import { KeyboardAvoidingView, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import Animated, { FadeInUp } from 'react-native-reanimated';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { Bubble } from '@/components/ai';
import { BrandMark } from '@/components/brand';
import { Icon } from '@/components/icon';
import { enter, PressableScale, Pulse, Spin } from '@/components/motion';
import { NetworkBackground } from '@/components/network-background';
import { TAB_SPACE, useKeyboardVisible } from '@/components/screen';
import { Accent } from '@/components/tool-hero';
import { ErrorText, styles as ui } from '@/components/ui';
import { plain, stream } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { t } from '@/lib/i18n';
import { colors, fonts, gradients } from '@/lib/theme';
import { actionTitle, type AIAction, openAction, usableActions } from '@/lib/ai-actions';
import { track } from '@/lib/direction';
import { guideIcon } from '@/components/help';
import { type HelpList, loadGuides, rememberTitles } from '@/lib/help';

type Message = { role: 'user' | 'assistant'; text: string; actions?: AIAction[] };

/** The assistant's animated mark: the brand inside a turning gradient ring. */
function Orb({ size }: { size: number }) {
  return (
    <Pulse size={size} color="rgba(167,139,250,.6)">
      <View style={{ width: size, height: size, alignItems: 'center', justifyContent: 'center' }}>
        <View style={StyleSheet.absoluteFill}>
          <Spin duration={4000}><LinearGradient colors={['#38bdf8', '#2dd4bf', '#5eead4']} style={{ width: size, height: size, borderRadius: size / 2 }} /></Spin>
        </View>
        <View style={{ width: size - 6, height: size - 6, borderRadius: size, backgroundColor: '#0b1422', alignItems: 'center', justifyContent: 'center' }}>
          <BrandMark size={size * 0.5} />
        </View>
      </View>
    </Pulse>
  );
}

export default function Assistant() {
  const { user, refresh } = useAuth();
  const insets = useSafeAreaInsets();
  const keyboard = useKeyboardVisible();
  const [messages, setMessages] = useState<Message[]>([]);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const scroller = useRef<ScrollView>(null);
  const ai = user?.allowance.find((a) => a.service === 'ai_assistant');
  // Something already went wrong? The guides open without an AI request (#141); their titles also name the guide buttons.
  const [help, setHelp] = useState<HelpList | null>(null);
  useEffect(() => { loadGuides().then((l) => { rememberTitles(l); setHelp(l); }).catch(() => {}); }, []);

  async function send(text = input) {
    const message = text.trim();
    if (!message || busy) return;
    const history = messages.slice(-20).map(({ role, text: t }) => ({ role, text: t }));
    setInput(''); setBusy(true); setError(null);
    setMessages((m) => [...m, { role: 'user', text: message }, { role: 'assistant', text: '' }]);
    const update = (answer: string, actions?: AIAction[]) => setMessages((m) => [...m.slice(0, -1), { role: 'assistant', text: answer, actions }]);
    try {
      const final = await stream('/ai/assistant', { message, history }, (t) => update(plain(t)));
      update(final.answer, usableActions(final.actions));
      refresh().catch(() => {});
    } catch (e: any) {
      setMessages((m) => m.slice(0, -2));
      setInput(message);
      setError(e.message);
    } finally { setBusy(false); }
  }

  return (
    <View style={{ flex: 1, backgroundColor: colors.bg }}>
      <NetworkBackground />
      <KeyboardAvoidingView style={{ flex: 1, paddingTop: insets.top }} behavior="padding">
        <View style={s.header}>
          <Orb size={40} />
          <View style={{ gap: 1 }}>
            <Text style={{ color: colors.text, fontSize: 17, fontFamily: fonts.bold }}>MyScanner AI</Text>
            <Text style={{ color: busy ? colors.cyan : colors.green, fontSize: 12, fontFamily: fonts.medium }}>{busy ? t('Thinking…') : t('Online')}</Text>
          </View>
          <View style={{ marginLeft: 'auto', flexDirection: 'row', alignItems: 'center', gap: 8 }}>
            {ai ? <View style={s.quota}><Text style={{ color: colors.cyan, fontSize: 11.5, fontFamily: fonts.monoBold }}>{ai.limit === null ? '∞' : t('{n} left', { n: ai.remaining ?? 0 })}</Text></View> : null}
            {messages.length ? (
              <PressableScale accessibilityLabel={t('New conversation')} disabled={busy} onPress={() => { setMessages([]); setError(null); }} style={s.round}>
                <Icon name="refresh" size={17} color={colors.soft} />
              </PressableScale>
            ) : null}
          </View>
        </View>
        <ScrollView ref={scroller} contentContainerStyle={{ padding: 18, gap: 12, flexGrow: 1, width: '100%', maxWidth: 760, alignSelf: 'center' }} keyboardShouldPersistTaps="handled"
          onContentSizeChange={() => scroller.current?.scrollToEnd({ animated: true })} showsVerticalScrollIndicator={false}>
          {!messages.length ? (
            <View style={{ gap: 12, flex: 1, justifyContent: 'center' }}>
              <Animated.View entering={enter(0)} style={{ alignItems: 'center', gap: 16, marginBottom: 10 }}>
                <Orb size={86} />
                <Text style={{ color: colors.text, fontSize: 26, fontFamily: fonts.bold, letterSpacing: track(-0.8), textAlign: 'center' }}>
                  <Accent text={t('How can I help you\nstay safe?')} accent={t('safe?')} />
                </Text>
                <Text style={[ui.muted, { textAlign: 'center' }]}>{t('Ask about links, messages and scams. Paste a link or a message and I’ll show you the tool that checks it.')}</Text>
              </Animated.View>
              {help ? (
                <Animated.View entering={enter(1)}>
                  <Text style={{ color: colors.text, fontSize: 15, fontFamily: fonts.bold, marginBottom: 2 }}>{help.index.title}</Text>
                </Animated.View>
              ) : null}
              {help?.guides.map((guide, i) => (
                <Animated.View key={guide.slug} entering={enter(i + 2)}>
                  <PressableScale scale={0.98} onPress={() => router.push({ pathname: '/help/[slug]', params: { slug: guide.slug } })} style={s.suggestion}>
                    <Icon name={guideIcon(guide.icon)} size={17} color={colors.cyan} />
                    <Text style={{ flex: 1, color: colors.soft, fontSize: 14.5, lineHeight: 21, fontFamily: fonts.regular }}>{guide.title}</Text>
                  </PressableScale>
                </Animated.View>
              ))}
            </View>
          ) : null}
          {messages.map((m, i) => (
            <Animated.View key={i} entering={FadeInUp.duration(320)} style={{ gap: 8 }}>
              <Bubble role={m.role} text={m.text} />
              {m.actions?.length ? (
                <View style={s.actions}>
                  {m.actions.map((a, j) => (
                    <PressableScale key={j} onPress={() => openAction(a)} style={s.scanLink}>
                      <Icon name="shield" size={16} color={colors.cyan} />
                      <View style={{ flexShrink: 1 }}>
                        <Text style={{ color: '#a5f3fc', fontFamily: fonts.bold, fontSize: 13.5 }}>{actionTitle(a)}</Text>
                        {a.fill ? <Text numberOfLines={1} style={{ color: colors.soft, fontFamily: fonts.regular, fontSize: 12, writingDirection: 'ltr' }}>{a.fill}</Text> : null}
                      </View>
                    </PressableScale>
                  ))}
                </View>
              ) : null}
            </Animated.View>
          ))}
          <ErrorText>{error}</ErrorText>
        </ScrollView>
        <View style={{ paddingHorizontal: 16, paddingTop: 6, paddingBottom: keyboard ? 10 : TAB_SPACE + insets.bottom - 8 }}>
          <View style={[ui.inputWrap, s.composer]}>
            <TextInput value={input} onChangeText={setInput} placeholder={t('Ask anything…')} placeholderTextColor={colors.faint}
              multiline maxLength={1000} style={[ui.input, { maxHeight: 120 }]} />
            <PressableScale accessibilityLabel={t('Send')} scale={0.9} onPress={() => send()} disabled={!input.trim() || busy}
              style={{ opacity: !input.trim() || busy ? 0.45 : 1 }}>
              <LinearGradient colors={gradients.accent} style={s.send}><Icon name="send" size={18} color={colors.onAccent} /></LinearGradient>
            </PressableScale>
          </View>
        </View>
      </KeyboardAvoidingView>
    </View>
  );
}

const s = StyleSheet.create({
  header: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingHorizontal: 18, paddingVertical: 10, borderBottomWidth: 1, borderBottomColor: 'rgba(145,188,220,.1)' },
  quota: { borderWidth: 1, borderColor: colors.line2, borderRadius: 999, paddingVertical: 5, paddingHorizontal: 10 },
  round: { width: 38, height: 38, borderRadius: 19, alignItems: 'center', justifyContent: 'center', backgroundColor: 'rgba(17,35,56,.85)', borderWidth: 1, borderColor: '#2b4560' },
  suggestion: { flexDirection: 'row', alignItems: 'center', gap: 12, borderWidth: 1, borderColor: '#24425e', backgroundColor: 'rgba(16,35,58,.75)', borderRadius: 16, padding: 14 },
  actions: { flexDirection: 'row', flexWrap: 'wrap', gap: 8, justifyContent: 'flex-end' },
  scanLink: { maxWidth: '100%', flexDirection: 'row', alignItems: 'center', gap: 8, paddingVertical: 9, paddingHorizontal: 12, borderRadius: 14, backgroundColor: '#0b2232', borderWidth: 1, borderColor: 'rgba(119,220,255,.35)' },
  composer: { alignItems: 'flex-end', paddingVertical: 6, paddingRight: 6, borderRadius: 22, backgroundColor: '#0c1726' },
  send: { width: 42, height: 42, borderRadius: 16, alignItems: 'center', justifyContent: 'center' },
});
