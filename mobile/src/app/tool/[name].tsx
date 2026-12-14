import * as Haptics from '@/lib/haptics';
import { router, useFocusEffect, useLocalSearchParams } from 'expo-router';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Text, View } from 'react-native';
import Animated from 'react-native-reanimated';

import { AIPanel } from '@/components/ai';
import { Evidence } from '@/components/evidence';
import { HowItWorks } from '@/components/how';
import { enter } from '@/components/motion';
import { hasPlain, PlainReport, reportOf, withoutPlain } from '@/components/report';
import { ResultCard } from '@/components/result';
import { Screen } from '@/components/screen';
import { Accent, ToolBadge, ToolChips } from '@/components/tool-hero';
import { Button, ErrorText, Field, Muted } from '@/components/ui';
import { useFinishing, Working } from '@/components/working';
import { OutsideSites } from '@/components/site-links';
import { WrongTool } from '@/components/wrong-tool';
import { api, openPdf, sitePreview, waitForTask } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { notifyIfAway } from '@/lib/notify-done';
import { t } from '@/lib/i18n';
import { colors, fonts } from '@/lib/theme';
import { toolByName } from '@/lib/tools';
import { mismatch } from '@/lib/input-kind';

// Website and email reports come with a signed copy the server turns into a PDF.
function pdfOf(name: string, result: any) {
  const receipt = name === 'site' ? result?._pdf_receipt : name === 'email' ? result?.pdf_receipt : null;
  return typeof receipt === 'string' && receipt ? () => openPdf(`/reports/${name}/pdf`, { receipt }) : undefined;
}

const steps = () => [t('Sending the request securely'), t('Collecting the evidence'), t('Checking available sources'), t('Building your report')];

export default function ToolScreen() {
  const { name, fill } = useLocalSearchParams<{ name: string; fill?: string }>();
  const tool = toolByName(name);
  const { user } = useAuth();
  const [value, setValue] = useState('');
  const [busy, setBusy] = useState(false);
  const { finishing, finish, onFinished } = useFinishing();
  const [progress, setProgress] = useState<string | null>(null);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);
  const [wrong, setWrong] = useState<ReturnType<typeof mismatch>>(null);
  const alive = useRef(true);
  useEffect(() => () => { alive.current = false; }, []);
  // An address shared from another app, or sent here from another tool's box, fills the box; it never
  // starts a check (#86, #92) and never fills a password field.
  useFocusEffect(useCallback(() => {
    if (typeof fill !== 'string') return;
    router.setParams({ fill: undefined });
    if (toolByName(name)?.field?.secure) return;
    setValue(fill.slice(0, 254)); setResult(null); setError(null); setWrong(null);
  }, [fill, name]));

  if (!tool || !tool.field || !(tool.body || tool.local)) return <Screen back title={t('Tool')}><ErrorText>{t('Unknown tool.')}</ErrorText></Screen>;
  const { field, body, local } = tool;
  // A password is used exactly as typed; other fields drop stray spaces.
  const input = () => (field.secure ? value : value.trim());

  async function run() {
    if (!value.trim()) return;
    // An IP address in a domain box, a link in the email box... (#92): say which tool, check nothing.
    const found = field.secure ? null : mismatch(tool!.name, input());
    setWrong(found);
    if (found) { setResult(null); setError(null); Haptics.notificationAsync(Haptics.NotificationFeedbackType.Warning).catch(() => {}); return; }
    setBusy(true); setError(null); setResult(null); setProgress(null);
    try {
      const hints = [user?.username, user?.email?.split('@')[0]].filter((h): h is string => typeof h === 'string');
      let data: any = local ? await api.tool(local.endpoint, await local.prepare(input(), hints)) : await api.tool(tool!.name, body!(input()));
      if (data?.task_id) data = await waitForTask(data.task_id, setProgress, () => alive.current);
      if (field.secure) setValue('');
      data = reportOf(data);
      await finish();
      setResult(data);
      notifyIfAway();
      // A summary buzzes by its verdict; older servers without one get the plain success buzz.
      if (!hasPlain(data?.plain)) Haptics.notificationAsync(Haptics.NotificationFeedbackType.Success).catch(() => {});
    } catch (e: any) {
      setError(e.message);
      Haptics.notificationAsync(Haptics.NotificationFeedbackType.Error).catch(() => {});
    } finally { setBusy(false); setProgress(null); }
  }

  return (
    <Screen back title={tool.title} eyebrow={tool.kicker} badge={<ToolBadge tool={tool} busy={busy} />}
      largeTitle={<Accent text={tool.heading} accent={tool.accent} />} subtitle={tool.menu}>
      <ToolChips tool={tool} />
      <Animated.View entering={enter(2)} style={{ gap: 14, padding: 18, borderRadius: 24, borderWidth: 1, borderColor: colors.line, backgroundColor: 'rgba(14,24,37,.9)' }}>
        <Field label={field.label} value={value} onChangeText={(v) => { setValue(v); setWrong(null); }} placeholder={field.placeholder}
          secureTextEntry={field.secure} autoCapitalize="none" autoCorrect={false} keyboardType={field.keyboard ?? 'default'}
          onSubmitEditing={run} returnKeyType="go" editable={!busy} />
        <Button label={tool.action ?? t('Analyze')} arrow="→" onPress={run} busy={busy} disabled={!value.trim()} />
        {field.secure ? <Muted>{t('Checked on this phone. Only the first five characters of its hash go to Have I Been Pwned for the leak check; MyScanner receives only the results.')}</Muted> : null}
        {wrong ? <WrongTool home={wrong.home} value={value} /> : null}
        <ErrorText>{error}</ErrorText>
      </Animated.View>
      {busy ? <Working steps={steps()} status={progress} every={3500} finishing={finishing} onFinished={onFinished} /> : null}
      {result && hasPlain(result.plain) ? (
        <PlainReport plain={result.plain} haptic plainShare={tool.name !== 'email'} pdf={pdfOf(tool.name, result)}
          screenshot={tool.name === 'site' ? sitePreview(result) : null}
          publicLink={(tool.name === 'domain' || tool.name === 'ip') && Number.isInteger(result.saved_id) ? { kind: tool.name, id: result.saved_id } : null}
          again={{ label: t('Check another'), onPress: () => { setResult(null); setValue(''); } }}>
          {/* A password is checked on the phone and never explained by the AI or kept (as on the website). */}
          {tool.name === 'site' ? <OutsideSites result={result} start={6} /> : null}
          {tool.name !== 'password' ? <Animated.View entering={enter(6)}><AIPanel tool={tool.aiTool} evidence={result} /></Animated.View> : null}
          <Evidence data={withoutPlain(result)} start={7} />
        </PlainReport>
      ) : result ? (
        <>
          <ResultCard result={result} title={t('Assessment')} />
          {tool.name !== 'password' ? <Animated.View entering={enter(2)}><AIPanel tool={tool.aiTool} evidence={result} /></Animated.View> : null}
          <Evidence data={result} start={3} />
          <Text style={{ color: colors.faint, fontSize: 12.5, lineHeight: 19, fontFamily: fonts.regular, textAlign: 'center' }}>
            {t('The result describes evidence and coverage, not a guarantee of safety.')}
          </Text>
        </>
      ) : null}
      {!busy && !result ? <View><HowItWorks steps={tool.steps} /></View> : null}
    </Screen>
  );
}
