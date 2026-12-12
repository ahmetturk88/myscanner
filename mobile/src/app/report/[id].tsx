import { router, useLocalSearchParams } from 'expo-router';
import Animated from 'react-native-reanimated';
import { useEffect, useState } from 'react';
import { Alert, Text, View } from 'react-native';

import { AIPanel } from '@/components/ai';
import { kindLabel } from '@/components/blocks';
import { ShotButton } from '@/components/shot-view';
import { Evidence } from '@/components/evidence';
import { enter } from '@/components/motion';
import { hasPlain, PlainReport, withoutPlain, type Plain } from '@/components/report';
import { openTool, Screen } from '@/components/screen';
import { Button, ErrorText, Muted, Skeleton } from '@/components/ui';
import { OutsideSites } from '@/components/site-links';
import { api, openPdf, sitePreview } from '@/lib/api';
import { t } from '@/lib/i18n';
import { dropShot, shotFor } from '@/lib/shots';
import { colors, fonts } from '@/lib/theme';
import { tools } from '@/lib/tools';

// The tool each kind of saved check came from, for "check another".
// Signed copies the server made afresh when the report was opened: the PDF of a website, email or file report.
function pdfOf(kind: string, result: any) {
  const receipt = kind === 'email' ? result?.pdf_receipt : kind === 'site' || kind === 'file' ? result?._pdf_receipt : null;
  return typeof receipt === 'string' && receipt ? () => openPdf(`/reports/${kind}/pdf`, { receipt }) : undefined;
}

const TOOL: Record<string, string> = {
  email: 'email', ip: 'ip', domain: 'domain', qr: 'qr', ssl: 'ssl', file: 'file', site: 'site', subdomains: 'subdomain',
  subdomain: 'subdomain', message: 'message',
};

/** A saved check from any tool other than the link scanner: its result as it was then, and a way to delete it. */
export default function SavedReport() {
  const { id } = useLocalSearchParams<{ id: string }>();
  const reportId = Number(id);
  const [report, setReport] = useState<{ kind: string; kind_label: string; target: string; date: string; plain: unknown; result?: any } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    api.savedReport(reportId).then(setReport).catch((e: any) => setError(e.message));
  }, [reportId]);

  const tool = report ? tools().find((x) => x.name === TOOL[report.kind]) : undefined;
  const remove = () => Alert.alert(t('Delete this report?'), t('This can’t be undone.'), [
    { text: t('Cancel'), style: 'cancel' },
    {
      text: t('Delete'), style: 'destructive', onPress: () => {
        setDeleting(true);
        api.deleteSavedReport(reportId).then(() => { dropShot(reportId); router.back(); }).catch((e: any) => { setError(e.message); setDeleting(false); });
      },
    },
  ]);
  // The whole report when it was kept (newer checks); otherwise only its summary.
  const full = report?.result && typeof report.result === 'object' && !Array.isArray(report.result) ? report.result : null;
  const plain = full && hasPlain(full.plain) ? (full.plain as Plain) : report && hasPlain(report.plain) ? (report.plain as Plain) : null;

  return (
    <Screen back title={report ? kindLabel(report.kind, report.kind_label) : t('Saved report')} eyebrow={t('Saved report')}>
      <ErrorText>{error}</ErrorText>
      {!report && !error ? <View style={{ gap: 10 }}><Skeleton height={180} /><Skeleton height={90} /></View> : null}
      {report?.kind === 'message' ? (
        shotFor(reportId) ? <ShotButton uri={shotFor(reportId)!} />
          : <Muted>{t('The screenshot is kept only on the phone the check was made on, never on our server.')}</Muted>
      ) : null}
      {report ? (
        <Text style={{ color: colors.faint, fontSize: 13, fontFamily: fonts.regular }}>
          {t('This is the result as it was then; check again for today’s.')}
        </Text>
      ) : null}
      {plain && report ? (
        <PlainReport plain={plain} plainShare={report.kind !== 'email'} checked={t('Checked {time}', { time: report.date.slice(0, 16) })}
          screenshot={report.kind === 'site' && full ? sitePreview(full) : null}
          publicLink={report.kind === 'domain' || report.kind === 'ip' ? { kind: report.kind, id: reportId } : null}
          again={tool ? { label: t('Check again'), icon: tool.icon, onPress: () => openTool(tool) } : undefined} pdf={full ? pdfOf(report.kind, full) : undefined}>
          {full && report.kind === 'site' ? <OutsideSites result={full} start={6} /> : null}
          {full && tool && report.kind !== 'message' ? <Animated.View entering={enter(6)}><AIPanel tool={tool.aiTool} evidence={full} /></Animated.View> : null}
          {full && report.kind !== 'message' ? <Evidence data={withoutPlain(full)} start={7} /> : null}
          <Button label={t('Delete this report')} icon="trash" kind="secondary" onPress={remove} busy={deleting} />
        </PlainReport>
      ) : report ? <Muted center>{t('This report can’t be shown.')}</Muted> : null}
    </Screen>
  );
}
