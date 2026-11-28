import { router, useLocalSearchParams } from 'expo-router';
import { useEffect, useState } from 'react';
import { Alert, Text, View } from 'react-native';

import { kindLabel } from '@/components/blocks';
import { hasPlain, PlainReport, type Plain } from '@/components/report';
import { openTool, Screen } from '@/components/screen';
import { Button, ErrorText, Muted, Skeleton } from '@/components/ui';
import { api } from '@/lib/api';
import { t } from '@/lib/i18n';
import { colors, fonts } from '@/lib/theme';
import { tools } from '@/lib/tools';

// The tool each kind of saved check came from, for "check another".
const TOOL: Record<string, string> = {
  email: 'email', ip: 'ip', domain: 'domain', qr: 'qr', ssl: 'ssl', file: 'file', site: 'site', subdomains: 'subdomain',
  subdomain: 'subdomain', message: 'message',
};

/** A saved check from any tool other than the link scanner: its result as it was then, and a way to delete it. */
export default function SavedReport() {
  const { id } = useLocalSearchParams<{ id: string }>();
  const reportId = Number(id);
  const [report, setReport] = useState<{ kind: string; kind_label: string; target: string; date: string; plain: unknown } | null>(null);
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
        api.deleteSavedReport(reportId).then(() => router.back()).catch((e: any) => { setError(e.message); setDeleting(false); });
      },
    },
  ]);
  const plain = report && hasPlain(report.plain) ? (report.plain as Plain) : null;

  return (
    <Screen back title={report ? kindLabel(report.kind, report.kind_label) : t('Saved report')} eyebrow={t('Saved report')}>
      <ErrorText>{error}</ErrorText>
      {!report && !error ? <View style={{ gap: 10 }}><Skeleton height={180} /><Skeleton height={90} /></View> : null}
      {report ? (
        <Text style={{ color: colors.faint, fontSize: 13, fontFamily: fonts.regular }}>
          {t('This is the result as it was then; check again for today’s.')}
        </Text>
      ) : null}
      {plain && report ? (
        <PlainReport plain={plain} plainShare checked={t('Checked {time}', { time: report.date.slice(0, 16) })}
          again={tool ? { label: t('Check again'), icon: tool.icon, onPress: () => openTool(tool) } : undefined}>
          <Button label={t('Delete this report')} icon="trash" kind="secondary" onPress={remove} busy={deleting} />
        </PlainReport>
      ) : report ? <Muted center>{t('This report can’t be shown.')}</Muted> : null}
    </Screen>
  );
}
