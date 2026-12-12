import * as Clipboard from 'expo-clipboard';
import { useState } from 'react';
import { Share, StyleSheet, Text, View } from 'react-native';
import Animated from 'react-native-reanimated';

import { enter } from '@/components/motion';
import { Button } from '@/components/ui';
import { api, shareUrl, type ShareKind } from '@/lib/api';
import { t } from '@/lib/i18n';
import { colors, fonts } from '@/lib/theme';

export type PublicLink = { kind: ShareKind; id: number };

/**
 * "Share a public link" (as on the website): the owner reads what the page shows, makes the link,
 * then copies, shares or stops it. The page shows the verdict and the site name only, never the account.
 */
export function ShareLink({ link, start = 0 }: { link: PublicLink; start?: number }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [made, setMade] = useState<{ id: number; url: string } | null>(null);
  const [status, setStatus] = useState('');

  const make = async () => {
    setBusy(true); setStatus('');
    try {
      const data = await api.makeShare(link.kind, link.id);
      const url = shareUrl(data?.url);
      if (!url || !Number.isInteger(data?.id)) throw new Error(t('This report can’t be shared.'));
      setMade({ id: data.id, url });
    } catch (e: any) {
      setStatus(e?.message || t('This report can’t be shared.'));
    } finally { setBusy(false); }
  };
  const copy = async () => {
    if (!made) return;
    await Clipboard.setStringAsync(made.url).catch(() => {});
    setStatus(t('Link copied'));
  };
  const stop = async () => {
    if (!made) return;
    setBusy(true); setStatus('');
    try {
      await api.revokeShare(made.id);
      setMade(null); setOpen(false);
      setStatus(t('Sharing stopped. The link no longer works.'));
    } catch (e: any) {
      setStatus(e?.message || t('Something went wrong. Please try again.'));
    } finally { setBusy(false); }
  };

  if (!open) {
    return (
      <Animated.View entering={enter(start)} style={{ gap: 6 }}>
        <Button label={t('Share a public link')} icon="link" kind="secondary" onPress={() => { setOpen(true); setStatus(''); }} />
        {status ? <Text style={s.status}>{status}</Text> : null}
      </Animated.View>
    );
  }
  return (
    <Animated.View entering={enter(0)} style={s.card}>
      <Text style={s.title}>{t('Share a public link')}</Text>
      <Text style={s.text}>{t('Anyone with the link can see this result: the verdict, its reasons and checks, and the site name. Not the full address, not your account. It stops working after 30 days, and you can stop it sooner.')}</Text>
      {made ? (
        <>
          <Text selectable style={s.url}>{made.url}</Text>
          <View style={{ flexDirection: 'row', gap: 10 }}>
            <Button label={t('Copy the link')} icon="copy" onPress={copy} flex={1} />
            <Button label={t('Share')} icon="share" kind="secondary" onPress={() => { Share.share({ message: made.url }).catch(() => {}); }} flex={1} />
          </View>
          <Button label={t('Stop sharing')} icon="close" kind="danger" busy={busy} onPress={stop} />
        </>
      ) : (
        <View style={{ flexDirection: 'row', gap: 10 }}>
          <Button label={t('Make the link')} icon="link" busy={busy} onPress={make} flex={1} />
          <Button label={t('Cancel')} kind="secondary" onPress={() => { setOpen(false); setStatus(''); }} flex={1} />
        </View>
      )}
      {status ? <Text style={s.status} accessibilityLiveRegion="polite">{status}</Text> : null}
    </Animated.View>
  );
}

const s = StyleSheet.create({
  card: { gap: 12, padding: 18, borderRadius: 22, borderWidth: 1, borderColor: colors.line, backgroundColor: 'rgba(14,24,37,.9)' },
  title: { color: colors.text, fontSize: 17, fontFamily: fonts.bold },
  text: { color: colors.soft, fontSize: 14, lineHeight: 21, fontFamily: fonts.regular },
  url: { color: colors.cyan, fontSize: 13.5, fontFamily: fonts.mono, writingDirection: 'ltr', textAlign: 'left', padding: 12,
    borderRadius: 12, borderWidth: 1, borderColor: colors.line, backgroundColor: colors.input },
  status: { color: colors.faint, fontSize: 12.5, lineHeight: 19, fontFamily: fonts.regular, textAlign: 'center' },
});
