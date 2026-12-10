import { CameraView, useCameraPermissions } from 'expo-camera';
import * as DocumentPicker from 'expo-document-picker';
import * as Haptics from '@/lib/haptics';
import { router } from 'expo-router';
import { useEffect, useRef, useState } from 'react';
import { StyleSheet, Text, View } from 'react-native';
import Animated, { useAnimatedStyle, useSharedValue, withRepeat, withTiming, ZoomIn } from 'react-native-reanimated';
import { SafeAreaView } from 'react-native-safe-area-context';

import { HowItWorks } from '@/components/how';
import { PlainReport } from '@/components/report';
import { Icon } from '@/components/icon';
import { Beam, enter, PressableScale } from '@/components/motion';
import { Screen } from '@/components/screen';
import { Accent, ToolBadge, ToolChips } from '@/components/tool-hero';
import { Button, ErrorText, Muted } from '@/components/ui';
import { t } from '@/lib/i18n';
import { api, upload } from '@/lib/api';
import { hasPlain, type Plain } from '@/lib/report-contract';
import { startUrlScan } from '@/lib/scan';
import { colors, fonts } from '@/lib/theme';
import { toolByName } from '@/lib/tools';

const FRAME = 250;
/** A printed address without https:// ("www.cafe.com/menu") is still a web link. */
const BARE_LINK = /^www\.[^\s/]+\.\S+$/i;

/** The code as shown and as sent for its summary: never a Wi-Fi password or a sign-in secret. */
function masked(code: string) {
  let text = code.trim();
  if (/^WIFI:/i.test(text)) text = text.replace(/(^WIFI:|;)(P:)((?:\\.|[^;\\])*)/i, (m, a, b, c) => (c ? a + b + '*' : m));
  if (/^otpauth:/i.test(text)) text = text.replace(/([?&]secret=)[^&#]*/gi, '$1hidden');
  return text;
}

/** Contact cards stay on the phone; everything else that isn't a web link gets a plain summary. */
function sendable(code: string) {
  const text = masked(code);
  if (!text || text.length > 4096 || /^(BEGIN:VCARD|MECARD:)/i.test(text)) return null;
  return text;
}

function Corners() {
  const k = useSharedValue(0);
  useEffect(() => { k.value = withRepeat(withTiming(1, { duration: 1300 }), -1, true); }, [k]);
  const breathe = useAnimatedStyle(() => ({ transform: [{ scale: 1 - 0.035 * k.value }], opacity: 0.75 + 0.25 * k.value }));
  const c = { position: 'absolute' as const, width: 42, height: 42, borderColor: colors.cyan };
  return (
    <Animated.View style={[StyleSheet.absoluteFill, breathe]}>
      <View style={[c, { top: 0, left: 0, borderTopWidth: 4, borderLeftWidth: 4, borderTopLeftRadius: 22 }]} />
      <View style={[c, { top: 0, right: 0, borderTopWidth: 4, borderRightWidth: 4, borderTopRightRadius: 22 }]} />
      <View style={[c, { bottom: 0, left: 0, borderBottomWidth: 4, borderLeftWidth: 4, borderBottomLeftRadius: 22 }]} />
      <View style={[c, { bottom: 0, right: 0, borderBottomWidth: 4, borderRightWidth: 4, borderBottomRightRadius: 22 }]} />
    </Animated.View>
  );
}

export default function QrScanner() {
  const TOOL = toolByName('qr')!;
  const [permission, requestPermission] = useCameraPermissions();
  const [code, setCode] = useState<string | null>(null);
  const [torch, setTorch] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [answer, setAnswer] = useState<{ code: string; plain: Plain } | null>(null);
  const locked = useRef(false);
  const trimmed = code?.trim() ?? '';
  const isLink = !!code && (/^https?:\/\//i.test(trimmed) || BARE_LINK.test(trimmed));

  // What a code that isn't a web link would do (payment, Wi-Fi, SMS, app): the server only reads the text.
  useEffect(() => {
    if (!code || isLink) return;
    const text = sendable(code);
    if (!text) return;
    let alive = true;
    api.tool('qr-payload', { text })
      .then((data: any) => { if (alive && hasPlain(data?.plain)) setAnswer({ code, plain: data.plain }); })
      .catch(() => {});
    return () => { alive = false; };
  }, [code, isLink]);
  // Only the answer for the code on screen (a late answer for an earlier code is ignored).
  const card = answer && answer.code === code ? answer.plain : null;

  function again() { locked.current = false; setCode(null); setError(null); setAnswer(null); }

  /** A QR code in a photo or a screenshot from the gallery, read on the phone; the image is not uploaded. */
  async function fromImage() {
    setError(null);
    const picked = await DocumentPicker.getDocumentAsync({ type: ['image/png', 'image/jpeg', 'image/webp'], copyToCacheDirectory: true, multiple: false });
    if (picked.canceled || !picked.assets?.[0]) return;
    const asset = picked.assets[0];
    let codes: string[] = [];
    try {
      // Read on our server (the phone's own reader failed on many photos); the picture is not kept.
      const data = await upload<{ codes: string[] }>('/tools/qr-image', { uri: asset.uri, name: asset.name, mimeType: asset.mimeType }, undefined, { field: 'image' });
      codes = Array.isArray(data?.codes) ? data.codes.filter((c) => typeof c === 'string' && c) : [];
    } catch (e: any) { setError(e.message); return; }
    const found = codes[0];
    if (!found) { setError(t('There is no QR code in this picture, or it is too small or blurry to read. Choose a photo where the whole code is clear.')); return; }
    locked.current = true;
    Haptics.notificationAsync(Haptics.NotificationFeedbackType.Success).catch(() => {});
    setCode(found);
  }

  if (!permission) return null;
  if (!permission.granted) {
    return (
      <Screen back title={TOOL.title} eyebrow={TOOL.kicker} badge={<ToolBadge tool={TOOL} busy />}
        largeTitle={<Accent text={TOOL.heading} accent={TOOL.accent} />} subtitle={TOOL.menu}>
        <ToolChips tool={TOOL} />
        <Animated.View entering={enter(2)} style={styles.card}>
          <Text style={{ color: colors.text, fontSize: 18, fontFamily: fonts.bold }}>{t('Allow the camera')}</Text>
          <Muted>{t('MyScanner uses the camera only to read QR codes. Nothing is recorded; only the text inside the code is used.')}</Muted>
          <Button label={t('Allow camera')} arrow="→" onPress={requestPermission} />
          <Button label={t('Choose a photo of the code')} icon="image" kind="secondary" onPress={fromImage} />
          <ErrorText>{error}</ErrorText>
        </Animated.View>
        <HowItWorks steps={TOOL.steps} />
      </Screen>
    );
  }

  async function scanLink() {
    setBusy(true); setError(null);
    try { await startUrlScan(BARE_LINK.test(trimmed) ? `https://${trimmed}` : trimmed, true); } catch (e: any) { setError(e.message); setBusy(false); }
  }

  if (code) {
    return (
      <Screen back title={t('QR code')} eyebrow={t('Decoded · not opened')} largeTitle={isLink ? t("Don't open it yet.") : t('This code holds text.')}
        badge={
          <Animated.View entering={ZoomIn.springify()} style={{ width: 58, height: 58, borderRadius: 20, alignItems: 'center', justifyContent: 'center', marginBottom: 10,
            backgroundColor: (isLink ? colors.amber : colors.violet) + '18', borderWidth: 1, borderColor: (isLink ? colors.amber : colors.violet) + '55' }}>
            <Icon name={isLink ? 'alert' : 'qr'} size={27} color={isLink ? colors.amber : colors.violet} />
          </Animated.View>}>
        <Animated.View entering={enter(1)} style={styles.card}>
          <View style={{ padding: 12, borderRadius: 12, backgroundColor: colors.input, borderWidth: 1, borderColor: colors.line }}>
            <Text selectable style={{ color: colors.soft, fontSize: 15, lineHeight: 22, fontFamily: fonts.regular }}>{masked(code)}</Text>
          </View>
          {isLink ? <Muted>{t('QR codes are a common way to hide phishing links. Check where it really leads first.')}</Muted>
            : card ? null : <Muted>{t('It is not a web link, so there is nothing to scan online.')}</Muted>}
          <ErrorText>{error}</ErrorText>
          {isLink ? <Button label={t('Inspect this URL')} arrow="→" onPress={scanLink} busy={busy} /> : null}
          {card ? null : <Button label={t('Scan another code')} icon="qr" kind="secondary" onPress={again} />}
        </Animated.View>
        {card ? <PlainReport plain={card} haptic again={{ label: t('Scan another code'), icon: 'qr', onPress: again }} /> : null}
      </Screen>
    );
  }

  return (
    <View style={{ flex: 1, backgroundColor: '#000' }}>
      <CameraView style={StyleSheet.absoluteFill} facing="back" enableTorch={torch} barcodeScannerSettings={{ barcodeTypes: ['qr'] }}
        onBarcodeScanned={({ data }) => {
          if (locked.current || !data) return;
          locked.current = true;
          Haptics.notificationAsync(Haptics.NotificationFeedbackType.Success).catch(() => {});
          setCode(data);
        }} />
      <View pointerEvents="none" style={[StyleSheet.absoluteFill, { backgroundColor: 'rgba(4,7,15,.45)' }]} />
      <SafeAreaView style={{ flex: 1 }}>
        <View style={{ flexDirection: 'row', justifyContent: 'space-between', padding: 16 }}>
          <PressableScale accessibilityLabel={t('Close')} onPress={() => router.back()} style={styles.round}>
            <Icon name="close" color="#fff" />
          </PressableScale>
          <PressableScale accessibilityLabel={torch ? t('Turn the light off') : t('Turn the light on')} onPress={() => setTorch(!torch)}
            style={[styles.round, torch && { backgroundColor: colors.cyan }]}>
            <Icon name="bolt" color={torch ? colors.onAccent : '#fff'} />
          </PressableScale>
        </View>
        <View style={{ flex: 1, alignItems: 'center', justifyContent: 'center', gap: 26 }}>
          <View style={{ width: FRAME, height: FRAME, overflow: 'hidden' }}>
            <Corners />
            <Beam height={FRAME} />
          </View>
          <Text style={{ color: '#fff', fontSize: 17, fontFamily: fonts.bold }}>{t('Point the camera at a QR code')}</Text>
          <Text style={{ color: '#cbd5e1', fontSize: 14, textAlign: 'center', paddingHorizontal: 40, fontFamily: fonts.regular }}>{t('We read it without opening it, so you can check it first.')}</Text>
        </View>
        <View style={{ paddingHorizontal: 24, paddingBottom: 20, gap: 10 }}>
          {error ? <Text style={{ color: '#fecaca', fontSize: 14, textAlign: 'center', fontFamily: fonts.regular }}>{error}</Text> : null}
          <Button label={t('Choose a photo of the code')} icon="image" kind="secondary" onPress={fromImage} />
        </View>
      </SafeAreaView>
    </View>
  );
}

const styles = StyleSheet.create({
  card: { gap: 14, padding: 18, borderRadius: 24, borderWidth: 1, borderColor: colors.line, backgroundColor: 'rgba(14,24,37,.9)' },
  round: { width: 46, height: 46, borderRadius: 23, alignItems: 'center', justifyContent: 'center', backgroundColor: 'rgba(15,31,51,.8)', borderWidth: 1, borderColor: 'rgba(255,255,255,.15)' },
});
