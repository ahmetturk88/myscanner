import * as Haptics from '@/lib/haptics';
import { Image } from 'expo-image';
import { router } from 'expo-router';
import { LinearGradient } from 'expo-linear-gradient';
import { useEffect, useState } from 'react';
import { Share, StyleSheet, Text, View } from 'react-native';
import Animated, {
  Easing, useAnimatedProps, useAnimatedStyle, useSharedValue, withDelay, withRepeat, withSpring, withTiming, ZoomIn,
} from 'react-native-reanimated';
import Svg, { Circle } from 'react-native-svg';

import { Icon, type IconName } from '@/components/icon';
import { enter, PressableScale } from '@/components/motion';
import { type PublicLink, ShareLink } from '@/components/share-link';
import { Button } from '@/components/ui';
import { t } from '@/lib/i18n';
import { colors, fonts } from '@/lib/theme';

import { heroTone, state, type Plain, type HeroTone, type State } from '@/lib/report-contract';
import { isolate, own, track } from '@/lib/direction';
export { hasPlain, reportOf, withoutPlain, type Plain } from '@/lib/report-contract';

const HERO: Record<HeroTone, { color: string; icon: IconName }> = {
  danger: { color: colors.red, icon: 'shieldX' },
  caution: { color: colors.amber, icon: 'alert' },
  unknown: { color: colors.muted, icon: 'question' },
  safe: { color: colors.green, icon: 'shieldCheck' },
  info: { color: colors.cyan, icon: 'target' },
};
const STATE: Record<State, { color: string; icon: IconName }> = {
  bad: { color: colors.red, icon: 'xCircle' },
  warn: { color: colors.amber, icon: 'alert' },
  ok: { color: colors.green, icon: 'checkCircle' },
  na: { color: colors.faint, icon: 'minusCircle' },
  // A neutral fact, not a finding: grey, so it never reads as a warning.
  info: { color: colors.muted, icon: 'info' },
};
const ORDER: State[] = ['bad', 'warn', 'ok', 'info', 'na'];

const objects = <T,>(v: unknown): T[] => (Array.isArray(v) ? v.filter((x) => x && typeof x === 'object') : []);
const str = (v: unknown) => (typeof v === 'string' ? v : '');

const AnimatedCircle = Animated.createAnimatedComponent(Circle);

/** A soft ring that keeps spreading out from the mark while the verdict is a warning. */
function Halo({ size, color, offset }: { size: number; color: string; offset: number }) {
  const t = useSharedValue(0);
  useEffect(() => { t.value = withDelay(offset, withRepeat(withTiming(1, { duration: 2400, easing: Easing.out(Easing.quad) }), -1)); }, [t, offset]);
  const style = useAnimatedStyle(() => ({ opacity: 0.55 * (1 - t.value), transform: [{ scale: 1 + 0.45 * t.value }] }));
  return <Animated.View pointerEvents="none" style={[{ position: 'absolute', width: size, height: size, borderRadius: size / 2, borderWidth: 2, borderColor: color }, style]} />;
}

/** The verdict mark: a ring that draws itself, then the icon springs in. */
function Seal({ tone }: { tone: HeroTone }) {
  const { color, icon } = HERO[tone];
  const size = 96, r = 44, length = 2 * Math.PI * r;
  const draw = useSharedValue(0);
  const pop = useSharedValue(0);
  useEffect(() => {
    draw.value = withDelay(150, withTiming(1, { duration: 900, easing: Easing.out(Easing.cubic) }));
    pop.value = withDelay(500, withSpring(1, { damping: 9, stiffness: 140 }));
  }, [draw, pop]);
  const props = useAnimatedProps(() => ({ strokeDashoffset: length * (1 - draw.value) }));
  const iconStyle = useAnimatedStyle(() => ({ opacity: Math.min(1, pop.value * 1.5), transform: [{ scale: 0.4 + 0.6 * pop.value }] }));
  const warn = tone === 'danger' || tone === 'caution';
  return (
    <View style={{ width: size + 24, height: size + 24, alignItems: 'center', justifyContent: 'center' }}>
      {warn ? <><Halo size={size} color={color} offset={0} /><Halo size={size} color={color} offset={1200} /></> : null}
      <Svg width={size} height={size} viewBox="0 0 96 96" style={{ position: 'absolute' }}>
        <Circle cx={48} cy={48} r={r} stroke={color + '26'} strokeWidth={5} fill={color + '12'} />
        <AnimatedCircle cx={48} cy={48} r={r} stroke={color} strokeWidth={5} fill="none" strokeLinecap="round"
          strokeDasharray={`${length} ${length}`} animatedProps={props} transform="rotate(-90 48 48)" />
      </Svg>
      <Animated.View style={iconStyle}><Icon name={icon} size={42} color={color} stroke={1.8} /></Animated.View>
    </View>
  );
}

/** How much a reason weighs (message check): proof, a common sign, or something we couldn't confirm. */
const STRENGTH = (): Record<string, string> => ({ strong: t('Strong evidence'), sign: t('Warning sign'), check: t('Needs checking') });
const WEIGHT_COLOR: Record<string, string> = { strong: colors.red, sign: colors.amber, check: colors.faint };
/** How sure the verdict is, from the kind of evidence behind it; not a probability. */
const CONFIDENCE = (): Record<string, string> => ({ high: t('High confidence'), medium: t('Medium confidence'), low: t('Not enough evidence') });

function Hero({ plain, tone, checked }: { plain: Plain; tone: HeroTone; checked?: string }) {
  const { color } = HERO[tone];
  const target = plain.url && typeof plain.url === 'object' ? plain.url : {};
  const host = str(target.host);
  return (
    <Animated.View entering={enter(0)} style={[s.hero, { borderColor: color + '55' }]}>
      <LinearGradient colors={[color + '2e', color + '08', 'rgba(14,24,37,0)']} start={{ x: 0.5, y: 0 }} end={{ x: 0.5, y: 1 }} style={StyleSheet.absoluteFill} />
      <Seal tone={tone} />
      <Animated.View entering={ZoomIn.delay(300).springify()} style={[s.label, { borderColor: color + '66', backgroundColor: color + '18' }]}>
        <View style={{ width: 7, height: 7, borderRadius: 4, backgroundColor: color }} />
        <Text style={{ color, fontSize: 12, fontFamily: fonts.monoBold, letterSpacing: track(1.6) }}>{str(plain.label)}</Text>
      </Animated.View>
      {CONFIDENCE()[str(plain.confidence)] ? (
        <Text style={{ color: colors.soft, fontSize: 12, fontFamily: fonts.monoBold, letterSpacing: track(0.8) }}>{CONFIDENCE()[str(plain.confidence)]}</Text>
      ) : null}
      <Text accessibilityRole="header" style={s.headline}>{isolate(str(plain.headline))}</Text>
      {plain.summary ? <Text style={s.summary}>{isolate(str(plain.summary))}</Text> : null}
      {host || target.prefix || target.rest ? (
        <View style={s.target}>
          {/* An address reads left to right also in Arabic ('/https://…' otherwise); a message check's Arabic description stays right to left. */}
          <Text selectable numberOfLines={3} style={{ color: colors.faint, fontSize: 13.5, fontFamily: fonts.regular, textAlign: 'center',
            writingDirection: /[\u0600-\u06FF]/.test(`${host}${str(target.rest)}`) ? 'rtl' : 'ltr' }}>
            {str(target.prefix)}<Text style={{ color: colors.text, fontFamily: fonts.bold }}>{host}</Text>{str(target.rest)}
          </Text>
        </View>
      ) : null}
      {checked || plain.checked ? <Text style={{ color: colors.faint, fontSize: 12, fontFamily: fonts.mono }}>{checked || plain.checked}</Text> : null}
    </Animated.View>
  );
}

function SectionTitle({ children, right }: { children: string; right?: string }) {
  return (
    <View style={{ gap: 3 }}>
      <Text style={s.section}>{children}</Text>
      {right ? <Text style={{ color: colors.faint, fontSize: 12.5, fontFamily: fonts.mono }}>{right}</Text> : null}
    </View>
  );
}

function Reasons({ plain, start }: { plain: Plain; start: number }) {
  const reasons = objects<NonNullable<Plain['reasons']>[number]>(plain.reasons);
  if (!reasons.length) return null;
  return (
    <View style={{ gap: 10 }}>
      <Animated.View entering={enter(start)}><SectionTitle>{str(plain.why_title) || t('Why we think so')}</SectionTitle></Animated.View>
      {reasons.map((r, i) => {
        const look = STATE[state(r.tone)];
        return (
          <Animated.View key={`${r.title}-${i}`} entering={enter(start + i + 1)} style={[s.reason, { borderLeftColor: look.color }]}>
            <View style={[s.dot, { backgroundColor: look.color + '18', borderColor: look.color + '44' }]}>
              <Icon name={look.icon} size={19} color={look.color} />
            </View>
            <View style={{ flex: 1, gap: 4 }}>
              <Text style={{ color: colors.text, fontSize: 15.5, fontFamily: fonts.bold, lineHeight: 21 }}>{isolate(str(r.title))}</Text>
              {STRENGTH()[str(r.strength)] ? (
                <Text style={{ color: WEIGHT_COLOR[str(r.strength)], fontSize: 11, fontFamily: fonts.monoBold, letterSpacing: track(0.6) }}>
                  {STRENGTH()[str(r.strength)].toUpperCase()}
                </Text>
              ) : null}
              <Text style={{ color: colors.soft, fontSize: 14, lineHeight: 21, fontFamily: fonts.regular }}>{isolate(str(r.detail))}</Text>
            </View>
          </Animated.View>
        );
      })}
    </View>
  );
}

function Actions({ plain, tone, start }: { plain: Plain; tone: HeroTone; start: number }) {
  const actions = (Array.isArray(plain.actions) ? plain.actions : []).filter((a) => typeof a === 'string');
  if (!actions.length) return null;
  const { color } = HERO[tone];
  return (
    <Animated.View entering={enter(start)} style={s.card}>
      <SectionTitle>{tone === 'safe' ? t('Good to know') : t('What to do')}</SectionTitle>
      {actions.map((a, i) => (
        <View key={`${i}-${a}`} style={{ flexDirection: 'row', gap: 12, alignItems: 'flex-start' }}>
          <View style={[s.number, { backgroundColor: color + '1f', borderColor: color + '55' }]}>
            <Text style={{ color, fontSize: 13, fontFamily: fonts.monoBold }}>{i + 1}</Text>
          </View>
          <Text style={{ flex: 1, color: colors.text, fontSize: 15, lineHeight: 23, fontFamily: fonts.regular }}>{isolate(a)}</Text>
        </View>
      ))}
    </Animated.View>
  );
}

/** One coloured segment per state that grows to its share of the checks. */
function Segment({ share, color, delay }: { share: number; color: string; delay: number }) {
  const grow = useSharedValue(0);
  useEffect(() => { grow.value = withDelay(delay, withTiming(share, { duration: 700, easing: Easing.out(Easing.cubic) })); }, [grow, share, delay]);
  const style = useAnimatedStyle(() => ({ flexGrow: grow.value, flexBasis: 0 }));
  return <Animated.View style={[{ height: 8, backgroundColor: color, borderRadius: 4 }, style]} />;
}

function Checks({ plain, start }: { plain: Plain; start: number }) {
  const checks = objects<NonNullable<Plain['checks']>[number]>(plain.checks);
  if (!checks.length) return null;
  // Neutral facts (info) stay out of the bar: it only shows how the checks came out.
  const counts = ORDER.filter((k) => k !== 'info').map((k) => [k, checks.filter((c) => state(c.state) === k).length] as const).filter(([, n]) => n > 0);
  return (
    <Animated.View entering={enter(start)} style={s.card}>
      <SectionTitle right={str(plain.tally)}>{t('What we checked')}</SectionTitle>
      <View style={{ flexDirection: 'row', gap: 4 }}>
        {counts.map(([k, n], i) => <Segment key={k} share={n} color={STATE[k].color} delay={300 + i * 120} />)}
      </View>
      <View>
        {checks.map((c, i) => {
          const kind = state(c.state);
          const look = STATE[kind];
          return (
            <View key={`${c.name}-${i}`} style={[s.check, i === checks.length - 1 && { borderBottomWidth: 0 }]}>
              <Icon name={kind === 'info' ? 'dot' : look.icon} size={18} color={look.color} />
              <View style={{ flex: 1, gap: 3 }}>
                <Text style={{ color: colors.soft, fontSize: 14.5, fontFamily: fonts.regular }}>{str(c.name)}</Text>
                {str(c.note) ? <Text style={s.small}>{isolate(str(c.note))}</Text> : null}
              </View>
              <Text selectable style={{ maxWidth: '48%', color: kind === 'info' ? colors.text : look.color, fontSize: 14, fontFamily: fonts.semibold, textAlign: 'right' }}>{own(str(c.result))}</Text>
            </View>
          );
        })}
      </View>
    </Animated.View>
  );
}

/** In place of the screenshot: why there is none (a bad certificate, a download, the site down…). */
function NoPreview({ text, start }: { text: string; start: number }) {
  return (
    <Animated.View entering={enter(start)} style={s.card}>
      <SectionTitle>{t('Page preview')}</SectionTitle>
      <View style={s.noPreview}>
        <Icon name="noImage" size={24} color={colors.muted} />
        <View style={{ flex: 1, gap: 4 }}>
          <Text style={{ color: colors.text, fontSize: 15, fontFamily: fonts.bold }}>{t('No preview')}</Text>
          <Text style={s.small}>{text}</Text>
        </View>
      </View>
    </Animated.View>
  );
}

/** The page as our isolated browser saw it; a short explanation when the image can't be shown. */
function Preview({ source, start, why }: { source: { uri: string; headers?: Record<string, string> }; start: number; why: string }) {
  const [failed, setFailed] = useState(false);
  const [ratio, setRatio] = useState(16 / 10);
  // Blurred until asked for: a scanned page can show anything, and phones are looked at in public.
  const [shown, setShown] = useState(false);
  if (failed) return why ? <NoPreview text={why} start={start} /> : null;
  return (
    <Animated.View entering={enter(start)} style={s.card}>
      <SectionTitle>{t('Page preview')}</SectionTitle>
      <View style={{ borderRadius: 14, overflow: 'hidden', borderWidth: 1, borderColor: colors.line, backgroundColor: colors.input }}>
        <Image source={source} style={{ width: '100%', aspectRatio: ratio }} contentFit="cover" contentPosition="top" transition={350}
          cachePolicy="none" accessibilityLabel={t('Screenshot of the scanned page')} blurRadius={shown ? 0 : 45}
          onLoad={(e) => { const { width, height } = e.source; if (width && height) setRatio(Math.max(width / height, 0.75)); }}
          onError={() => setFailed(true)} />
        {!shown ? (
          <View style={[StyleSheet.absoluteFill, { alignItems: 'center', justifyContent: 'center', backgroundColor: 'rgba(4,10,18,.55)' }]}>
            <Button label={t('Show the preview')} icon="image" kind="secondary" onPress={() => setShown(true)} />
          </View>
        ) : null}
      </View>
      <Text style={s.small}>{t('Hidden until you ask: scanned pages can show anything. Taken in an isolated browser on our server; your phone never opened the page.')}</Text>
    </Animated.View>
  );
}

export type ReportProps = {
  plain: Plain;
  again?: { label: string; icon?: IconName; onPress: () => void };
  /** Say "Share this warning" even when dangerous: nothing was "sent" to the user (an IP or a domain). */
  plainShare?: boolean;
  screenshot?: { uri: string; headers?: Record<string, string> } | null;
  /** Buzz once when a fresh result arrives (not when an old report is reopened). */
  haptic?: boolean;
  /** "Checked 2 min ago" under the address, when the screen knows the scan time. */
  checked?: string;
  /** Shown between the summary and the evidence (the AI panel). */
  children?: React.ReactNode;
  /** Downloads this report as a PDF (only where the server can build one). */
  pdf?: () => Promise<void>;
  /** The report a public page can be made of (link, domain and IP reports the user owns). */
  publicLink?: PublicLink | null;
  /** On a warning about a link, message or QR code: a way to the 'What happened?' guides (#141). */
  help?: boolean;
};

/** The full report, drawn natively: verdict, why, what to do, what we checked. */
export function PlainReport({ plain, again, plainShare, screenshot, haptic, checked, children, pdf, publicLink, help }: ReportProps) {
  const [pdfBusy, setPdfBusy] = useState(false);
  const [pdfError, setPdfError] = useState('');
  const downloadPdf = () => {
    if (!pdf || pdfBusy) return;
    setPdfBusy(true); setPdfError('');
    pdf().catch((e) => setPdfError(e instanceof Error && e.message ? e.message : t('The PDF could not be prepared.')))
      .finally(() => setPdfBusy(false));
  };
  const tone = heroTone(plain.tone);
  useEffect(() => {
    if (!haptic) return;
    const kind = tone === 'danger' ? Haptics.NotificationFeedbackType.Error
      : tone === 'caution' ? Haptics.NotificationFeedbackType.Warning : Haptics.NotificationFeedbackType.Success;
    Haptics.notificationAsync(kind).catch(() => {});
  }, [haptic, tone]);

  const text = str(plain.share_text);
  const share = () => { Share.share({ message: text }).catch(() => {}); };
  const warn = tone === 'danger' || tone === 'caution';
  const shareLabel = !warn ? t('Share report') : tone === 'danger' && !plainShare ? t('Warn whoever sent it') : t('Share this warning');
  const reasonCount = objects(plain.reasons).length;
  const after = 2 + reasonCount;

  return (
    <View style={{ gap: 16 }}>
      <Hero plain={plain} tone={tone} checked={checked} />
      <Reasons plain={plain} start={1} />
      <Actions plain={plain} tone={tone} start={after} />
      {help && warn ? (
        <Animated.View entering={enter(after)}>
          <PressableScale scale={0.98} onPress={() => router.push('/help')} style={s.helpLink}>
            <Icon name="shield" size={18} color="#5eead4" />
            <Text style={{ flex: 1, color: '#ccfbf1', fontSize: 14.5, lineHeight: 21, fontFamily: fonts.bold }}>{t('Did you click, pay or type your details? See what to do now.')}</Text>
            <Icon name="chevron" size={16} color="#5eead4" />
          </PressableScale>
        </Animated.View>
      ) : null}
      {text && warn ? (
        <Animated.View entering={enter(after + 1)} style={{ gap: 10 }}>
          <Button label={shareLabel} icon="share" onPress={share} />
          {again ? <Button label={again.label} icon={again.icon ?? 'search'} kind="secondary" onPress={again.onPress} /> : null}
        </Animated.View>
      ) : again || text ? (
        <Animated.View entering={enter(after + 1)} style={{ flexDirection: 'row', gap: 10 }}>
          {again ? <Button label={again.label} icon={again.icon ?? 'search'} onPress={again.onPress} flex={1} /> : null}
          {text ? (
            <PressableScale accessibilityLabel={shareLabel} onPress={share} style={[s.shareRound, !again && { flex: 1, flexDirection: 'row', gap: 8 }]}>
              <Icon name="share" size={19} color={colors.text} />
              {!again ? <Text style={{ color: colors.text, fontSize: 15, fontFamily: fonts.bold }}>{shareLabel}</Text> : null}
            </PressableScale>
          ) : null}
        </Animated.View>
      ) : null}
      {pdf ? (
        <Animated.View entering={enter(after + 1)} style={{ gap: 6 }}>
          <Button label={t('Download PDF')} icon="download" kind="secondary" busy={pdfBusy} onPress={downloadPdf} />
          {pdfError ? <Text style={[s.small, { textAlign: 'center', color: colors.red }]}>{pdfError}</Text> : null}
        </Animated.View>
      ) : null}
      {publicLink ? <ShareLink link={publicLink} start={after + 1} /> : null}
      <Checks plain={plain} start={after + 2} />
      {screenshot ? <Preview source={screenshot} start={after + 3} why={str(plain.no_preview)} />
        : str(plain.no_preview) ? <NoPreview text={str(plain.no_preview)} start={after + 3} /> : null}
      {children}
      <Text style={[s.small, { textAlign: 'center' }]}>{t('A scan checks known warning signs at one moment in time. It can’t guarantee that something is safe.')}</Text>
    </View>
  );
}

const s = StyleSheet.create({
  helpLink: { flexDirection: 'row', alignItems: 'center', gap: 10, padding: 14, borderRadius: 14, borderWidth: 1, borderColor: 'rgba(94,234,212,.45)', backgroundColor: 'rgba(94,234,212,.07)' },
  hero: { alignItems: 'center', gap: 12, paddingVertical: 26, paddingHorizontal: 20, borderRadius: 28, borderWidth: 1, overflow: 'hidden', backgroundColor: 'rgba(14,24,37,.92)' },
  label: { flexDirection: 'row', alignItems: 'center', gap: 8, paddingVertical: 6, paddingHorizontal: 13, borderRadius: 999, borderWidth: 1 },
  headline: { color: colors.text, fontSize: 26, lineHeight: 32, fontFamily: fonts.extrabold, letterSpacing: track(-0.7), textAlign: 'center' },
  summary: { color: colors.soft, fontSize: 15.5, lineHeight: 24, fontFamily: fonts.regular, textAlign: 'center' },
  target: { alignSelf: 'stretch', paddingVertical: 10, paddingHorizontal: 14, borderRadius: 14, borderWidth: 1, borderColor: colors.line, backgroundColor: 'rgba(9,19,32,.85)' },
  section: { color: colors.text, fontSize: 19, fontFamily: fonts.bold, letterSpacing: track(-0.4) },
  card: { gap: 14, padding: 18, borderRadius: 22, borderWidth: 1, borderColor: colors.line, backgroundColor: 'rgba(14,24,37,.9)' },
  reason: { flexDirection: 'row', gap: 13, padding: 15, borderRadius: 18, borderWidth: 1, borderLeftWidth: 3, borderColor: colors.line, backgroundColor: '#0e1825' },
  dot: { width: 36, height: 36, borderRadius: 12, alignItems: 'center', justifyContent: 'center', borderWidth: 1 },
  number: { width: 26, height: 26, borderRadius: 9, alignItems: 'center', justifyContent: 'center', borderWidth: 1, marginTop: -1 },
  check: { flexDirection: 'row', alignItems: 'center', gap: 11, paddingVertical: 11, borderBottomWidth: 1, borderBottomColor: 'rgba(145,188,220,.1)' },
  shareRound: { width: 50, height: 50, borderRadius: 12, alignItems: 'center', justifyContent: 'center', backgroundColor: '#132437', borderWidth: 1, borderColor: '#2c485f' },
  small: { color: colors.faint, fontSize: 12.5, lineHeight: 19, fontFamily: fonts.regular },
  noPreview: { flexDirection: 'row', gap: 12, alignItems: 'flex-start', padding: 16, borderRadius: 14, borderWidth: 1,
    borderStyle: 'dashed', borderColor: colors.line, backgroundColor: colors.input },
});
