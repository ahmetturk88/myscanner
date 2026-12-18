import { router, useLocalSearchParams } from 'expo-router';
import { useEffect, useState } from 'react';
import { Text, View } from 'react-native';
import Animated from 'react-native-reanimated';

import { guideIcon, helpStyles as s } from '@/components/help';
import { Icon } from '@/components/icon';
import { enter, PressableScale } from '@/components/motion';
import { Screen } from '@/components/screen';
import { Button, ErrorText, Skeleton } from '@/components/ui';
import { openAction } from '@/lib/ai-actions';
import { type HelpGuide, type HelpIndex, type HelpList, loadGuide, loadGuides, loadTicks, saveTicks } from '@/lib/help';
import { t } from '@/lib/i18n';
import { colors } from '@/lib/theme';

type Loaded = { index: HelpIndex; guide: HelpGuide; tools: Record<string, string> };

function Step({ text, done, onToggle }: { text: string; done: boolean; onToggle: () => void }) {
  return (
    <PressableScale scale={0.99} onPress={onToggle} accessibilityRole="checkbox" accessibilityState={{ checked: done }} style={s.step}>
      <View style={[s.box, done && s.boxOn]}>{done ? <Icon name="check" size={14} color="#05202d" /> : null}</View>
      <Text style={[s.stepText, done && s.stepDone]}>{text}</Text>
    </PressableScale>
  );
}

/** One guide: what to do, in order, with ticks kept on this phone. */
export default function HelpGuideScreen() {
  const slug = String(useLocalSearchParams<{ slug: string }>().slug ?? '');
  // Everything is kept with the guide it belongs to, so opening another guide never shows the last one's text or ticks.
  const [loaded, setLoaded] = useState<{ slug: string; data?: Loaded; error?: string | null } | null>(null);
  const [others, setOthers] = useState<HelpList['guides']>([]);
  const [saved, setSaved] = useState<{ slug: string; ticks: string[]; open: string[] } | null>(null);

  useEffect(() => {
    loadGuide(slug).then((data) => setLoaded({ slug, data })).catch((e) => setLoaded({ slug, error: e?.message ?? null }));
    loadGuides().then((l) => setOthers(l.guides.filter((g) => g.slug !== slug))).catch(() => {});
    loadTicks(slug).then((ticks) => setSaved({ slug, ticks,
      open: [...new Set(ticks.map((k) => k.split('-').slice(0, 2).join('-')).filter((k) => k.includes('-b')))] }));
  }, [slug]);

  const data = loaded?.slug === slug ? loaded.data ?? null : null;
  const error = loaded?.slug === slug ? loaded.error ?? null : null;
  const ticks = saved?.slug === slug ? saved.ticks : [];
  const open = saved?.slug === slug ? saved.open : [];
  const update = (next: { ticks?: string[]; open?: string[] }) => setSaved({ slug, ticks, open, ...next });

  const toggle = (key: string) => {
    const next = ticks.includes(key) ? ticks.filter((k) => k !== key) : [...ticks, key];
    update({ ticks: next });
    saveTicks(slug, next);
  };
  const clear = () => { update({ ticks: [] }); saveTicks(slug, []); };
  const steps = (items: string[], key: string) => items.map((text, i) => (
    <Step key={`${key}-${i}`} text={text} done={ticks.includes(`${key}-${i}`)} onToggle={() => toggle(`${key}-${i}`)} />
  ));

  const guide = data?.guide;
  return (
    <Screen back title={guide?.title ?? t('What happened?')} eyebrow={data?.index.title ?? t('Help guides')} largeTitle={guide?.title} subtitle={guide?.summary}>
      {!data ? (error ? <ErrorText>{error}</ErrorText> : <><Skeleton height={60} /><Skeleton height={180} /></>) : (
        <>
          <Animated.View entering={enter(0)} style={s.calm}><Text style={s.calmText}>{data.index.calm}</Text></Animated.View>
          {data.guide.sections.map((section, n) => (
            <Animated.View key={`s${n}`} entering={enter(n + 1)} style={s.section}>
              <Text style={s.heading}>{section.heading}</Text>
              {section.steps ? steps(section.steps, `s${n}`) : null}
              {(section.branches ?? []).map((branch, b) => {
                const id = `s${n}-b${b}`;
                const shown = open.includes(id) || (section.branches ?? []).length === 1;
                return (
                  <View key={id} style={s.branch}>
                    <PressableScale scale={0.99} accessibilityRole="button" accessibilityState={{ expanded: shown }}
                      onPress={() => update({ open: open.includes(id) ? open.filter((k) => k !== id) : [...open, id] })} style={s.branchHead}>
                      <Text style={[s.branchLabel, shown && { color: colors.cyan }]}>{branch.label}</Text>
                      <Icon name="chevron" size={18} color={colors.faint} />
                    </PressableScale>
                    {shown ? <View style={s.branchBody}>{steps(branch.steps, id)}</View> : null}
                  </View>
                );
              })}
            </Animated.View>
          ))}
          <View style={{ gap: 8 }}>
            <Text style={s.note}>{data.index.checklist_note}</Text>
            {ticks.length ? <Button label={data.index.clear} icon="trash" kind="secondary" onPress={clear} /> : null}
          </View>
          {data.guide.avoid.length ? (
            <View style={s.section}>
              <Text style={s.heading}>{data.index.avoid}</Text>
              {data.guide.avoid.map((item, i) => (
                <View key={i} style={s.avoid}><Icon name="alert" size={18} color={colors.amber} /><Text style={s.stepText}>{item}</Text></View>
              ))}
            </View>
          ) : null}
          {data.guide.tools.length ? (
            <View style={s.section}>
              <Text style={s.heading}>{data.index.tools}</Text>
              {data.guide.tools.map((tool) => (
                <Button key={tool} label={data.tools[tool] ?? tool} icon="shield" kind="secondary" onPress={() => openAction({ tool })} />
              ))}
            </View>
          ) : null}
          {others.length ? (
            <View style={s.section}>
              <Text style={s.heading}>{data.index.others}</Text>
              {others.map((other) => (
                <PressableScale key={other.slug} scale={0.98} onPress={() => router.replace({ pathname: '/help/[slug]', params: { slug: other.slug } })} style={s.card}>
                  <View style={s.icon}><Icon name={guideIcon(other.icon)} size={18} color={colors.cyan} /></View>
                  <Text style={[s.title, { flex: 1 }]}>{other.title}</Text>
                </PressableScale>
              ))}
            </View>
          ) : null}
        </>
      )}
    </Screen>
  );
}
