import { router } from 'expo-router';
import { useEffect, useState } from 'react';
import { Text, View } from 'react-native';
import Animated from 'react-native-reanimated';

import { Icon } from '@/components/icon';
import { enter, PressableScale } from '@/components/motion';
import { Screen } from '@/components/screen';
import { ErrorText, Skeleton } from '@/components/ui';
import { guideIcon, helpStyles as s } from '@/components/help';
import { type HelpList, loadGuides, rememberTitles } from '@/lib/help';
import { t } from '@/lib/i18n';
import { colors } from '@/lib/theme';

/** "What happened?": the step-by-step guides after a scam (#141). No account and no AI request needed. */
export default function HelpIndex() {
  const [list, setList] = useState<HelpList | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    loadGuides().then((l) => { rememberTitles(l); setList(l); }).catch((e) => setError(e?.message ?? null));
  }, []);
  return (
    <Screen back title={t('What happened?')} eyebrow={t('Help guides')} largeTitle={list?.index.title ?? t('What happened?')} subtitle={list?.index.intro}>
      {list ? (
        <>
          <Animated.View entering={enter(0)} style={s.calm}><Text style={s.calmText}>{list.index.calm}</Text></Animated.View>
          {list.guides.map((guide, i) => (
            <Animated.View key={guide.slug} entering={enter(i + 1)}>
              <PressableScale scale={0.98} onPress={() => router.push({ pathname: '/help/[slug]', params: { slug: guide.slug } })} style={s.card}>
                <View style={s.icon}><Icon name={guideIcon(guide.icon)} size={20} color={colors.cyan} /></View>
                <View style={{ flex: 1, gap: 4 }}>
                  <Text style={s.title}>{guide.title}</Text>
                  <Text style={s.detail}>{guide.summary}</Text>
                </View>
                <Icon name="chevron" size={18} color={colors.faint} />
              </PressableScale>
            </Animated.View>
          ))}
        </>
      ) : error ? <ErrorText>{error}</ErrorText> : [0, 1, 2, 3].map((i) => <Skeleton key={i} height={86} />)}
    </Screen>
  );
}
