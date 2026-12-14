import * as Haptics from '@/lib/haptics';
import { useState } from 'react';
import { Pressable, Text, View } from 'react-native';
import Animated, { FadeIn, LinearTransition } from 'react-native-reanimated';

import { Icon, type IconName } from '@/components/icon';
import { enter } from '@/components/motion';
import { lang, t } from '@/lib/i18n';
import { colors, fonts } from '@/lib/theme';
import ABOUT from '@/lib/tool-about.json';

// The same texts as the website (services/tool_about.json; a test keeps the two copies equal) (#97).
type About = { name: string; line: string; does: string[]; features: string[]; when: string[]; limits: string[]; full: string };
const TEXTS = ABOUT as Record<string, Record<'en' | 'ar' | 'tr', About>>;

function Part({ icon, title, items, tint }: { icon: IconName; title: string; items: string[]; tint: string }) {
  return (
    <View style={{ gap: 8 }}>
      <View style={{ flexDirection: 'row', alignItems: 'center', gap: 8 }}>
        <Icon name={icon} size={15} color={tint} />
        <Text style={{ color: colors.text, fontSize: 15, fontFamily: fonts.bold }}>{title}</Text>
      </View>
      {items.map((item) => (
        <View key={item} style={{ flexDirection: 'row', gap: 10 }}>
          <View style={{ width: 5, height: 5, borderRadius: 3, marginTop: 8, backgroundColor: tint }} />
          <Text style={{ flex: 1, color: colors.soft, fontSize: 14, lineHeight: 21, fontFamily: fonts.regular }}>{item}</Text>
        </View>
      ))}
    </View>
  );
}

/** What the tool is, what it does, its features, when to use it and what it doesn't do; the full explanation on request. */
export function AboutTool({ tool, start = 3 }: { tool: string; start?: number }) {
  const [full, setFull] = useState(false);
  const texts = TEXTS[tool];
  if (!texts) return null;
  const about = texts[lang() as 'en' | 'ar' | 'tr'] ?? texts.en;
  return (
    <Animated.View entering={enter(start)} layout={LinearTransition.duration(240)}
      style={{ gap: 18, padding: 18, borderRadius: 24, borderWidth: 1, borderColor: colors.line, backgroundColor: 'rgba(14,24,37,.9)' }}>
      <View style={{ gap: 6 }}>
        <Text style={{ color: colors.cyan, fontSize: 12, fontFamily: fonts.semibold }}>{t('About this tool')}</Text>
        <Text style={{ color: colors.text, fontSize: 19, fontFamily: fonts.bold }}>{about.name}</Text>
        <Text style={{ color: colors.soft, fontSize: 15, lineHeight: 23, fontFamily: fonts.medium }}>{about.line}</Text>
      </View>
      <Part icon="search" title={t('What it does')} items={about.does} tint={colors.cyan} />
      <Part icon="check" title={t('Features')} items={about.features} tint={colors.green} />
      <Part icon="info" title={t('When to use it')} items={about.when} tint={colors.cyan} />
      <Part icon="alert" title={t('What it doesn’t do')} items={about.limits} tint={colors.amber} />
      {full ? (
        <Animated.View entering={FadeIn.duration(260)} style={{ gap: 6 }}>
          <Text style={{ color: colors.text, fontSize: 15, fontFamily: fonts.bold }}>{t('The full explanation')}</Text>
          <Text selectable style={{ color: colors.soft, fontSize: 14, lineHeight: 22, fontFamily: fonts.regular }}>{about.full}</Text>
        </Animated.View>
      ) : null}
      <Pressable accessibilityRole="button" accessibilityState={{ expanded: full }}
        onPress={() => { Haptics.selectionAsync().catch(() => {}); setFull(!full); }}
        style={({ pressed }) => [{ alignSelf: 'flex-start', paddingVertical: 8 }, pressed && { opacity: 0.7 }]}>
        <Text style={{ color: colors.cyan, fontSize: 14, fontFamily: fonts.semibold }}>{full ? t('Hide the full explanation') : t('Read the full explanation')}</Text>
      </Pressable>
    </Animated.View>
  );
}
