import { router } from 'expo-router';
import { useState } from 'react';
import { StyleSheet, Text, View } from 'react-native';
import Animated from 'react-native-reanimated';

import { enter, PressableScale } from '@/components/motion';
import { Button } from '@/components/ui';
import { t } from '@/lib/i18n';
import { colors, fonts } from '@/lib/theme';

type Outside = { host: string; url: string; kind?: string };

const KIND = (): Record<string, [string, string]> => ({
  listed: [t('On a threat list'), colors.red],
  lookalike: [t('Copies a brand name'), colors.amber],
  betting: [t('Betting site'), colors.amber],
});

/** The website's links to other sites (as on the website): each can be checked with the link scanner; nothing opens here. */
export function OutsideSites({ result, start = 0 }: { result: any; start?: number }) {
  const [all, setAll] = useState(false);
  const raw = result?.crawl?.outside_sites;
  const sites: Outside[] = (Array.isArray(raw) ? raw : []).filter((x: any) => x && typeof x.host === 'string' && typeof x.url === 'string'
    && /^https?:\/\/\S{1,490}$/i.test(x.url)).slice(0, 60);
  if (!sites.length) return null;
  const kinds = KIND();
  const shown = all ? sites : sites.slice(0, 10);
  return (
    <Animated.View entering={enter(start)} style={s.card}>
      <Text style={s.title}>{t('Links to other sites')}</Text>
      {shown.map((site) => {
        const kind = site.kind ? kinds[site.kind] : undefined;
        return (
          <View key={site.url} style={s.row}>
            <View style={{ flex: 1, gap: 4 }}>
              <Text numberOfLines={1} style={s.host}>{site.host}</Text>
              {kind ? <Text style={[s.badge, { color: kind[1], borderColor: kind[1] + '66' }]}>{kind[0]}</Text> : null}
            </View>
            <PressableScale accessibilityRole="button" accessibilityLabel={`${t('Check it')}: ${site.host}`}
              onPress={() => router.navigate({ pathname: '/', params: { check: site.url } })} style={s.check}>
              <Text style={s.checkText}>{t('Check it')}</Text>
            </PressableScale>
          </View>
        );
      })}
      {sites.length > 10 && !all ? <Button label={t('Show all sites')} kind="secondary" onPress={() => setAll(true)} /> : null}
      <Text style={s.small}>{t('Check it opens the link checker with the address filled in. Nothing is opened on your device.')}</Text>
    </Animated.View>
  );
}

const s = StyleSheet.create({
  card: { gap: 4, padding: 18, borderRadius: 22, borderWidth: 1, borderColor: colors.line, backgroundColor: 'rgba(14,24,37,.9)' },
  title: { color: colors.text, fontSize: 17, fontFamily: fonts.bold, marginBottom: 6 },
  row: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingVertical: 10, borderBottomWidth: 1, borderBottomColor: 'rgba(145,188,220,.1)' },
  host: { color: colors.text, fontSize: 14.5, fontFamily: fonts.semibold, writingDirection: 'ltr', textAlign: 'left' },
  badge: { alignSelf: 'flex-start', fontSize: 11.5, fontFamily: fonts.semibold, paddingVertical: 2, paddingHorizontal: 8, borderRadius: 999, borderWidth: 1 },
  check: { paddingVertical: 8, paddingHorizontal: 14, borderRadius: 12, borderWidth: 1, borderColor: colors.cyan + '66', backgroundColor: 'rgba(119,220,255,.08)' },
  checkText: { color: colors.cyan, fontSize: 13.5, fontFamily: fonts.bold },
  small: { color: colors.faint, fontSize: 12.5, lineHeight: 19, fontFamily: fonts.regular, marginTop: 8 },
});
