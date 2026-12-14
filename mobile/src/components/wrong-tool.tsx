import { router } from 'expo-router';
import { Text, View } from 'react-native';

import { Button } from '@/components/ui';
import { t } from '@/lib/i18n';
import type { Home } from '@/lib/input-kind';
import { colors, fonts } from '@/lib/theme';

// Each translated with a literal string.
const SAYS: Record<Home, () => string> = {
  ip: () => t('This is an IP address. IP Lookup is the tool for it.'),
  email: () => t('This is an email address. Email Checker is the tool for it.'),
  url: () => t('This is a link. URL Scanner is the tool for it.'),
  domain: () => t('This is a domain name. Domain Lookup is the tool for it.'),
  message: () => t('This looks like a message, not a link. Message Check is the tool for it.'),
};
const OPEN: Record<Home, () => string> = {
  ip: () => t('Open IP Lookup'), email: () => t('Open Email Checker'), url: () => t('Open URL Scanner'),
  domain: () => t('Open Domain Lookup'), message: () => t('Open Message Check'),
};

/** The right tool, filled in. Nothing starts there until the person taps its button (#86, #92). */
function open(home: Home, value: string) {
  const text = value.trim();
  if (home === 'url') router.navigate({ pathname: '/', params: { check: text.slice(0, 500) } });
  else if (home === 'message') router.navigate({ pathname: '/message', params: { text: text.slice(0, 6000) } });
  else router.navigate({ pathname: '/tool/[name]', params: { name: home, fill: text.slice(0, 254) } });
}

/** What was typed belongs to another tool (#92); home null: it isn't a valid IP address. */
export function WrongTool({ home, value }: { home: Home | null; value: string }) {
  return (
    <View accessibilityRole="alert" style={{ gap: 10, padding: 14, borderRadius: 16, borderWidth: 1, borderColor: 'rgba(251,191,36,.45)', backgroundColor: 'rgba(251,191,36,.08)' }}>
      <Text style={{ color: colors.amber, fontSize: 14, lineHeight: 21, fontFamily: fonts.medium }}>
        {home ? SAYS[home]() : t('This isn’t a valid IP address. Each of the four numbers goes from 0 to 255, like 8.8.8.8.')}
      </Text>
      {home ? <Button kind="secondary" label={OPEN[home]()} arrow="→" onPress={() => open(home, value)} /> : null}
    </View>
  );
}
