import { router } from 'expo-router';

import { SITE } from '@/lib/api';
import { guideTitle } from '@/lib/help';
import { lang, t } from '@/lib/i18n';
import { openLink } from '@/lib/open-link';
import { toolByName } from '@/lib/tools';

/**
 * Buttons under the assistant's answers (#139). The server names a tool from this list and may add a
 * value from the user's own message. A button only opens the tool with its box filled in; nothing is
 * checked until the user taps the tool's own button (#86). A password box is never filled.
 * A "help" button opens one of the 'What happened?' guides (#141).
 */
export type AIAction = { tool: string; fill?: string; guide?: string };
const GUIDE = /^[a-z-]{1,40}$/;

const TOOLS = ['url', 'site', 'file', 'email', 'ip', 'domain', 'ssl', 'subdomain', 'qr', 'password', 'message', 'contact'];

/** The actions the app can show, at most three, with any fill cut to a sane length. */
export function usableActions(actions: unknown): AIAction[] {
  if (!Array.isArray(actions)) return [];
  return actions
    .filter((a): a is AIAction => !!a && typeof a === 'object' && (TOOLS.includes((a as AIAction).tool)
      || ((a as AIAction).tool === 'help' && typeof (a as AIAction).guide === 'string' && GUIDE.test((a as AIAction).guide as string))))
    .slice(0, 3)
    .map((a) => a.tool === 'help' ? { tool: 'help', guide: a.guide }
      : { tool: a.tool, ...(typeof a.fill === 'string' && a.fill && a.tool !== 'password' ? { fill: a.fill.slice(0, 500) } : {}) });
}

export function actionTitle(action: AIAction) {
  if (action.tool === 'help') return (action.guide && guideTitle(action.guide)) || t('Open the guide');
  return action.tool === 'contact' ? t('Contact and feedback') : (toolByName(action.tool)?.title ?? action.tool);
}

export function openAction(action: AIAction) {
  const { tool, fill } = action;
  if (tool === 'help') return router.push({ pathname: '/help/[slug]', params: { slug: action.guide ?? '' } });
  if (tool === 'contact') return openLink(`${SITE}/contact?lang=${lang()}`);
  if (tool === 'url') return fill ? router.navigate({ pathname: '/', params: { check: fill } }) : router.navigate('/');
  const route = toolByName(tool)?.route;
  if (route && route !== 'url') return router.push(route as any);
  router.push({ pathname: '/tool/[name]', params: fill ? { name: tool, fill } : { name: tool } });
}
