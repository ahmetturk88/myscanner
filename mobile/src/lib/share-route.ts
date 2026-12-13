/**
 * Where something shared to MyScanner from another app opens (#86). A link opens the URL scanner, an email
 * address the email checker, a file the file scanner, and a message or a screenshot the message check.
 * Nothing is checked on arrival: the screen opens with the item filled in and the user taps the button.
 */
export type SharedFile = { path?: string | null; mimeType?: string | null; fileName?: string | null; size?: number | null };
export type Shared = { text?: string | null; webUrl?: string | null; files?: SharedFile[] | null };
export type ShareRoute = { pathname: string; params: Record<string, string> };

const LINK = /^(?:https?:\/\/|www\.)[^\s<>"]{1,480}$/i;
const EMAIL = /^[^\s@<>"(),;:]{1,64}@[a-z0-9.-]{1,253}\.[a-z]{2,24}$/i;

/** A local file path as a URI the upload can read. */
const asUri = (path: string) => (/^[a-z]+:\/\//i.test(path) ? path : `file://${path}`);

export function shareRoute(shared: Shared): ShareRoute | null {
  const file = (shared.files ?? []).find((f) => typeof f?.path === 'string' && f.path);
  if (file?.path) {
    const uri = asUri(file.path);
    if (file.mimeType?.startsWith('image/')) {
      return { pathname: '/message', params: { image: uri, name: (file.fileName || 'shared image').slice(0, 200), mime: file.mimeType } };
    }
    return { pathname: '/file', params: { shared: uri, name: (file.fileName || 'shared file').slice(0, 200),
      mime: file.mimeType || '', size: typeof file.size === 'number' && file.size > 0 ? String(file.size) : '' } };
  }
  const text = [shared.text, shared.webUrl].filter((v): v is string => typeof v === 'string' && !!v.trim())
    .map((v) => v.trim()).filter((v, i, all) => all.indexOf(v) === i).join('\n').slice(0, 4000);
  if (!text) return null;
  if (LINK.test(text)) return { pathname: '/', params: { check: /^www\./i.test(text) ? `https://${text}` : text } };
  const address = text.replace(/^mailto:/i, '').split('?')[0];
  if (EMAIL.test(address)) return { pathname: '/tool/[name]', params: { name: 'email', fill: address.toLowerCase() } };
  return { pathname: '/message', params: { text } };
}
