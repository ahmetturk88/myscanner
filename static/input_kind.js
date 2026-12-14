/* Each tool's box knows its own kind of input (#92). An IP address typed into the
   link scanner, a domain typed into IP Lookup or an email address typed into
   Domain Lookup is not checked: the box says what it is and links to the right
   tool, filled in (?q=), where nothing starts until the person presses the button.
   The same rules as services/input_kind.py; tests/input_kind_cases.json keeps them in step.
   A box opts in with data-tool-box="url|ip|email|domain|subdomain|ssl|site". */
(function (root) {
  'use strict';
  const SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;
  const EMAIL = /^[^\s@/:]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/i;
  const DOMAIN = /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\.?$/i;
  const HOST_THEN_MORE = /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}(?::\d{1,5})?[/?#]/i;
  const IPV4_THEN_MORE = /^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?[/?#]/;
  const IPV4_PORT = /^\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}$/;
  const IPV4_LIKE = /^\d+(?:\.\d+){1,}$/;
  const IPV6_LIKE = /^\[?[0-9a-f:.]*:[0-9a-f:.]*\]?$/i;

  function isIPv4(text) {
    const parts = text.split('.');
    return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255 && (p === '0' || p[0] !== '0'));
  }
  function isIPv6(text) {
    if (!/^[0-9a-f:.]+$/i.test(text) || text.split('::').length > 2) return false;
    let groups = text.split(':');
    const last = groups[groups.length - 1];
    let need = 8;
    if (last.includes('.')) { if (!isIPv4(last)) return false; groups = groups.slice(0, -1); need = 6; }
    const filled = groups.filter((g) => g !== '');
    if (!filled.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return false;
    if (text.includes('::')) return filled.length < need && !/:::/.test(text)
      && !(text.startsWith(':') && !text.startsWith('::')) && !(text.endsWith(':') && !text.endsWith('::'));
    return filled.length === need && groups.length === need;
  }

  function classify(value) {
    let text = typeof value === 'string' ? value.trim() : '';
    if (!text) return 'empty';
    if (/\s/.test(text)) return 'text';
    if (/^mailto:/i.test(text)) text = text.slice(7).split('?')[0];
    if (SCHEME.test(text) || /^www\./i.test(text) || HOST_THEN_MORE.test(text) || IPV4_THEN_MORE.test(text) || IPV4_PORT.test(text)) return 'url';
    const bare = text.startsWith('[') && text.endsWith(']') ? text.slice(1, -1) : text;
    if (isIPv4(bare) || isIPv6(bare)) return 'ip';
    if (IPV4_LIKE.test(text) || (IPV6_LIKE.test(text) && (text.match(/:/g) || []).length >= 2)) return 'bad_ip';
    if (EMAIL.test(text)) return 'email';
    if (DOMAIN.test(text)) return 'domain';
    return 'other';
  }

  const ACCEPTS = { url: ['url', 'domain'], ip: ['ip'], email: ['email'], domain: ['domain', 'url'], subdomain: ['domain', 'url'], ssl: ['domain', 'url'], site: ['domain', 'url'] };
  const HOME = { ip: 'ip', bad_ip: 'ip', email: 'email', url: 'url', domain: 'domain', text: 'message' };
  const SAYS = {
    ip: 'This is an IP address. IP Lookup is the tool for it.',
    email: 'This is an email address. Email Checker is the tool for it.',
    url: 'This is a link. URL Scanner is the tool for it.',
    domain: 'This is a domain name. Domain Lookup is the tool for it.',
    message: 'This looks like a message, not a link. Message Check is the tool for it.',
  };
  const BAD_IP = 'This isn’t a valid IP address. Each of the four numbers goes from 0 to 255, like 8.8.8.8.';
  const PAGES = { ip: '/ip-check', email: '/email-check', url: '/', domain: '/domain-lookup', message: '/message-check' };
  const OPEN = { ip: 'Open IP Lookup', email: 'Open Email Checker', url: 'Open URL Scanner', domain: 'Open Domain Lookup', message: 'Open Message Check' };

  function mismatch(tool, value) {
    const accepts = ACCEPTS[tool];
    if (!accepts) return null;
    const kind = classify(value);
    if (accepts.includes(kind) || kind === 'empty' || kind === 'other') return null;
    if (kind === 'bad_ip') return tool === 'ip' || tool === 'url' ? { error: BAD_IP, wrong_tool: { kind, tool: null, page: null } } : null;
    if (kind === 'text' && tool !== 'url') return null;
    const home = HOME[kind];
    if (accepts.includes(home)) return null;
    return { error: SAYS[home], wrong_tool: { kind, tool: home, page: PAGES[home] } };
  }

  root.InputKind = { classify, mismatch };
  if (typeof document === 'undefined') return;

  function clear(input) {
    const note = input.__toolNote;
    if (note) { note.remove(); input.__toolNote = null; input.removeAttribute('aria-invalid'); }
  }

  /** True when the box's value belongs elsewhere; then the note is shown and nothing is sent. */
  function stop(input) {
    clear(input);
    const found = mismatch(input.dataset.toolBox, input.value);
    if (!found) return false;
    const note = document.createElement('p');
    note.className = 'tool-mismatch';
    note.setAttribute('role', 'alert');
    note.append(document.createTextNode(found.error));
    const home = found.wrong_tool.tool;
    if (home) {
      const link = document.createElement('a');
      link.className = 'tool-mismatch-go';
      // Only the message tool has no box to fill: it reads screenshots.
      link.href = PAGES[home] + (home === 'message' ? '' : '?q=' + encodeURIComponent(input.value.trim().slice(0, 500)));
      link.textContent = OPEN[home];
      note.append(' ', link);
    }
    const row = input.parentElement;
    row.insertAdjacentElement('afterend', note);
    input.__toolNote = note;
    input.setAttribute('aria-invalid', 'true');
    input.focus();
    return true;
  }

  const boxOf = (node) => node && node.querySelector ? node.querySelector('[data-tool-box]') : null;
  document.addEventListener('submit', (event) => {
    const input = boxOf(event.target);
    if (input && stop(input)) { event.preventDefault(); event.stopImmediatePropagation(); }
  }, true);
  // Boxes outside a form (the email checker) send with a button or Enter.
  document.addEventListener('click', (event) => {
    const button = event.target.closest && event.target.closest('[data-tool-submit]');
    const input = button && document.getElementById(button.dataset.toolSubmit);
    if (input && stop(input)) { event.preventDefault(); event.stopImmediatePropagation(); }
  }, true);
  document.addEventListener('keydown', (event) => {
    const input = event.target;
    if (event.key !== 'Enter' || !input.dataset || !input.dataset.toolBox || input.form) return;
    if (stop(input)) { event.preventDefault(); event.stopImmediatePropagation(); }
  }, true);
  document.addEventListener('input', (event) => { if (event.target.dataset && event.target.dataset.toolBox) clear(event.target); });

  // Sent here from another tool: fill the box, start nothing.
  function prefill() {
    const q = new URLSearchParams(window.location.search).get('q');
    const input = document.querySelector('[data-tool-box]');
    if (!q || !input || input.type === 'password') return;
    input.value = q.slice(0, Number(input.getAttribute('maxlength')) || 500);
    input.focus();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', prefill); else prefill();
})(typeof window !== 'undefined' ? window : globalThis);
