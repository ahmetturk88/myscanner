/* Reopens a saved report on its own tool page (?report=<id>), exactly as it was, with a note that it is saved. */
(function (root) {
  'use strict';
  function el(tag, cls, text) { const e = root.document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; }
  function notice(meta, id) {
    const box = el('aside', 'sv-note');
    box.setAttribute('role', 'note');
    const copy = el('div', 'sv-copy');
    const head = el('strong', '', 'Saved report');
    // #117: the date stays one left-to-right piece in Arabic ("2026-12-14 18:45 UTC"), apart from the heading.
    const when = el('span', 'sv-when', typeof meta.date === 'string' ? meta.date.slice(0, 16).replace('T', ' ') + ' UTC' : '');
    when.dir = 'ltr';
    copy.append(head, when, el('p', '', 'This is the result as it was then; check again for today’s.'));
    const remove = el('button', 'sv-delete', 'Delete this report');
    remove.type = 'button';
    remove.addEventListener('click', async () => {
      if (!root.confirm('Delete this report? This can’t be undone.')) return;
      const token = root.document.querySelector('meta[name="csrf-token"]');
      const response = await root.fetch('/api/reports/saved/' + id + '/delete', {method: 'POST', credentials: 'same-origin',
        headers: {'X-CSRFToken': token ? token.content : '', Accept: 'application/json'}}).catch(() => null);
      if (response && response.ok) root.location.assign('/');
    });
    box.append(copy, remove);
    return box;
  }
  /** kinds: the saved kinds this page shows; show(result) draws it; at: the element the note goes before. */
  function open(kinds, show, at) {
    const id = new URLSearchParams(root.location.search).get('report');
    if (!/^\d{1,12}$/.test(id || '')) return false;
    root.fetch('/api/reports/saved/' + id, {credentials: 'same-origin', cache: 'no-store', headers: {Accept: 'application/json'}})
      .then(r => (r.ok ? r.json() : null))
      .then(meta => {
        if (!meta) return;
        const result = meta.result;
        if (!kinds.includes(meta.kind) || !result || typeof result !== 'object' || Array.isArray(result)) {
          root.location.replace('/reports/saved/' + id + '?summary=1');
          return;
        }
        show(result);
        const anchor = root.document.querySelector(at);
        if (anchor && anchor.parentNode) {
          const note = notice(meta, id);
          anchor.parentNode.insertBefore(note, anchor);
          note.scrollIntoView({block: 'start'});
          // #116: a new check on this page replaces the saved report, so its note and ?report= go.
          const leave = (event) => {
            if (event.type === 'click' && !(event.target.closest && event.target.closest('[data-tool-submit]'))) return;
            note.remove();
            const url = new URL(root.location.href);
            url.searchParams.delete('report');
            root.history.replaceState(root.history.state, '', url.pathname + url.search + url.hash);
            root.document.removeEventListener('submit', leave, true);
            root.document.removeEventListener('click', leave, true);
          };
          root.document.addEventListener('submit', leave, true);
          root.document.addEventListener('click', leave, true);  // the email checker sends with a button
        }
      })
      .catch(() => {});
    return true;
  }
  root.SavedView = {open};
})(window);
