// share-link-v1: the owner of a link, domain or IP report makes a public page of it, after reading what it shows.
(() => {
  'use strict';
  const el = (tag, cls, text) => { const node = document.createElement(tag); if (cls) node.className = cls; if (text) node.textContent = text; return node; };
  const button = (text, cls) => { const node = el('button', 'rp-btn ' + cls, text); node.type = 'button'; return node; };

  function dialog() {
    let box = document.getElementById('share-link-dialog');
    if (box) return box;
    box = el('dialog', 'share-link-dialog');
    box.id = 'share-link-dialog';
    box.setAttribute('aria-labelledby', 'share-link-title');
    document.body.append(box);
    return box;
  }

  function open(link, feedback) {
    const box = dialog();
    const title = el('h2', '', 'Share a public link');
    title.id = 'share-link-title';
    const text = el('p', '', 'Anyone with the link can see this result: the verdict, its reasons and checks, and the site name. Not the full address, not your account. It stops working after 30 days, and you can stop it sooner.');
    const status = el('p', 'share-link-status');
    status.setAttribute('role', 'status');
    const actions = el('div', 'share-link-actions');
    const make = button('Make the link', 'rp-primary');
    const cancel = button('Cancel', 'rp-ghost');
    cancel.addEventListener('click', () => box.close());
    actions.append(make, cancel);
    box.replaceChildren(title, text, actions, status);

    make.addEventListener('click', async () => {
      make.disabled = true;
      status.textContent = '';
      let data = null;
      try {
        const response = await fetch('/api/shares', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({kind: link.kind, id: link.id})});
        data = await response.json().catch(() => null);
        if (!response.ok || !data || typeof data.url !== 'string') throw new Error(data && typeof data.error === 'string' ? data.error : 'This report can’t be shared.');
      } catch (error) {
        status.textContent = error.message;
        make.disabled = false;
        return;
      }
      const field = el('input', 'share-link-url');
      field.type = 'text';
      field.readOnly = true;
      field.dir = 'ltr';
      field.value = data.url;
      field.setAttribute('aria-label', 'Share a public link');
      const copy = button('Copy the link', 'rp-primary');
      copy.addEventListener('click', async () => {
        try { await navigator.clipboard.writeText(data.url); } catch { field.select(); document.execCommand && document.execCommand('copy'); }
        status.textContent = 'Link copied';
      });
      const stop = button('Stop sharing', 'rp-ghost');
      stop.addEventListener('click', async () => {
        stop.disabled = true;
        const response = await fetch('/api/shares/' + Number(data.id) + '/revoke', {method: 'POST'}).catch(() => null);
        if (response && response.ok) {
          field.remove(); copy.remove(); stop.remove();
          status.textContent = 'Sharing stopped. The link no longer works.';
          if (feedback) feedback.textContent = 'Sharing stopped. The link no longer works.';
        } else stop.disabled = false;
      });
      const close = button('Close', 'rp-ghost');
      close.addEventListener('click', () => box.close());
      actions.replaceChildren(copy, stop, close);
      box.insertBefore(field, actions);
      field.focus();
      field.select();
    });
    if (typeof box.showModal === 'function') box.showModal(); else box.setAttribute('open', '');
    make.focus();
  }

  window.ShareLink = {open};
})();
