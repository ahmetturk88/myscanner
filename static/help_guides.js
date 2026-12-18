// Ticks on the 'What happened?' guides (#141): kept in this browser only (localStorage), never sent anywhere.
(function () {
  'use strict';
  const article = document.querySelector('[data-help-guide]');
  if (!article) return;
  const key = 'myscanner-help-' + article.getAttribute('data-help-guide');
  const boxes = Array.from(article.querySelectorAll('input[data-help-step]'));
  const clear = article.querySelector('[data-help-clear]');

  function read() {
    try {
      const value = JSON.parse(window.localStorage.getItem(key) || '[]');
      return Array.isArray(value) ? value : [];
    } catch (e) { return []; }
  }
  function save() {
    const done = boxes.filter((box) => box.checked).map((box) => box.getAttribute('data-help-step'));
    try {
      if (done.length) window.localStorage.setItem(key, JSON.stringify(done));
      else window.localStorage.removeItem(key);
    } catch (e) { /* storage blocked: the ticks last until the page closes */ }
    if (clear) clear.hidden = !done.length;
  }

  const done = new Set(read());
  for (const box of boxes) {
    box.checked = done.has(box.getAttribute('data-help-step'));
    if (box.checked) {
      const branch = box.closest('details');
      if (branch) branch.open = true;
    }
    box.addEventListener('change', save);
  }
  if (clear) {
    clear.hidden = !done.size;
    clear.addEventListener('click', () => {
      for (const box of boxes) box.checked = false;
      save();
    });
  }
})();
