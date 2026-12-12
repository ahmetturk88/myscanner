/* A saved report from any tool: its plain-language result as it was, and a way to delete it. */
(function () {
  'use strict';
  const data = JSON.parse(document.getElementById('sr-data').textContent || '{}');
  const box = document.getElementById('sr-plain');
  if (window.PlainReport && data.plain) {
    window.PlainReport.render(box, data.plain, {again: data.again, feedback: document.getElementById('sr-feedback'), plainShare: true, publicLink: data.link});
  }
  const form = document.getElementById('sr-delete');
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!window.confirm('Delete this report? This can’t be undone.')) return;
    const token = document.querySelector('meta[name="csrf-token"]');
    const response = await fetch(form.dataset.url, {method: 'POST', credentials: 'same-origin',
      headers: {'X-CSRFToken': token ? token.content : '', Accept: 'application/json'}});
    if (response.ok) window.location.assign('/');
    else document.getElementById('sr-feedback').textContent = 'The report could not be deleted. Please try again.';
  });
})();
