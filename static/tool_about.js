/* "About this tool" (templates/partials/tool_about.html) shows before a check and steps aside once a
   report is on the page; it comes back when the report is cleared for a new check. */
(function () {
  'use strict';
  const about = document.querySelector('.tool-about');
  if (!about) return;
  // Every tool page shows its report in one of these (the plain report, the result card, the message answer).
  const REPORTS = '.rp[id$="-plain"], #result-card, #mc-simple';
  let queued = false;
  function sync() {
    queued = false;
    const shown = Array.from(document.querySelectorAll(REPORTS)).some((el) => el.getClientRects().length > 0);
    if (about.hidden !== shown) about.hidden = shown;
  }
  function later() {
    if (!queued) { queued = true; requestAnimationFrame(sync); }
  }
  new MutationObserver(later).observe(document.body, { subtree: true, childList: true, attributes: true, attributeFilter: ['hidden', 'style', 'class'] });
  sync();
})();
