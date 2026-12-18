/* Page buttons without inline on* handlers, so the Content-Security-Policy can block inline code.
   Markup: data-click / data-change / data-input / data-enter (Enter key) = "name", plus an optional
   data-args JSON array; "$this" in it is the element and "$value" the element's value.
   Only functions the page registered with PageActions.register() can run. */
(function () {
  'use strict';
  const actions = Object.create(null);
  actions.reload = function () { window.location.reload(); };
  actions.pick = function (id) { const target = document.getElementById(id); if (target) target.click(); };

  function register(map) {
    Object.keys(map || {}).forEach(function (name) {
      if (typeof map[name] === 'function') actions[name] = map[name];
    });
  }

  function argsOf(el) {
    const raw = el.getAttribute('data-args');
    if (!raw) return [];
    let args;
    try { args = JSON.parse(raw); } catch (e) { return null; }
    if (!Array.isArray(args)) return null;
    return args.map(function (a) { return a === '$this' ? el : a === '$value' ? el.value : a; });
  }

  // Like inline handlers: every marked element from the target upwards runs, until one stops propagation.
  function listen(type, attr, wanted) {
    document.addEventListener(type, function (event) {
      if (wanted && !wanted(event)) return;
      let el = event.target && event.target.nodeType === 1 ? event.target : event.target && event.target.parentElement;
      while (el && el !== document) {
        const name = el.getAttribute && el.getAttribute(attr);
        if (name && Object.prototype.hasOwnProperty.call(actions, name)) {
          const args = argsOf(el);
          if (args) actions[name].apply(el, args);
          if (event.cancelBubble) return;
        }
        el = el.parentElement;
      }
    });
  }

  listen('click', 'data-click');
  listen('change', 'data-change');
  listen('input', 'data-input');
  listen('keydown', 'data-enter', function (event) { return event.key === 'Enter'; });
  window.PageActions = { register: register };
})();
