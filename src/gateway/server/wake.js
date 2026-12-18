// Loaded only in the authenticated Harness document. Leave reconnection,
// terminal ownership and all input to Harness.
(() => {
  const identity = document.currentScript?.dataset;
  const admin = identity?.admin === 'true';
  const framed = window !== window.top;
  // The portal labels its direct admin frame. Harness still needs the wake hook inside it.
  if (framed && (!admin || window.parent !== window.top)) return;
  if (!framed && identity?.vm) {
    const label = (admin ? 'ADMIN' : 'VM') + ' · ' + identity.vm;
    document.addEventListener('DOMContentLoaded', () => {
      const badge = document.createElement('span');
      badge.id = 'vmnook-identity';
      badge.textContent = label;
      badge.dataset.admin = String(admin);
      document.body.append(badge);
      const prefix = '[' + label + ']';
      function updateTitle() {
        if (!document.title.startsWith(prefix)) document.title = prefix + ' ' + document.title;
      }
      updateTitle();
      new MutationObserver(updateTitle).observe(document.head, {
        childList: true, subtree: true, characterData: true
      });
    }, {once: true});
  }

  const style = document.createElement('style');
  style.textContent = `
    #vmnook-identity {
      position: fixed; top: max(4px, env(safe-area-inset-top)); left: 50%;
      transform: translateX(-50%); z-index: 79; pointer-events: none; user-select: none;
      padding: 1px 9px; border-radius: 12px; white-space: nowrap;
      background: #e6f0fa; color: #1c496e; border: 1px solid #aac9e0;
      font: 600 12px/18px system-ui, sans-serif;
    }
    #vmnook-identity[data-admin="true"] {background: #aa2036; color: white; border-color: #86142b}
    #vmnook-wake + button:is([data-phase="connecting"], [data-phase="disconnected"]) { display: none }
    #vmnook-wake {
      display: inline-flex; align-items: center; gap: 6px; flex: none;
      height: 28px; padding: 0 10px; white-space: nowrap; cursor: pointer;
      font: 500 12px/18px system-ui, sans-serif;
      background: var(--dsw-alias-state-warn-tertiary, #fff4dc);
      color: color-mix(in srgb, var(--dsw-alias-state-warn-label, #dd8629) 60%,
        var(--dsw-alias-label-primary, #101114));
      border: 1px solid color-mix(in srgb, currentColor 25%, transparent);
      border-radius: var(--dsw-radius-sm, 8px);
    }
    #vmnook-wake::before {
      content: ""; width: 13px; height: 13px; border-radius: 50%;
      box-shadow: inset 4px -3px currentColor;
    }
    #vmnook-wake:enabled:hover { border-color: currentColor }
    #vmnook-wake:focus-visible { outline: 2px solid currentColor; outline-offset: 2px }
    #vmnook-wake:disabled { cursor: progress }
    body > #vmnook-wake {
      position: fixed; top: calc(30px + env(safe-area-inset-top)); left: 50%;
      transform: translateX(-50%); z-index: 80; height: 36px;
      box-shadow: 0 2px 8px #0002;
    }`;
  document.head.append(style);

  const button = document.createElement('button');
  button.id = 'vmnook-wake';
  button.type = 'button';
  button.setAttribute('aria-live', 'polite');
  const reconnect = () => document.querySelector(
    '#root button[aria-label]:is([data-phase="connecting"], [data-phase="disconnected"])');

  // Keep the React-owned button intact. A collapsed sidebar has no indicator.
  function place() {
    const target = reconnect();
    if (target && !target.closest('[inert], [data-sidebar-collapsed], [data-rightbar-fullscreen]')) {
      if (button.nextSibling !== target) target.before(button);
    } else if (button.parentNode !== document.body) {
      document.body.append(button);
    }
  }
  const layout = new MutationObserver(place);
  function show(label, busy = false) {
    button.disabled = busy;
    if (button.textContent !== label) button.textContent = label;
    place();
    layout.observe(document.body, {
      childList: true, subtree: true,
      attributeFilter: ['data-sidebar-collapsed', 'data-rightbar-fullscreen', 'inert']
    });
  }

  let socket, pending, timer;
  function clear() {
    pending?.abort();
    pending = undefined;
    clearTimeout(timer);
    timer = undefined;
    layout.disconnect();
    button.remove();
  }

  async function check(wake = false) {
    if (document.hidden || timer || (pending && !wake)) return;
    pending?.abort();
    const request = pending = new AbortController();
    const signal = AbortSignal.any([request.signal, AbortSignal.timeout(15000)]);
    try {
      if (wake) {
        show('Waking up…', true);
        // A single, explicit visit starts (or joins) the normal Gateway wake.
        // Never navigate the tab or execute the 202 progress document.
        const start = await fetch('/?retry=1', { signal, redirect: 'error' });
        if (!start.ok) throw Error();
      }
      const reply = await fetch('/_vmnook/power', { signal, redirect: 'error' });
      if (!reply.ok) throw Error();
      const phase = await reply.text();
      if (request !== pending) return;
      if (phase === 'saving' || phase === 'waking') {
        show(phase === 'saving' ? 'Saving…' : 'Waking up…', true);
        timer = setTimeout(() => { timer = undefined; check(); }, 1000);
      } else if (phase === 'suspended') {
        show('Wake up');
      } else if (phase === 'limit' || phase === 'failed') {
        show(phase === 'limit' ? 'VM limit · Retry' : 'Wake failed · Retry');
      } else {
        const retry = button.isConnected && phase === 'running' && socket.readyState === WebSocket.CLOSED;
        clear();
        // Skip the rest of the native retry delay after guest readiness.
        if (retry) reconnect()?.click();
      }
    } catch {
      if (request === pending) {
        clear();
        if (wake) show('Wake failed · Retry');
      }
    } finally {
      if (request === pending) pending = undefined;
    }
  }

  button.addEventListener('click', () => { if (!button.disabled) check(true); });
  // Use the DSH transport hook, including the trial's one pre-opened socket.
  const transport = window.__DSH_TRANSPORT__ ??= {};
  const create = transport.createWebSocket ?? (url => window.__bench06?.socket(url) ?? new WebSocket(url));
  transport.createWebSocket = url => {
    const current = create(url);
    if (new URL(url).pathname === '/api/remote.mux') {
      socket = current;
      current.addEventListener('open', () => { if (socket === current) clear(); });
      current.addEventListener('close', () => { if (socket === current) check(); });
    }
    return current;
  };
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) clear();
    else if (socket?.readyState === WebSocket.CLOSED) check();
  });
})();
