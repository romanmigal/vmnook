'use strict';
// Run the Gateway's actual inline script with a deterministic socket and clock.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {setImmediate: settle} = require('node:timers/promises');
const script = fs.readFileSync(require('node:path').join(__dirname, '../src/gateway/server/wake.js'), 'utf8');

async function exercise(framed) {
  const document = new EventTarget();
  class Button extends EventTarget {
    setAttribute() {}
    remove() { this.parentNode = this.nextSibling = null; }
    get isConnected() { return this.parentNode != null; }
  }
  const button = new Button();
  let retries = 0, collapsed = false, observe;
  const native = {
    closest: () => collapsed,
    before(child) { child.parentNode = this; child.nextSibling = this; },
    click() { retries++; }
  };
  document.head = {append() {}};
  document.body = {append(child) { child.parentNode = this; child.nextSibling = null; }};
  document.createElement = tag => tag === 'button' ? button : {};
  document.querySelector = () => collapsed ? null : native;
  class MutationObserver {
    constructor(callback) { observe = callback; }
    observe() {}
    disconnect() {}
  }
  class WebSocket extends EventTarget {
    static CLOSED = 3;
    open() { this.readyState = 1; this.dispatchEvent(new Event('open')); }
    close() { this.readyState = 3; this.dispatchEvent(new Event('close')); }
  }
  const calls = [];
  let timer, phase = 'running';
  const window = {};
  window.top = window.parent = framed ? {} : window;
  if (framed) {
    document.currentScript = {dataset: {vm: 'adm', admin: 'true'}};
  }
  vm.runInNewContext(script, {
    window, document, MutationObserver, WebSocket, URL, AbortController, AbortSignal,
    setTimeout(fn) { return timer = fn; },
    clearTimeout() { timer = undefined; },
    async fetch(url) {
      calls.push(url);
      if (url === '/?retry=1') return {ok: true, status: 202};
      if (url === '/_vmnook/power') return {ok: true, text: () => phase};
      throw Error(url);
    }
  });
  assert.ok(window.__DSH_TRANSPORT__?.createWebSocket, 'missing workspace wake hook');
  const connect = () => window.__DSH_TRANSPORT__.createWebSocket('wss://example.test/api/remote.mux');
  const socket = connect();
  socket.open();
  assert.deepEqual(calls, []);
  socket.close();
  await settle();
  assert.equal(button.isConnected, false, 'ordinary disconnect keeps the native retry UI');
  phase = 'saving';
  connect().close();
  await settle();
  assert.equal(button.textContent, 'Saving…');
  assert.equal(button.disabled, true);
  phase = 'suspended';
  timer();
  await settle();
  assert.equal(button.nextSibling, native);
  assert.equal(button.textContent, 'Wake up');
  assert.equal(button.disabled, false);
  collapsed = true;
  observe();
  assert.equal(button.parentNode, document.body);
  assert.deepEqual(calls, Array(3).fill('/_vmnook/power'));

  phase = 'waking';
  button.dispatchEvent(new Event('click'));
  button.dispatchEvent(new Event('click'));
  await settle();
  assert.equal(button.textContent, 'Waking up…');
  assert.equal(button.disabled, true);
  phase = 'limit';
  timer();
  await settle();
  assert.match(button.textContent, /limit.*Retry/);
  assert.equal(button.disabled, false);
  collapsed = false;
  phase = 'running';
  button.dispatchEvent(new Event('click'));
  await settle();
  assert.equal(retries, 1);
  assert.equal(button.isConnected, false);
  assert.equal(timer, undefined);
  assert.deepEqual(calls.filter(url => url !== '/_vmnook/power'), ['/?retry=1', '/?retry=1']);

  // A late passive response must not cover an already reconnected workspace.
  phase = 'suspended';
  connect().close();
  connect().open();
  await settle();
  assert.equal(button.isConnected, false);

  const before = calls.length;
  document.hidden = true;
  connect().close();
  await settle();
  assert.equal(calls.length, before);
  document.hidden = false;
  document.dispatchEvent(new Event('visibilitychange'));
  await settle();
  assert.deepEqual(calls.slice(before), ['/_vmnook/power']);
  assert.equal(button.textContent, 'Wake up');
  connect().open();
  assert.equal(button.isConnected, false);
  console.log(framed ? 'Admin frame' : 'Open tab', '— passive status, explicit wake, reconnect and layout passed');
}

async function run() {
  await exercise(false);
  await exercise(true);
  // Ordinary embeds and nested frames must not attach to Harness.
  for (const [admin, nested] of [['false', false], ['true', true]]) {
    const top = {};
    const window = {top, parent: nested ? {} : top};
    const document = {currentScript: {dataset: {vm: 'adm', admin}}};
    vm.runInNewContext(script, {window, document});
    assert.equal(window.__DSH_TRANSPORT__, undefined);
  }
}
run().catch(error => { console.error(error); process.exitCode = 1; });
