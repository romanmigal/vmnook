// This script runs only in the portal. Never accept commands from the guest frame.
(() => {
  "use strict";
  if (window !== window.top) return;
  const get = id => document.getElementById(id);
  const host = get("host");
  const area = get("terminal");
  const encoder = new TextEncoder();
  const maxInput = 96 * 1024;
  let session, revision;

  function notice(message = "") {
    get("notice").textContent = message;
    get("notice").hidden = !message;
  }

  async function init() {
    try {
      const response = await fetch("/admin", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({action: "init"}), redirect: "error",
      });
      if (!response.ok) throw Error();
      const info = await response.json();
      revision = info.revision;
      get("local").textContent = "on " + info.local;
      if (info.hosts.length > 1) host.add(new Option("Select host…", ""));
      for (const name of info.hosts) host.add(new Option(name, name));
      host.disabled = info.hosts.length === 1;
      get("open").disabled = !host.value;
      notice();
    } catch {
      notice("Cannot verify admin access. Sign in again at the shared portal.");
    }
  }

  function expand(on) {
    document.body.classList.toggle("expanded", on);
    get("expand").textContent = on ? "Restore" : "Expand";
    get("expand").setAttribute("aria-pressed", String(on));
  }

  function end(message = "") {
    if (!session) return;
    const {socket, term, observer} = session;
    session = null;
    observer.disconnect();
    socket.close();
    term.dispose();
    area.replaceChildren();
    expand(false);
    host.disabled = host.options.length === 1;
    get("panel").hidden = get("close").hidden = true;
    get("open").hidden = false;
    get("open").setAttribute("aria-expanded", "false");
    notice(message);
  }

  function open() {
    const target = host.value;
    if (session || !target || !revision) return;
    notice();
    const socket = new WebSocket("wss://" + location.host + "/admin/terminal");
    socket.binaryType = "arraybuffer";
    const term = new Terminal({
      cursorBlink: true, scrollback: 2500, fontSize: 14, disableStdin: true,
      fontFamily: 'ui-monospace, "SF Mono", Menlo, Consolas, monospace',
      theme: {background: "#101a25", foreground: "#edf2fa", cursor: "#8ce4cf"},
    });
    const fit = new FitAddon.FitAddon();
    term.loadAddon(fit);
    const observer = new ResizeObserver(() => {
      if (session?.socket === socket && area.clientHeight) fit.fit();
    });
    session = {socket, term, observer};
    host.disabled = get("open").hidden = true;
    get("open").setAttribute("aria-expanded", "true");
    get("panel").hidden = get("close").hidden = false;
    get("state").textContent = "Connecting…";
    get("target").textContent = "root@" + target;
    term.open(area);
    fit.fit();
    observer.observe(area);
    let ready = false;
    const size = () => [term.cols, term.rows];
    const send = packet => {
      if (session?.socket !== socket || socket.readyState !== WebSocket.OPEN) return;
      const line = JSON.stringify(packet);
      if (encoder.encode(line).length > maxInput) {
        return notice("Input too large. Paste a smaller block.");
      }
      socket.send(line);
    };
    socket.onopen = () => send({target, revision, size: size()});
    socket.onmessage = ({data}) => {
      if (session?.socket !== socket) return;
      if (!ready) {
        let reply;
        try { reply = JSON.parse(data); } catch { reply = {}; }
        if (!reply.ready) return end(reply.error || "Cannot open the selected host.");
        ready = true;
        get("state").textContent = "Connected";
        term.options.disableStdin = false;
        send({size: size()});
        term.focus();
      } else if (data instanceof ArrayBuffer) {
        term.write(new Uint8Array(data));
      }
    };
    socket.onclose = () => {
      if (session?.socket !== socket) return;
      end(ready ? "Terminal closed. Check host state before repeating commands." :
        "Connection failed. Check sign-in, target access and peer versions.");
    };
    term.onResize(() => { if (ready) send({size: size()}); });
    term.onData(input => { if (ready) send({input}); });
  }

  // Keep the command editable in Bash until Enter. Reject paste control
  // sequences, including attempts to end bracketed paste inside the text.
  area.addEventListener("paste", event => {
    event.stopImmediatePropagation();
    event.preventDefault();
    if (!event.isTrusted || !session || session.term.options.disableStdin) return;
    const raw = event.clipboardData.getData("text/plain");
    if (raw.length > maxInput) return notice("Input too large. Paste a smaller block.");
    const text = raw.replace(/\r\n?/g, "\n").replace(/\n+$/, "");
    // Leave room for Readline's bracketed-paste delimiters and JSON escapes.
    if (encoder.encode(JSON.stringify({input: text})).length > maxInput - 32) {
      return notice("Input too large. Paste a smaller block.");
    }
    const term = session.term;
    if (/[\p{C}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u.test(text.replace(/[\n\t]/g, ""))) {
      return notice("Paste blocked. Remove hidden control characters.");
    }
    if (/[\n\t]/.test(text) && !term.modes.bracketedPasteMode) {
      return notice("Paste multiple lines only at a Bash prompt with bracketed paste enabled.");
    }
    notice();
    if (text) term.paste(text);
  }, true);
  host.addEventListener("change", () => { get("open").disabled = !host.value; });
  get("open").addEventListener("click", event => { if (event.isTrusted) open(); });
  get("close").addEventListener("click", () => end());
  get("expand").addEventListener("click", () => {
    expand(!document.body.classList.contains("expanded"));
    session?.term.focus();
  });
  window.addEventListener("pagehide", () => end());
  init();
})();
