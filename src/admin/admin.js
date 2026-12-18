"use strict";

const byId = id => document.getElementById(id);
const host = byId("host");
const command = byId("command");
const notice = byId("notice");
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
let proposal = null;
let plan = null;
let result = null;
let active = false;

function say(text, error = false) {
  notice.textContent = text;
  notice.toggleAttribute("data-error", error);
}

async function api(action, fields = {}) {
  const response = await fetch("/admin", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({action, ...fields}),
    redirect: "error",
  });
  if ([401, 403].includes(response.status)) throw Error("Sign in again at the shared portal.");
  const answer = await response.json();
  if (!response.ok || answer.error) throw Error(answer.error || "Request failed");
  return answer;
}

function bind(id, fn) {
  byId(id).addEventListener("click", async event => {
    if (active || !event.isTrusted) return;
    active = true;
    const buttons = document.querySelectorAll("button");
    buttons.forEach(b => b.disabled = true);
    try {
      await fn();
    } catch (error) {
      say(error.message, true);
    } finally {
      buttons.forEach(b => b.disabled = false);
      active = false;
    }
  });
}

function idle(message) {
  proposal = plan = result = null;
  host.disabled = false;
  byId("check").hidden = false;
  byId("review").hidden = byId("recover").hidden = byId("result").hidden = byId("dismiss").hidden = true;
  byId("send").textContent = "Send exit code";
  byId("edit").textContent = "Edit";
  command.readOnly = true;
  byId("share").value = byId("secret").value = command.value = "";
  byId("output").textContent = "";
  byId("credentials").open = false;
  sessionStorage.removeItem("job");
  say(message);
}

async function preview() {
  const text = command.value;
  plan = await api("plan", {id: proposal.id, target: host.value, command: text});
  command.value = plan.command;
  command.readOnly = true;
  byId("edit").textContent = "Edit";
  byId("scope").textContent = plan.target + "  /  root  /  working directory " + plan.cwd;
  byId("receipt").textContent = "Operation " + plan.job;
  byId("run").hidden = false;
  say("This script will run as root. Read every line before approving.");
}

bind("check", async () => {
  say("Waiting for a proposal from Harness…");
  host.disabled = true;
  try {
    for (let n = 0; n < 15; n++) {
      const current = await api("peek");
      if (current.id) {
        proposal = current;
        break;
      }
      await wait(1800);
    }
    if (!proposal) return idle("No pending script. Ask /vmadm in Harness and check again.");
    if (proposal.host && proposal.host !== host.value) {
      return idle("The proposal names " + proposal.host + ". Select that host explicitly or reject it in Harness.");
    }
    byId("check").hidden = byId("run").hidden = true;
    byId("review").hidden = false;
    byId("scope").textContent = host.value;
    command.value = proposal.command;
    await preview();
  } finally {
    host.disabled = Boolean(proposal);
  }
});

bind("edit", async () => {
  if (!command.readOnly) return preview();
  byId("run").hidden = true;
  command.readOnly = false;
  byId("edit").textContent = "Review edits";
  command.focus();
  say("Edit this script, then review the final version.");
});

bind("cancel", async () => {
  if (plan) await api("cancel", {job: plan.job, target: plan.target});
  plan = null;
  byId("run").hidden = true;
  await api("answer", {id: proposal.id, code: 130, output: "Operator declined. Stop."});
  idle("Cancelled. Nothing will run.");
});

async function recover() {
  byId("recover").hidden = false;
  byId("dismiss").hidden = false;
  for (let n = 0; n < 20; n++) {
    result = await api("status", {job: plan.job, target: plan.target});
    if (result.state === "review") {
      await api("cancel", {job: plan.job, target: plan.target});
      const pending = await api("peek");
      if (pending.id === proposal.id) {
        await api("answer", {id: proposal.id, code: 130, output: "Review cancelled. Stop."});
      }
      return idle("No approval reached this host. Request a fresh proposal in Harness.");
    }
    if (result.state === "unknown") {
      say(result.output + " Keep this operation ID.", true);
      return;
    }
    if (result.state === "done" || result.state === "failed") {
      say("The output is private. Share only the text you want the model to see.");
      byId("output").textContent = result.output || "(no output)";
      byId("outcome").textContent = plan.target + " · Exit " + result.code;
      byId("recover").hidden = true;
      byId("result").hidden = false;
      return;
    }
    if (!["running", "approved"].includes(result.state)) break;
    await wait(1000);
  }
  say("Last state: " + result.state + ". Check this operation again before retrying.");
}

bind("run", async () => {
  if (!plan || !command.readOnly || command.value !== plan.command) throw Error("Review your edits first.");
  const saved = {id: proposal.id, target: plan.target, job: plan.job};
  sessionStorage.setItem("job", JSON.stringify(saved));
  byId("review").hidden = true;
  byId("recover").hidden = false;
  byId("dismiss").hidden = false;
  const secret = byId("credentials").open ? byId("secret").value : "";
  byId("secret").value = "";
  say("Waiting for the host. Do not retry the command.");
  await api("approve", {...saved, command: plan.command, secret});
  await recover();
});
bind("recover", recover);
bind("dismiss", () => idle("Closing a receipt does not stop the job. Check its ID before retrying."));

byId("share").addEventListener("input", () => {
  byId("send").textContent = byId("share").value ? "Send excerpt and exit code" : "Send exit code";
});
bind("send", async () => {
  try {
    await api("answer", {id: proposal.id, code: result.code, output: byId("share").value});
  } catch (error) {
    throw Error("Operation " + plan.job + " finished. Delivery unconfirmed. Keep the receipt and do not rerun. " + error.message);
  }
  idle("Sent to Harness. Review the next proposal when ready.");
});
bind("end", async () => {
  try {
    await api("answer", {id: proposal.id, code: 130, output: "Operator finished. Do not retry."});
  } finally {
    idle("Finished. No command output was shared.");
  }
});

async function start() {
  const data = await api("init");
  for (const name of data.hosts) host.add(new Option(name, name));
  const saved = JSON.parse(sessionStorage.getItem("job"));
  if (saved && data.hosts.includes(saved.target)) {
    host.value = saved.target;
    proposal = plan = saved;
    byId("receipt").textContent = "Operation " + plan.job;
    say("A previous operation may still be running. Check its result.");
    byId("recover").hidden = false;
    byId("dismiss").hidden = false;
  } else {
    idle("Ask /vmadm in Harness, then check for a script to review.");
  }
}
start().catch(error => say(error.message, true));
