"""One CLI suggestion from Harness. Only the operator's host can approve it."""

import json

import control as c

INVALID = "No clear command. Specify one host, action and VM where applicable. Nothing ran."


def ask(cfg, target, task):
    c.check_guest(cfg)
    target = c.checked(target, c.NAME)
    task = c.checked_text(task, "request")
    prompt = (
        f"/vmadm VMNook CLI mode. Selected host: {target}. "
        "Return exactly one JSON object with no Markdown or surrounding text. "
        f'For a clear request return {{"host":"{target}","command":"one editable Bash line"}}. '
        'Otherwise return {"hint":"what to specify in a new request"} in the user\'s language. '
        "Never guess missing details or change hosts. If a VM name is required and missing, "
        "give a hint, never a placeholder or a preliminary command. Do not execute commands, "
        "ask for secrets or wait for replies. The operator reviews the line as root. "
        "Leave native VM name and yes/no confirmations to the operator in the terminal. "
        "Never script their answers. For VM removal use vmnook destroy, never disk commands. "
        "Skip stop and slot release if the VM is already stopped and unassigned. "
        "Never include --abandon-snapshot or acknowledge in a removal command. "
        "If asked to remove a known suspended VM, give a hint about the separate manual snapshot step. "
        "Prefer readable output. To list VMs use sudo vmnook list unless JSON was requested. "
        "No results will be sent back. Task:\n" + task
    )
    raw = c.call(["ask", "--start", "adm", "--", prompt], timeout=300)
    c.require(len(raw) <= 128 * 1024, INVALID)
    return raw.decode("utf-8")


def unique_fields(pairs):
    fields = dict(pairs)
    c.require(len(fields) == len(pairs), INVALID)
    return fields


def parse(target, text):
    # Parse at the operator's end, even when a paired controller ran Harness.
    # Never extract executable text from prose, code fences or mixed replies.
    try:
        answer = json.loads(text, object_pairs_hook=unique_fields)
        c.require(isinstance(answer, dict), INVALID)
        if set(answer) == {"hint"}:
            c.checked_text(answer["hint"], "hint")
        else:
            c.require(set(answer) == {"host", "command"} and answer["host"] == target, INVALID)
            command = c.script(answer["command"])
            c.require("\n" not in command, INVALID)
        return answer
    except (ValueError, TypeError, RecursionError):
        raise ValueError(INVALID) from None
