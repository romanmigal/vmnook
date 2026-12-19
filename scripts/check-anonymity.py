#!/usr/bin/env python3
"""Fail when a tracked file carries something that looks like a real environment.

This check needs no list of forbidden terms: that list *is* the environment, so
it stays out of the repository and is applied by
scripts/check-forbidden-strings.py. Everything here is a property a repository
of this kind must not have, whichever environment it is deployed into:

- Cyrillic characters outside the existing localized Gateway strings and a
  Unicode test literal;
- a host address from a private range (192.168.0.0/16, 10.0.0.0/8). The RFC 5737
  documentation ranges and CIDR block literals are fine;
- an address of the form name@host that is not under a reserved documentation
  domain (RFC 2606: the example.com/.net/.org/.edu names and the test, invalid,
  localhost and example TLDs). A mailbox is a finding in any zone, so the check
  flags by default and exempts the reserved names, not the other way round.
  systemd unit names such as serial-getty@ttyS0.service are not addresses and
  are exempt as well;
- an absolute home directory that is not one of the neutral names this project
  writes with (admin, alice, bob, carol, pi, user, user2).

Usage:

    scripts/check-anonymity.py [--staged] [path ...]

Without paths the script checks the files tracked by git, reading them from disk.
With --staged it reads every index entry from the object store instead: the
content a commit would carry.
"""

import os
import pathlib
import re
import subprocess
import sys

NEUTRAL_USERS = {"admin", "alice", "bob", "carol", "pi", "user", "user2", "USER", "you"}
# RFC 2606 and RFC 6761 reserve these names for documentation: nothing under them
# can be a real mailbox.
RESERVED_DOMAINS = ("example.com", "example.org", "example.net", "example.edu")
RESERVED_TLDS = ("test", "invalid", "localhost", "example")
# A unit name such as serial-getty@ttyS0.service looks like an address to a
# regular expression. The unit types are a closed, documented set.
UNIT_SUFFIXES = ("service", "socket", "target", "device", "mount", "automount",
                 "swap", "path", "timer", "slice", "scope")

GATEWAY_LIMIT_MESSAGE = "\u0414\u043e\u0441\u0442\u0438\u0433\u043d\u0443\u0442 \u043b\u0438\u043c\u0438\u0442 \u0440\u0430\u0431\u043e\u0442\u0430\u044e\u0449\u0438\u0445 VM. \u041e\u0441\u0442\u0430\u043d\u043e\u0432\u0438 \u0438\u043b\u0438 \u0443\u0441\u044b\u043f\u0438 \u043e\u0434\u043d\u0443 \u0438 \u043f\u043e\u0432\u0442\u043e\u0440\u0438."

# Localized strings carried over from the Gateway and one policy digest input.
PUBLIC_TEXT = {
    "src/gateway/server.rs": (
        GATEWAY_LIMIT_MESSAGE,
        "VM \u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442, \u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0430\u044e\u0441\u044c",
        "\u0432\u0441\u0451 \u0435\u0449\u0451 \u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0430\u0435\u0442\u0441\u044f",
        "VM \u043f\u0440\u043e\u0441\u044b\u043f\u0430\u0435\u0442\u0441\u044f, \u043e\u0431\u044b\u0447\u043d\u043e 10–20 \u0441\u0435\u043a\u0443\u043d\u0434",
        "\u0432\u0441\u0451 \u0435\u0449\u0451 \u0437\u0430\u043f\u0443\u0441\u043a\u0430\u0435\u0442\u0441\u044f, \u0434\u043e\u043b\u044c\u0448\u0435 \u043e\u0431\u044b\u0447\u043d\u043e\u0433\u043e",
        "VM \u0437\u0430\u043f\u0443\u0441\u043a\u0430\u0435\u0442\u0441\u044f, \u043e\u043a\u043e\u043b\u043e \u043c\u0438\u043d\u0443\u0442\u044b",
        "\u041e\u0441\u0442\u0430\u043b\u043e\u0441\u044c \u043f\u0440\u0438\u043c\u0435\u0440\u043d\u043e:",
        " \u0441</p>",
    ),
    "src/policy.rs": ("\u0416😀",),
    "tests/gateway_protocol.py": (GATEWAY_LIMIT_MESSAGE,),
}
FIXTURE_USERS = {"capture-source", "fixture", "person", "sample"}

CYRILLIC = re.compile("[\u0400-\u04ff]")
PRIVATE_HOST = re.compile(r"\b(?:192\.168|10)\.\d{1,3}\.\d{1,3}(?:\.\d{1,3})?\b")
HOME_PATH = re.compile(r"/(?:Users|home)/([A-Za-z0-9._-]+)")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,24})")


def tracked_files():
    # Same reason as in check-forbidden-strings.py: -z keeps git from quoting
    # and escaping paths, which would hide files with non-ASCII names.
    result = subprocess.run(["git", "ls-files", "-z"], capture_output=True, check=True)
    return [os.fsdecode(name) for name in result.stdout.split(b"\0") if name]


def allowed(domain):
    """True for a name that cannot be a real mailbox, or is not one at all."""
    if any(domain == name or domain.endswith("." + name) for name in RESERVED_DOMAINS):
        return True
    suffix = domain.rsplit(".", 1)[-1]
    return suffix in RESERVED_TLDS or suffix in UNIT_SUFFIXES


def staged_files():
    # The index is the future commit: a path listed here can differ from the
    # working copy, so the content has to come from the object store, not disk.
    result = subprocess.run(["git", "ls-files", "-s", "-z"], capture_output=True, check=True)
    entries = []
    for record in result.stdout.split(b"\0"):
        if not record:
            continue
        meta, _, path = record.partition(b"\t")
        entries.append((os.fsdecode(path), meta.split()[1].decode()))
    return entries


def scan_text(content):
    # PNG and ICO pixel data can contain accidental UTF-8 letters. Keep looking
    # for ASCII addresses, mailboxes and paths, even in image metadata.
    if content.startswith((b"\x89PNG\r\n\x1a\n", b"\x00\x00\x01\x00")):
        return content.decode("ascii", "replace")
    return content.decode("utf-8", "replace")


def sources(paths, staged):
    """(path, text) pairs to check: the index with --staged, otherwise disk."""
    if staged:
        for path, blob in staged_files():
            content = subprocess.run(["git", "cat-file", "blob", blob],
                                     capture_output=True, check=True).stdout
            yield path, scan_text(content)
        return
    for name in paths or tracked_files():
        file = pathlib.Path(name)
        if file.is_file():
            yield name, scan_text(file.read_bytes())


def findings(line, path=""):
    found = []
    fixture = path.startswith("tests/")
    if path == "Cargo.lock" and re.fullmatch(r'version = "[0-9]+\.[0-9]+\.[0-9]+"', line):
        return found
    for public in PUBLIC_TEXT.get(path, ()):
        line = line.replace(public, "")
    match = CYRILLIC.search(line)
    if match:
        found.append(f"Cyrillic characters: {match.group()}")
    for match in PRIVATE_HOST.finditer(line):
        # 192.168.0.0/16 and 10.0.0.0/8 are network blocks, not somebody's host.
        if line[match.end():match.end() + 1] == "/":
            continue
        found.append(f"a private address used as a host: {match.group()}")
    for match in HOME_PATH.finditer(line):
        if match.group(1) not in NEUTRAL_USERS and not (fixture and match.group(1) in FIXTURE_USERS):
            found.append(f"a home directory that is not a neutral name: {match.group()}")
    for match in EMAIL.finditer(line):
        domain = match.group(1).lower()
        if fixture and domain.endswith(".service.pid") and domain.removesuffix(".service.pid") in FIXTURE_USERS:
            continue
        if not allowed(domain):
            found.append(f"a mailbox outside the reserved example domains: {match.group()}")
    return found


def main():
    argv = sys.argv[1:]
    staged = "--staged" in argv
    paths = [name for name in argv if name != "--staged"]
    checked = 0
    total = 0
    for name, text in sources(paths, staged):
        checked += 1
        for number, line in enumerate(text.splitlines(), 1):
            for finding in findings(line, name):
                total += 1
                print(f"{name}:{number}: {finding}")

    print(f"checked {checked} files, {total} finding(s)")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
