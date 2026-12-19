#!/usr/bin/env python3
"""Checks for scripts/check-anonymity.py.

Each case builds a throwaway git repository, so the checks do not depend on the
state of the repository they run from. The samples are assembled from pieces at
run time: this file is itself checked by the rules it tests, so it must not
carry what they forbid.
"""

import pathlib
import subprocess
import sys
import tempfile

SCRIPT = pathlib.Path(__file__).resolve().parent / "check-anonymity.py"
CYRILLIC = "\u0410"
PRIVATE_HOST = "192" + ".168." + "7.7"
BLOCK_LITERAL = "192" + ".168." + "0.0/16"
DOCUMENTATION_ADDRESS = "192" + ".0" + ".2.11"
SAMPLED_MAILBOX = "someone" + "@" + "gmail" + ".com"
RESERVED_MAILBOX = "someone" + "@" + "example" + ".com"
UNIT_NAME = "serial-getty" + "@" + "ttyS0" + ".service"
NEUTRAL_PATH = "/home/" + "admin" + "/tools"
OTHER_PATH = "/home/" + "not" + "neutral" + "/tools"

failures = []


def check(name, passed, detail=""):
    mark = "ok  " if passed else "FAIL"
    line = f"  {mark} {name}"
    if not passed and detail:
        line += f" — {detail}"
    print(line)
    if not passed:
        failures.append(name)


def run(repo, *args):
    return subprocess.run([sys.executable, str(SCRIPT), *args],
                          cwd=repo, capture_output=True, text=True)


def new_repo(root):
    repo = pathlib.Path(root) / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    return repo


def scan(line):
    """Run the check over a one-line file and report whether it was a finding."""
    with tempfile.TemporaryDirectory() as root:
        repo = new_repo(root)
        (repo / "sample.md").write_text(line + "\n", encoding="utf-8")
        subprocess.run(["git", "add", "sample.md"], cwd=repo, check=True)
        done = run(repo)
    return done.stdout


def expect(name, line, reported):
    output = scan(line)
    found = "sample.md:1" in output
    check(name, found == reported, f"line {line!r} → {output.strip()}")


def case_staged_content_beats_the_working_copy():
    with tempfile.TemporaryDirectory() as root:
        repo = new_repo(root)
        sample = repo / "sample.md"
        sample.write_text(f"word {CYRILLIC} here\n", encoding="utf-8")
        subprocess.run(["git", "add", "sample.md"], cwd=repo, check=True)
        # the finding stays in the index, the working copy is cleaned without re-adding
        sample.write_text("clean\n", encoding="utf-8")
        staged = run(repo, "--staged")
        worktree = run(repo)
    check("a staged finding is reported after the working copy is cleaned",
          staged.returncode == 1 and "sample.md:1" in staged.stdout, staged.stdout.strip())
    check("the working tree alone does not see it", worktree.returncode == 0, worktree.stdout.strip())


def case_icons_and_text():
    with tempfile.TemporaryDirectory() as root:
        repo = new_repo(root)
        pixels = CYRILLIC.encode()
        (repo / "touch.png").write_bytes(b"\x89PNG\r\n\x1a\n" + pixels)
        (repo / "favicon.ico").write_bytes(b"\x00\x00\x01\x00" + pixels)
        (repo / "text.png").write_text(f"word {CYRILLIC} here", encoding="utf-8")
        (repo / "notes.txt").write_bytes(b"\xff " + SAMPLED_MAILBOX.encode())
        (repo / "metadata.png").write_bytes(b"\x89PNG\r\n\x1a\n" + PRIVATE_HOST.encode())
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        for args in ([], ["--staged"]):
            done = run(repo, *args)
            reported = {line.split(":")[0] for line in done.stdout.splitlines() if ":" in line}
            check(f"binary icons and real leaks {args}",
                  done.returncode == 1 and reported == {"text.png", "notes.txt", "metadata.png"},
                  done.stdout.strip())


def main():
    expect("Cyrillic characters are a finding", f"word {CYRILLIC} here", True)
    expect("a host in a private range is a finding", f"host {PRIVATE_HOST}", True)
    expect("a private CIDR block literal is allowed", f"block {BLOCK_LITERAL}", False)
    expect("an RFC 5737 address is allowed", f"host {DOCUMENTATION_ADDRESS}", False)
    expect("a mailbox outside the example domains is a finding", f"write to {SAMPLED_MAILBOX}", True)
    expect("a mailbox in any other zone is a finding", f"write to {'audit' + '@' + 'example' + '.gov'}", True)
    expect("a reserved example mailbox is allowed", f"write to {RESERVED_MAILBOX}", False)
    expect("a mailbox under a reserved documentation TLD is allowed", f"write to {'x' + '@' + 'host' + '.test'}", False)
    expect("a systemd unit with an at-sign is allowed", f"unit {UNIT_NAME}", False)
    expect("a neutral home directory is allowed", f"path {NEUTRAL_PATH}", False)
    expect("another home directory is a finding", f"path {OTHER_PATH}", True)

    with tempfile.TemporaryDirectory() as root:
        repo = new_repo(root)
        done = run(repo)
    check("a repository without findings passes",
          done.returncode == 0 and "0 finding(s)" in done.stdout, done.stdout.strip())
    case_staged_content_beats_the_working_copy()
    case_icons_and_text()

    print(f"{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
