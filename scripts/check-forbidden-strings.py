#!/usr/bin/env python3
"""Fail when forbidden strings appear in the repository.

The patterns describe the environment this repository is deployed in: host and
VM names, network addresses, the operator's user and paths. They must never end
up in the repository, so the pattern file itself is not tracked (see
.gitignore). Output lists only the pattern *labels*, never the patterns, so a
local run or a CI log cannot leak them.

Pattern file format, one per line: a label, a tab, then a Python regular
expression. Blank lines and lines starting with # are ignored.

    host names<TAB>\\brasp[0-9]+\\b

Usage:

    scripts/check-forbidden-strings.py [--patterns FILE] [--staged] [path ...]

Without paths the script checks the files tracked by git, reading them from
disk. With --staged it reads every index entry from the object store instead:
that is the content a commit would carry, which is what a pre-commit check has
to look at. Without a pattern file it exits 0 with a note, so a checkout that
does not have the owner's patterns still passes.
"""

import argparse
import os
import pathlib
import re
import subprocess
import sys

DEFAULT_PATTERNS = "forbidden-strings.txt"


def tracked_files():
    # -z keeps git from quoting and escaping paths: with the default output a
    # file named, say, "café.txt" arrives as a quoted escape sequence and would
    # be skipped by this check without a word.
    result = subprocess.run(["git", "ls-files", "-z"], capture_output=True, check=True)
    return [os.fsdecode(name) for name in result.stdout.split(b"\0") if name]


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


def sources(paths, staged):
    """(path, text) pairs to check: the index with --staged, otherwise disk."""
    if staged:
        for path, blob in staged_files():
            content = subprocess.run(["git", "cat-file", "blob", blob],
                                     capture_output=True, check=True).stdout
            yield path, content.decode("utf-8", "replace")
        return
    for name in paths or tracked_files():
        file = pathlib.Path(name)
        if not file.is_file():
            continue
        try:
            yield name, file.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue


def load_patterns(path):
    patterns = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        label, tab, regex = line.partition("\t")
        if not tab:
            sys.exit(f"{path}:{number}: expected 'label<TAB>regex'")
        try:
            compiled = re.compile(regex)
        except re.error as error:
            # Printing the error itself would print part of the pattern, which
            # is the secret this script exists to protect: the label and the
            # offset are all we may report.
            position = getattr(error, "pos", None)
            where = f"at offset {position}" if position is not None else "at an unknown offset"
            sys.exit(f"{path}:{number}: label '{label.strip()}': invalid regular expression {where}")
        patterns.append((label.strip(), compiled))
    return patterns


def main():
    parser = argparse.ArgumentParser(description="Check the repository for forbidden strings")
    parser.add_argument("--patterns", default=DEFAULT_PATTERNS,
                        help=f"pattern file (default: {DEFAULT_PATTERNS})")
    parser.add_argument("--staged", action="store_true",
                        help="check the content of the index, as a commit would carry it")
    parser.add_argument("paths", nargs="*", help="files to check (default: files tracked by git)")
    args = parser.parse_args()

    patterns_path = pathlib.Path(args.patterns)
    if not patterns_path.is_file():
        print(f"no pattern file {patterns_path}: nothing to check")
        return 0

    tracked = subprocess.run(["git", "ls-files", "--error-unmatch", str(patterns_path)],
                             capture_output=True, text=True)
    if tracked.returncode == 0:
        sys.exit(f"{patterns_path} is tracked by git — the pattern list must stay out of the repository")

    patterns = load_patterns(patterns_path)
    checked = 0
    findings = 0
    for name, text in sources(args.paths, args.staged):
        checked += 1
        for number, line in enumerate(text.splitlines(), 1):
            for label, regex in patterns:
                if regex.search(line):
                    findings += 1
                    print(f"{name}:{number}: {label}")

    print(f"checked {checked} files, {findings} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
