#!/usr/bin/env python3
"""Checks for scripts/check-forbidden-strings.py.

Every case builds a throwaway git repository in a temporary directory, so the
checks do not depend on the state of the repository they are run from. The
example term is invented: nothing here needs a real one, and a real one must not
appear in the repository in the first place.
"""

import pathlib
import subprocess
import sys
import tempfile

SCRIPT = pathlib.Path(__file__).resolve().parent / "check-forbidden-strings.py"
PATTERNS = "forbidden-strings.txt"
LABEL = "test term"
TERM = "s3cr3t"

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


def new_repo(root, patterns=f"{LABEL}\t{TERM}\n"):
    """A repository with the pattern list in place but deliberately untracked."""
    repo = pathlib.Path(root) / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    (repo / PATTERNS).write_text(patterns, encoding="utf-8")
    return repo


def commit(repo, *names):
    subprocess.run(["git", "add", *names], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t",
                    "commit", "-qm", "case"], cwd=repo, check=True)


def case_a_match_is_reported(root):
    repo = new_repo(root)
    (repo / "notes.txt").write_text(f"built by {TERM}\n", encoding="utf-8")
    commit(repo, "notes.txt")
    done = run(repo)
    check("a match is reported",
          done.returncode == 1 and "notes.txt:1" in done.stdout, done.stdout.strip())


def case_non_ascii_path_is_not_skipped(root):
    repo = new_repo(root)
    (repo / "caf\u00e9.txt").write_text(f"built by {TERM}\n", encoding="utf-8")
    commit(repo, "caf\u00e9.txt")
    done = run(repo)
    check("a file with a non-ASCII name is not skipped",
          done.returncode == 1 and "caf\u00e9.txt:1" in done.stdout, done.stdout.strip())


def case_without_patterns_file(root):
    repo = new_repo(root)
    done = run(repo, "--patterns", "absent.txt")
    check("no pattern file means nothing to check",
          done.returncode == 0 and "nothing to check" in done.stdout, done.stdout.strip())


def case_pattern_file_is_tracked(root):
    repo = new_repo(root)
    commit(repo, PATTERNS)
    done = run(repo)
    check("a tracked pattern file is refused",
          done.returncode != 0 and "is tracked by git" in done.stderr, done.stderr.strip())


def case_invalid_regex_hides_the_pattern(root):
    broken = "missing-group"
    repo = new_repo(root, patterns=f"{LABEL}\t(?P={broken})\n")
    done = run(repo)
    output = done.stdout + done.stderr
    check("an invalid regular expression fails",
          done.returncode != 0, done.stderr.strip())
    check("its message names the label and hides the pattern",
          LABEL in output and broken not in output, output.strip())


def case_staged_content_beats_the_working_copy(root):
    repo = new_repo(root)
    (repo / "fixture.md").write_text(f"built by {TERM}\n", encoding="utf-8")
    subprocess.run(["git", "add", "fixture.md"], cwd=repo, check=True)
    # the leak stays in the index, the working copy is cleaned without re-adding
    (repo / "fixture.md").write_text("clean\n", encoding="utf-8")
    staged = run(repo, "--staged")
    worktree = run(repo)
    check("a staged leak is found after the working copy is cleaned",
          staged.returncode == 1 and "fixture.md:1" in staged.stdout, staged.stdout.strip())
    check("the working tree alone does not see it", worktree.returncode == 0, worktree.stdout.strip())


def case_script_is_executable():
    executable = SCRIPT.stat().st_mode & 0o111
    check("the script itself is executable", bool(executable))
    root = subprocess.run(["git", "rev-parse", "--show-toplevel"],
                          capture_output=True, text=True, cwd=SCRIPT.parent).stdout.strip()
    if not root:
        check("the script is tracked with the executable bit", False, "not inside a git repository")
        return
    mode = subprocess.run(["git", "ls-files", "-s", str(SCRIPT.relative_to(root))],
                          capture_output=True, text=True, cwd=root).stdout.split()
    check("the script is tracked with the executable bit",
          bool(mode) and mode[0] == "100755", mode[0] if mode else "not tracked")


def main():
    cases = (
        case_a_match_is_reported,
        case_non_ascii_path_is_not_skipped,
        case_without_patterns_file,
        case_pattern_file_is_tracked,
        case_invalid_regex_hides_the_pattern,
        case_staged_content_beats_the_working_copy,
    )
    for case in cases:
        with tempfile.TemporaryDirectory() as root:
            case(root)
    case_script_is_executable()

    print(f"{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
