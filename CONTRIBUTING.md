# Contributing

## Issues and review

Open a GitHub issue for a bug or feature request. For a bug, include the VMNook release, host OS and architecture, steps to reproduce it, and what you expected to happen. Remove keys, host addresses and member data from any logs you share.

Open a pull request with one change. Link the issue if there is one, describe the change, and list the checks you ran.

Write documentation, comments, script output and commit messages in English. Use example names and addresses in public documentation. Keep local credentials, deployment details and large binaries outside the repository.

## Checks

Run the [Rust build and test commands](docs/testing.md#rust-arm64-development-checks) on Linux. The [CI workflow](.github/workflows/checks.yml) runs the ARM64 checks and repository checks.

```sh
python3 scripts/check-anonymity.py
python3 scripts/check-forbidden-strings.py
```

The Python reference files in `tests/fixtures/legacy/` support migration and compatibility tests. The original Python examples can be captured with `tests/capture_reference.py` in a disposable Linux container. Keep the current CLI fixtures in sync with the Rust parser, including its usage errors. Update the [command index](docs/vmnook-cli.md#command-index) when adding or removing commands.

The forbidden-strings check uses an optional untracked `forbidden-strings.txt` or a list supplied by the CI administrator. The anonymity check works without a local list. To run both checks against staged content on every commit, enable the repository hook once per clone.

```sh
git config core.hooksPath .githooks
```

Use the [acceptance procedures](docs/testing.md) on an approved Linux ARM64 KVM host for changes that affect guest boots, snapshots or network policy.
