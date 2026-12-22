# <img src="src/gateway/logo.svg" width="36" height="36" alt=""> VMNook

VMNook runs personal DeepSeek Harness workspaces in Firecracker microVMs on an ARM64 or x86_64 Linux host with KVM and systemd. Each member signs in from a LAN browser and gets a separate guest disk and session history. The host can suspend idle guests, wake them on demand, and limit how many run at once.

## Quick start

Start with the [quick setup guide](docs/quick-setup-guide.md). The installer builds the Ubuntu guest template with DeepSeek Harness on your Linux host. Bring a DeepSeek API key for the first model response and use a host on a trusted network.

For optional remote administration, install with `sh ./vmnook-install.sh --with-admin` or run `sudo vmnook admin setup` on an existing host. Ask `/vmadm` in Harness for copyable commands and run them in the portal’s interactive host terminal. The `vmadm` CLI gives you one editable command or a hint. Press Enter to run the command once. See [optional admin access](docs/quick-setup-guide.md#5-optional-admin-access) and the [administration runbook](docs/runbook.md#administer-hosts-from-the-adm-vm).

VMNook passed hardware checks on Raspberry Pi 4 (ARM64) and Intel Core i5 (x86_64). [Tested configurations and results](RELEASE-NOTES.md#v022--2026-12-09)

- [CLI reference](docs/vmnook-cli.md) — commands, options and examples.
- [Runbook](docs/runbook.md) — manage access, backups, updates and recovery.

## From the host terminal

After setup, [run a guest command](docs/vmnook-cli.md#run-a-guest-command) or [ask the configured model](docs/vmnook-cli.md#ask-the-configured-model). Replace `demo` with the VM name.

```sh
sudo vmnook sh --start demo 'df -h | head'
sudo vmnook ask demo 'What is 2 + 2?'
sudo vmnook run demo 'uptime'
```

`run` is shorthand for `sh --start --suspend`. It suspends an idle VM even if it was already running. For VMs enrolled before v0.2.11, follow the [shell key setup](docs/vmnook-cli.md#run-a-guest-command) first.

## Uninstall

When you want to remove VMNook, run:

```sh
vmnook uninstall
```

Uninstall preserves VM data and recovery settings.

## Configure and operate

- [LAN Gateway](docs/lan-gateway.md) — browser accounts, HTTPS and allowed operations.
- [Permissions](docs/permissions.md) — what each VM class can access.
- [Model proxy](docs/model-proxy.md) — CLI setup, provider selection and VM connections.
- [Model request filtering](docs/model-dlp.md) — host DLP policy, contact masking and decision logs.
- [Audit](docs/audit.md) — host events, retention and forwarding.

## Design and verification

- [Architecture](docs/architecture.md) — host, guests, storage, network and lifecycle.
- [Testing and acceptance](docs/testing.md) — what to verify on a deployment.
- [Release notes](RELEASE-NOTES.md) — changes and verification by version.
- [Firecracker GICv2 patch](docs/firecracker-gicv2-build.md) — build instructions for affected hosts.
- [Contributing](CONTRIBUTING.md) — issue workflow and development checks.

## License

VMNook is licensed under the [MIT License](LICENSE). See the [release checklist](docs/testing.md#preparing-a-release) for bundled components and their upstream licenses.
