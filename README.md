# VMNook

VMNook runs personal DeepSeek Harness workspaces in Firecracker microVMs on an ARM64 or x86_64 Linux host with KVM and systemd. Each member signs in from a LAN browser and gets a separate guest disk and session history. The host can suspend idle guests, wake them on demand, and limit how many run at once.

## Quick start

Start with the [quick setup guide](docs/quick-setup-guide.md). The installer builds the Ubuntu guest template with DeepSeek Harness on your Linux host. Bring a DeepSeek API key for the first model response and use a host on a trusted network.

Guest template build and reuse were verified in a Debian ARM64 container. Verification on x86_64 is pending.

- [CLI reference](docs/vmnook-cli.md) — commands, options and examples.
- [Runbook](docs/runbook.md) — manage access, backups, updates and recovery.

## Uninstall

When you want to remove VMNook, run:

```sh
vmnook uninstall
```

Uninstall preserves VM data and recovery settings.

## Configure and operate

- [LAN Gateway](docs/lan-gateway.md) — browser accounts, HTTPS and allowed operations.
- [Permissions](docs/permissions.md) — what each VM class can access.
- [OpenCode Go](docs/opencode-go.md) — direct and host-managed provider access.
- [Model proxy](docs/model-proxy.md) — provider credentials, budgets and usage reports.
- [Audit](docs/audit.md) — host events, retention and forwarding.

## Design and verification

- [Architecture](docs/architecture.md) — host, guests, storage, network and lifecycle.
- [Testing and acceptance](docs/testing.md) — what to verify on a deployment.
- [Firecracker GICv2 patch](docs/firecracker-gicv2-build.md) — build instructions for affected hosts.
- [Contributing](CONTRIBUTING.md) — issue workflow and development checks.

## License

VMNook is licensed under the [MIT License](LICENSE). See the [release checklist](docs/testing.md#preparing-a-release) for bundled components and their upstream licenses.
