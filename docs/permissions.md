# Permission matrix

Host policy applies separately to each Firecracker guest. Use a member VM for personal work, a test VM for acceptance checks and a service VM for unattended work without personal data.

## 3. Matrix

| Resource or action | Member | Test | Service |
| --- | --- | --- | --- |
| Guest disk | Personal files and history | Test data | Service data |
| Shared folders | Own folder and `exchange` with an assigned slot | None by default | None |
| New connections to a model provider | Explicit direct allow, or host proxy | Explicit direct allow, or host proxy | Explicit direct allow |
| Other approved internet destinations under baseline policy | Denied | Explicit per-VM allow | Explicit per-VM allow |
| Internet grant from a host administrator | Per VM, off by default | Per VM, off by default | Per VM, off by default |
| Other guests, their disks and credentials | Denied | Denied | Denied |
| Sudo in the managed Harness account | Denied | Denied | Denied |
| Host administration, audit and local control socket | Denied | Denied | Denied |
| Host administration through `adm` | Not granted to the guest by its name | Optional host role with operator approval | Optional host role with operator approval |
| Gateway access | Personal account bound to the VM | Operator-managed account as needed | Operator-managed account as needed |
| Default lifecycle priority | 30 | 20 | 10 |

Normal starts leave existing guests running. The host limits occupied slots, including transitions while Firecracker is active. The threshold on `vmnook force-suspend --below-priority` applies only to explicit operator requests.

## 4. Shared folder layout

Each member sees their own folder and the writable `exchange` folder. Guest NFS access is scoped by VM address. SMB access for member computers is scoped by account. A member can write a file other members can see by putting it in `exchange`. Test and service VMs are not exported member folders.

Use the [shared-folder runbook](runbook.md#shared-folder) to provision and check the shares.

## 5. Egress

Outbound connections are denied by default. Allow entries pin an IPv4 destination, port and purpose. Member slots add NFS on TCP/2049 to the host. An approved `model-proxy` entry lets a member or test VM reach its host gateway on TCP/18443. Host and LAN connections otherwise remain blocked, apart from replies to host-initiated connections. IPv6 is blocked. Baseline policy does not grant DNS.

Use `vmnook model set` for direct provider access. For other approved changes, stop the VM and retire its active snapshot before editing the host-side `vm.json`. Run `vmnook policy bump` before the next cold boot. New rules are applied when the network unit starts. The policy epoch protects against resuming snapshots made under the previous policy.

```bash
sudo vmnook policy status demo
```

A host administrator can replace or revoke a VM's internet grant with `vmnook internet`. The grant follows the VM across slot changes. An active grant controls external traffic, including destinations in direct `model-provider` and `other` entries. Revocation restores those entries. Local NFS and model proxy access retain their existing rules.

See the [internet CLI reference](vmnook-cli.md#internet-access) for modes and the [isolation tests](testing.md#11-isolation-tests) for deployment checks.

## 6. Administrator host access

Host administration is an optional host role configured with `sudo vmnook admin setup`. The role belongs to the host and the operator, not to the VM name. Creating a VM named `adm` alone grants no host rights. When setup creates `adm` from the template, its Linux user `adm` is placed in a separate unprivileged group `vm-adm`; the system `adm` group is unchanged.

- **Controller.** The `adm` guest runs Harness with the `/vmadm` skill and `request.py`. The skill can only propose a script on a same-user local Unix socket; it cannot execute a host command. The host polls the proposal and shows the exact script to the operator. The configured Gateway operator confirms it through the separate `/admin` panel on the shared portal, or a local `sudo` user confirms it with `vmadm`.
- **Node.** A paired node runs only the host executor and `vmadm` client. The guest and model stay on the controller. Pairing records the controller Gateway operator (`web:NAME`) and controller Linux `sudo` user (`cli:NAME`) trusted to confirm commands on that node. Other controller identities are refused. Peers cannot administer the controller.
- **Host execution.** Only after confirmation does the target host run the script, as root in `/` with a clean environment in a transient systemd unit. The preview expires after 180 seconds and is bound to the operator, session, target, exact script, current grant and VM inventory. Revoking the grant or changing the inventory invalidates it.
- **Output sharing.** The guest model receives only the exit code and, if the operator chooses, an excerpt selected on the host or in `vmadm`. It never receives full output automatically. Passwords entered through protected prompts go only to the approved program and are redacted from output.
- **Guest boundary.** Host SSH keys, the lifecycle control socket and approval authority stay on the host and are not passed to the guest. Guest **Allow once** and **Reject** govern tool calls inside the guest, not host scripts. Baseline egress policy denies guest connections to the host, and the peer listener also requires a pinned client certificate.
- **Peer transport.** Paired hosts exchange self-signed public certificates manually, verify SHA-256 fingerprints over an independent channel and require mutual TLS 1.3 on TCP port `18444`. Each side accepts only the pinned certificate of its peer. Allow the port only between paired hosts.
- **Revocation.** `sudo vmnook admin unpair NAME` removes one peer and rotates the local grant. `sudo vmnook admin disable` clears all peers, rotates the grant, stops the listener and disables the `adm` role while retaining the VM and its data. Repeating setup or updating packages does not widen grants automatically. An existing `adm` member VM can have shared storage and multiple accounts; setup warns and verifies accounts before asking to grant operator approval.

See the [Gateway panel](lan-gateway.md#host-administration-panel) and the [administration runbook](runbook.md#administer-hosts-from-the-adm-vm) for operation, update and failure handling.
