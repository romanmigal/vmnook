# Permission matrix

Host policy applies separately to each Firecracker guest. Use a member VM for personal work, a test VM for acceptance checks and a service VM for unattended work without personal data.

On a host with [model request filtering](model-dlp.md), the host policy overrides the baseline network permissions below. All three classes use only the managed proxy for model access. Each request requires a current VM assignment and policy binding. Direct provider, other external routes and internet grants are unavailable. Member NFS access is unchanged.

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
| Gateway access | Personal account with an explicit grant for this VM | Operator-managed account as needed | Operator-managed account as needed |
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

Keep the admin configuration (`/etc/vmnook/admin/config.json`), account store (`/etc/harness-gateway/users.yaml`) and `adm` disk in root-owned regular files with mode `0600`. Use one link per file and keep the admin directory at `0700`. For paired hosts, apply the same file rules to the private key in `/etc/vmnook/admin/host.key`. The public `host.crt` may have mode `0644`. The admin tools reject symbolic links, duplicate JSON fields and oversized configuration files. The limits are 128 KiB for the admin configuration and 64 KiB for accounts. If access stops after restoring a file, check its owner, mode and link count before running `sudo vmnook admin setup` again.

- **Controller.** Only the dedicated operator authenticated through the shared portal can open a root terminal. Harness in `adm` supplies text for the operator to copy. Its built-in terminal remains inside the guest. The skill receives only a list of aliases as a hint for choosing hosts.
- **Node.** Pairing trusts the specified controller Gateway operator (`web:NAME`) for interactive root access and the controller sudo user (`cli:NAME`) for approved CLI jobs. A node cannot administer the controller.
- **Host execution.** The portal opens an interactive Bash session on the selected host. Commands typed there run with full root privileges, without additional script approval. The terminal checks the live operator session and grants and closes on revocation. In the CLI, a single-use preview expires after 180 seconds and binds the exact script to an operator, session, target, grant and VM inventory.
- **Output sharing.** Browser terminal input and output are private to the operator. The CLI sends the selected host and original task to DeepSeek. Edits, passwords, exit status and output stay outside the model conversation. Never include secrets in the task or command.
- **Hidden input.** Review the command and target before entering a secret. The approved program receives each answer separately through its terminal. Only the original CLI session can answer a pending prompt. VMNook keeps the answer out of the job record and audit log. A paired host receives the answer over the existing mutual TLS connection.
- **Program confirmations.** A running CLI command can ask the original operator for a VM name or a yes/no answer. Only the session that approved the command can answer that specific prompt. Reading a receipt with `admin result` grants no input access. These answers are visible in the operator's terminal. Never type secrets at a confirmation prompt.
- **Guest boundary.** Host SSH keys, the lifecycle control socket and approval authority stay on the host and are not passed to the guest. Guest **Allow once** and **Reject** govern tool calls inside the guest, not host scripts. Baseline egress policy denies guest connections to the host, and the peer listener also requires a pinned client certificate.
- **Peer transport.** Paired hosts exchange self-signed public certificates manually, verify SHA-256 fingerprints over an independent channel and require mutual TLS 1.3 on TCP port `18444`. Each side accepts only the pinned certificate of its peer. Allow the port only between paired hosts.
- **Revocation.** `sudo vmnook admin unpair NAME` removes one peer and rotates the local grant. `sudo vmnook admin disable` clears all peers, rotates the grant, stops the listener and disables the `adm` role while retaining the VM and its data. Repeating setup or updating packages does not widen grants automatically. An existing `adm` member VM can have shared storage and multiple accounts; setup warns and verifies accounts before asking to grant operator approval.

See the [Gateway panel](lan-gateway.md#host-administration-panel) and the [administration runbook](runbook.md#administer-hosts-from-the-adm-vm) for operation, update and failure handling.
