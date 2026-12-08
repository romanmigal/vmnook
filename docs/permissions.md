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
