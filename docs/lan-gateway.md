# Harness LAN Gateway

The Gateway serves the Harness UI over HTTPS. One origin is assigned to one VM. The Gateway checks the account and forwards allowed requests through managed SSH to Harness on the guest's loopback interface.

## Shared sign-in on one host

VMNook installs a shared sign-in page on HTTPS port `8440`. It starts when the host has a configured Gateway. For example, if the Gateway URLs use `https://192.0.2.10`, open `https://192.0.2.10:8440`. Enter your Gateway username and password. One workspace opens directly. With several, the portal shows their names and current states. Each selection opens a new tab without another password prompt. Listing workspaces does not wake them.

**Sign out** ends the shared session for all tabs opened from that picker. It also ends after eight hours or when systemd restarts the portal. Sign in again to see newly granted workspaces. Direct Gateway logins have separate sessions.

If setup generated a self-signed certificate, [install it on your Android phone or iPhone](quick-setup-guide.md#android-and-iphone) before signing in. The default certificate also covers direct Gateway URLs on this host.

Use the same IPv4 listen address and the same IP address or DNS name in the Gateway origins on that host. At startup the portal uses the first Gateway with usable TLS files, in VM name order. The browser shares the session cookie across HTTPS ports on that address. Newly configured Gateways appear automatically. After changing the listen address, hostname or TLS certificate, run `sudo systemctl restart vmnook-gateway-portal.service`. Direct Gateway URLs also work.

VMNook reserves port `8440` when setting up a new Gateway. Allow access to the portal port from trusted clients in the host firewall. If an existing Gateway or another service already uses `8440`, run `sudo systemctl edit vmnook-gateway-portal.service` and set a free port, for example `9440`.

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/vmnook host harness-portal --config-dir /etc/harness-gateway --port 9440
```

Run `sudo systemctl restart vmnook-gateway-portal.service` and open the sign-in page on the new port.

### Protect the sign-in endpoint

Reserve the hostname for services you trust. Browsers send cookies to other HTTPS ports on the same host. An unrelated application on another port can receive the session cookie even if it cannot read the portal page.

Use root-owned regular files for the Gateway configuration and certificates. Disable group and other write access. Set public certificates to `0644` and private keys to `0600`. Give each private key and the Gateway session key a single filesystem link. VMNook rejects symlinks and limits each PEM file to 1 MiB. Setup, `vmnook access check` and Gateway startup verify the leaf certificate's validity dates and check that its subject alternative names cover the configured IP address or DNS name. Clients still need to trust the issuer or self-signed certificate. A certificate renewal tool should install files at the configured paths and restart the affected Gateways and shared portal.

Preserve the external hostname and port when forwarding requests. Sign-in requires a single matching Origin and one Content-Type. HTTP/1 clients have 10 seconds to send headers. The body deadlines are 15 seconds for sign-in, 30 seconds for Harness RPCs and 60 seconds for uploads. These deadlines do not limit model generation time.

## Host administration panel

With the optional [admin setup](quick-setup-guide.md#5-optional-admin-access), the shared portal also serves a separate administration panel at `/admin` on the controller host. Sign in on port `8440` with the dedicated operator account. The portal redirects that account to `/admin` instead of the Harness workspace. Ordinary Gateway accounts and Gateways for other VMs are unchanged.

The header shows a red **ADMIN · adm** shield and the local controller name. Ordinary workspaces show **VM · NAME** in Harness and the browser tab. The **Host** selector always refers to the target of host commands. The built-in Harness Terminal still opens a shell inside the guest.

On a newly created `adm` VM, [create the Harness workspace](quick-setup-guide.md#53-connect-the-first-command) only under **Home** (`~`). Use `~/workspace`. The `~/storage` shortcut is not writable.

1. In Harness, ask `/vmadm Create a new VM named demo`. The skill gives you copyable Bash. It uses the only configured host automatically. With several hosts, it asks for a target if the request omitted it.
2. Select the same **Host** in the header and click **Open root terminal**. The portal opens a new interactive Bash session in `/` below chat. The prompt shows the target alias. Use **Expand** for a larger terminal. Close the current session before changing hosts.
3. Paste `vmnook admin plan-create demo --host worker-1` using your actual alias. Review the text and press Enter. This command checks for an existing VM, finds a free slot and HTTPS port and prints a script. It reserves nothing.
4. Copy the entire printed block or run its three commands individually in order. The block stops at the first error. For a new login, enter the Gateway password directly at the prompts. Check `vmnook status demo` before resuming a partial setup. See [plan-create](vmnook-cli.md#administer-hosts) for defaults.
5. The terminal supports interactive commands, including `cd`, `sudo`, `top` and Ctrl+C. Use **Close terminal** or `exit` when done. Closing the page, losing the connection or revoking access ends the session. Sessions also end after 15 minutes without input or output, or two hours in total. Check the actual host state before repeating an interrupted command.

### Host approval and guest Allow once

- **Open root terminal** starts a privileged session. Pressing Enter sends input to the selected host without another approval dialog. Only open a terminal on a trusted device. Check the target and read the complete text before running it. Terminal input and output stay outside the model conversation. If you need help interpreting output, share a redacted excerpt yourself.
- The portal verifies the dedicated operator’s Gateway session before opening the terminal and throughout its lifetime. The trusted header and terminal run on the portal origin, outside the guest frame. A paired node also verifies the pinned controller and its allowed operator. An unavailable target never falls back to another server.
- The host CLI `vmadm` offers one editable command or a hint. Enter runs the command once. Output stays in the terminal and the CLI exits. See [Terminal client vmadm](vmnook-cli.md#terminal-client-vmadm).
- **Allow once** and **Reject** in Harness govern tool calls inside the guest. They grant no host access.

## Personal accounts

Install the host services using the [quick setup guide](quick-setup-guide.md). With the VM stopped, enrolled and assigned a slot, choose a free HTTPS port. Run setup with an initial account and enter its password at the prompt.

```bash
sudo vmnook gateway setup demo --user demo-user --port 8443
sudo vmnook access check
sudo vmnook access list --vm demo
```

Open the URL printed by setup. If setup created a self-signed certificate, trust the printed public certificate on the client before signing in. Use the printed hostname and port. The browser and Gateway omit port `443` from HTTPS URLs and use lowercase DNS names. The Gateway uses a distinct session cookie name for each origin and VM. Account changes and revocation are in the [access runbook](runbook.md#grant-reset-or-revoke-browser-access).

An authenticated workspace visit can cold-boot or resume the guest. The first request that starts a wake gets an HTTP 202 progress page. During resume, each subsequent workspace navigation waits up to four seconds for the guest to become ready before returning another progress page. The Gateway returns HTTP 503 when all runtime slots are occupied. Passive reads and observation streams do not wake an idle VM. The [runbook](runbook.md#interrupted-turns-and-connection-breaks) covers failed or uncertain turn delivery.

### Give one person two workspaces

For two stopped, enrolled VMs with assigned slots, choose free ports on the same host. Only the first command prompts for a password.

```bash
sudo vmnook gateway setup hiring --user alex --port 8443
sudo vmnook gateway setup payroll --existing-user alex --port 8444
sudo vmnook label set hiring "Recruiting"
sudo vmnook label set payroll "Payroll"
sudo vmnook access check
```

If both Gateways already exist, use `sudo vmnook access grant alex --vm payroll` for the additional VM. Use `sudo vmnook access revoke alex --vm payroll` to remove only that grant. VM disks, guest logins, terminal permissions and approval permissions remain separate. The optional member `exchange` folder is shared as before.

Upgrade the portal, CLI and all Gateways on the host together before assigning multiple VMs to an account. Existing single-VM records work unchanged. Older versions only understand one VM per account.

## Wake a sleeping VM

In an open Harness tab, choose **Wake up** in the sidebar where **Reconnecting** usually appears. With the sidebar collapsed or a full-screen terminal open, the button appears at the top of the window. Wait for **Saving…** to finish before clicking. **Waking up…** means the Gateway is starting the VM. If all runtime slots are occupied, retry when a slot is free.

The tab stays open with its draft intact. Harness reconnects its own streams, including the open terminal. The button sends no chat message or terminal input. A network interruption alone keeps the standard Harness reconnect indicator.

The Gateway adds the control to the authenticated workspace HTML. After a disconnect, the visible tab can read `GET /_vmnook/power` for its assigned VM without waking it. Only a click requests the workspace in the background to start or join a wake.

## Restricted profile

The permissions below apply to the bundled Harness **0.2.2-rc.5**. A `read` or `mutation` entry is an exact HTTP `POST /api/<method>` with a matching JSON envelope. An `observe` entry is a WebSocket stream on `/api/remote.mux`. The Gateway rejects other RPCs.

| Method | Kind | What it does |
| --- | --- | --- |
| `session/list` | read | Summaries of saved sessions: id, update time, running flag, blank flag. |
| `session/page` | read | A page of messages from one session. |
| `session/events` | read | Recorded events of a session. |
| `session/attachment` | read | Image bytes for a stored chat attachment. |
| `session/state` | read | Running flag, active turn, queue and pending input for one session. |
| `session/projections` | read | Cached projections such as user questions and token usage. |
| `session/modelCatalog` | read | Providers and models available to the session. |
| `session/search` | read | Search session history. |
| `skills/list` | read | Installed skills. |
| `settings/describe` | read | Current settings. |
| `credentials/describe` | read | Configured credentials, described without values. |
| `web/listProviders` | read | Web and search providers available to the assistant. |
| `agentPresets/list` | read | Agent presets. |
| `permissionPresets/catalog` | read | Permission presets. |
| `commands/list` | read | Commands available in the UI. |
| `commands/execute` | mutation | Run the Gateway's `/force-suspend confirm` command. |
| `directoryPicker/list` | read | Directories offered by the workspace picker. |
| `session/create` | mutation | Create a new session. |
| `session/prompt` | mutation | Submit a user turn; the normal chat path. |
| `session/cancel` | mutation | Cancel the running turn. |
| `session/selectModel` | mutation | Choose the model for a session. |
| `session/initializeDefaultModel` | mutation | Set the default model for a new session. |
| `$events/result` | mutation | Submit or skip a model question, or answer a tool approval with Allow once or Reject. The request must have been delivered to this Gateway login on its active `$events` stream. Tool approvals require the approval grant. |
| `userQuestions/answer` | mutation | Answer a model question after its foreground wait ends. Any Gateway account assigned to the VM can answer it in the shared Harness session, including after reconnecting. |
| `workspace/archiveSession` | mutation | Hide a session in the UI; its data is kept. |
| `workspace/initializeDefault` | mutation | Create and initialize the default workspace. |
| `workspace/create` | mutation | Create a workspace at a path. |
| `workspace/update` | mutation | Change workspace settings such as its name or metadata. |
| `workspace/delete` | mutation | Remove a workspace from the list while keeping its directory and sessions. |
| `directoryPicker/createDirectory` | mutation | Create a directory from the workspace picker. |
| `directoryPicker/createFile` | mutation | Create a file from the workspace picker. |
| `settings/mutate` | mutation | Change settings; only the Preview Notice acknowledgment is allowed. |
| `$events` | observe | Global event stream. |
| `account/watch` | observe | Account changes. |
| `remoteAccess/follow` | observe | Remote access state. |
| `workspace/follow` | observe | Workspace changes. |
| `session/control` | observe | Control stream for a session. |
| `session/follow` | observe | Follow a session; forced to passive mode, never activates it. |
| `session/observeEvent` | observe | Observe session events. |
| `session/observeProjections` | observe | Observe session projections. |
| `session/observeState` | observe | Observe session state changes. |
| `userQuestions/attachWait` | observe | Attach the question card to its live countdown. |

The Gateway forces `session/follow` into passive mode and rejects WebSocket uplink by default. A turn admitted during the final idle probe cancels the stop. After the controller commits to stopping, a turn waits through the stop and is forwarded once after wake. Configure credentials and defaults through host administration. Before updating Harness, review this profile against the new version and repeat the acceptance checks.

To stage a chat attachment, the browser sends `POST /api/session/uploadFileBinary` with an `application/octet-stream` body of up to 50 MiB, a `sessionId`, and an optional `name` in the query. Without `mediaType` the running guest stores the bytes verbatim as a generic file attachment. With an image `mediaType` (PNG, JPEG, WebP or GIF) the guest validates and normalizes the image instead. Both forms return a receipt for the subsequent prompt.

## Suspend your VM from Harness

In the chat, select `/force-suspend`, type `confirm`, and submit. The Gateway reserves this command name and runs it against the VM assigned to your Gateway account. The host saves a snapshot and frees a running slot. Active work can be interrupted. Queued work, an unresolved request or an active owner SSH guard can prevent suspension. Choose **Wake up** or open the workspace again to resume. On a shared VM, suspension affects everyone using it.

## Web terminal access

For a new Gateway, `vmnook gateway setup` gives the initial account both web terminal access and the right to answer tool approvals. To disable either permission for future Gateways, set it to `false` in `gateway_defaults` in `/etc/vm-lifecycle.json`. Add the object alongside the existing fields, including `vms`. This example disables both permissions.

```json
{
  "gateway_defaults": {
    "terminal": false,
    "tool_approvals": false
  }
}
```

To change an existing Gateway, edit `/etc/harness-gateway/<vm>.json`, run `sudo vmnook access check`, and restart that Gateway. Each grant accepts one username assigned to the VM.

- `terminal_user` grants the web terminal and Files panel. Remove the field to disable that access. The shell runs as the VM's shared Harness user and can access every file and mounted share available to that user, including workspaces opened by other Gateway accounts on the same VM. Use a matching release of the VM's managed guest helper. Terminal input is accepted only on an open `terminal/attach` stream.
- `approval_user` grants **Allow once** and **Reject** for tool approvals. Set the field to `null` to disable those buttons. On an older Gateway whose config omits the field, the account in `terminal_user` retains both grants. Set `approval_user` explicitly to manage them independently. Each tool approval still requires a manual answer. **Submit** and **Skip** for ordinary questions are available to any signed-in account assigned to the VM.

`vmnook access revoke USER --vm NAME` also clears terminal and approval permissions on that VM. Omit `--vm` to remove the account everywhere on this host. Use the updated CLI for account management when deploying a staged binary to a single VM.

The Files panel lists directories, reads text and binary files, and watches for changes. Harness converts supported Office documents to PDF for preview inside the VM. Preview and metadata requests can reach files outside the workspace if the Harness filesystem can read them. File watches are observation-only.

New release templates include the LibreOffice WASM engine and Liberation fonts. If Office previews are unavailable in an existing Ubuntu guest, check the engine inside the guest.

```bash
PATH=/opt/node/bin:$PATH /opt/harness/bin/dsoffice capabilities --json
```

If the engine is missing, update Harness from a release template. If the guest has no usable fonts, install `fonts-liberation` inside the guest. [Update guest software](runbook.md#update-guest-software-kernel-and-firecracker)

## Acceptance on a dedicated guest

Run these checks on a test VM after changing the Gateway, the guest helper or the bundled Harness version, and before releasing the update to user VMs. Review the restricted profile against the new Harness version first. The checks suspend and wake the guest, occupy all runtime slots and revoke a test account, so do not run them on a working VM.

1. Open the configured origin while the guest is stopped. Sign in, wait for the editor and complete a prompt. Check the same flow from suspended state.
2. Leave a draft unsent and a web terminal at the shell prompt. Confirm the guest suspends and stays asleep through automatic reconnect attempts. Choose **Wake up**. Check the draft, shell PID and terminal input in the same tab. Repeat with the sidebar collapsed.
3. Try an account assigned to another VM at this origin. Expect a refusal with no guest wake. Revoke a test account and verify that the next HTTP request or WebSocket authorization check refuses it.
4. Occupy the runtime slots on the test host. Confirm that another workspace reports capacity exhaustion without stopping either running guest.
5. Check the [audit log](audit.md) for events and use the [latency procedure](testing.md#capacity-and-start-to-ready-latency) to measure readiness at the browser editor.
