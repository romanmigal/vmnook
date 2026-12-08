# Harness LAN Gateway

The Gateway serves the Harness UI over HTTPS. One origin is assigned to one VM. The Gateway checks the account and forwards allowed requests through managed SSH to Harness on the guest's loopback interface.

## Personal accounts

Install the host services using the [quick setup guide](quick-setup-guide.md). With the VM stopped, enrolled and assigned a slot, choose a free HTTPS port. Run setup with an initial account and enter its password at the prompt.

```bash
sudo vmnook gateway setup demo --user demo-user --port 8443
sudo vmnook access check
sudo vmnook access list --vm demo
```

Open the URL printed by setup. If setup created a self-signed certificate, trust the printed public certificate on the client before signing in. Use the exact origin, including its port. The Gateway uses a distinct session cookie name for each origin and VM. Account changes and revocation are in the [access runbook](runbook.md#grant-reset-or-revoke-browser-access).

An authenticated workspace visit can cold-boot or resume the guest. The Gateway returns HTTP 202 while it becomes ready and HTTP 503 when all runtime slots are occupied. Passive reads and observation streams do not wake an idle VM. The [runbook](runbook.md#interrupted-turns-and-connection-breaks) covers failed or uncertain turn delivery.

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
| `$events/result` | mutation | Submit or skip a model question, or answer a tool approval with Allow once or Reject. The request must have been delivered to this Gateway login on its active `$events` stream. Tool approvals require the web terminal grant. |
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

To stage a chat image, the browser sends `POST /api/session/uploadFileBinary` with an `application/octet-stream` body of up to 50 MiB, a `sessionId`, an image `mediaType` (PNG, JPEG, WebP or GIF), and an optional `name` in the query. The running guest validates and normalizes the image and returns a receipt for the subsequent prompt.

## Suspend your VM from Harness

In the chat, select `/force-suspend`, type `confirm`, and submit. The Gateway reserves this command name and runs it against the VM assigned to your Gateway account. The host saves a snapshot and frees a running slot. Active work can be interrupted. Queued work, an unresolved request or an active owner SSH guard can prevent suspension. Open the workspace again to resume. On a shared VM, suspension affects everyone using it.

## Web terminal access

To grant shell access to one Gateway account, set `terminal_user` to its username in `/etc/harness-gateway/<vm>.json`, run `sudo vmnook access check`, and restart that Gateway. Update the VM's managed guest helper to the same release. The account must be assigned to that VM. The shell runs as the VM's shared Harness user and can access every file and mounted share available to that user, including workspaces opened by other Gateway accounts on the same VM. Terminal input is accepted only on an open `terminal/attach` stream.

To revoke terminal access alone, remove `terminal_user` and restart the Gateway. `vmnook access revoke` removes the account and clears its terminal grant. Use the updated CLI for account management when deploying a staged binary to a single VM.

That account can also use the Files panel to list directories, preview text, and watch for changes. Preview and metadata requests can reach files outside the workspace if the Harness filesystem can read them. File watches are observation-only.

## Acceptance on a dedicated guest

1. Open the configured origin while the guest is stopped. Sign in, wait for the editor and complete a prompt. Check the same flow from suspended state.
2. Keep the tab open without submitting work. Confirm the guest suspends at the configured timeout and can open the same session again.
3. Try an account assigned to another VM at this origin. Expect a refusal with no guest wake. Revoke a test account and verify that the next HTTP request or WebSocket authorization check refuses it.
4. Occupy the runtime slots on the test host. Confirm that another workspace reports capacity exhaustion without stopping either running guest.
5. Check the [audit log](audit.md) for events and use the [latency procedure](testing.md#capacity-and-start-to-ready-latency) to measure readiness at the browser editor.
