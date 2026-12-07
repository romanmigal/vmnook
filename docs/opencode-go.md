# OpenCode Go in Harness

VMNook can configure OpenCode Go for the managed Harness web service. Use a restricted key with permission to request models. The default model for this provider is `deepseek-v4.1-flash` in the bundled Harness build.

## Web service

### Direct access

Create a key for the VM in the provider account. Finish active work, stop the VM and retire its snapshot if one is active. Look up `opencode.ai` on the host and approve the IPv4 addresses to which the VM can connect. Enter the key at the prompt.

```bash
getent ahostsv4 opencode.ai
read -r -p 'Approved provider IPv4 address: ' PROVIDER_IP
sudo vmnook model set demo --provider opencode-go \
  --allow-ip "${PROVIDER_IP:?set PROVIDER_IP to the approved address}"
sudo vmnook start demo
```

The command updates the web profile and saves the key in the guest at `~/.config/dsh/opencode-go-api-key` with mode `0600`. Repeat `--allow-ip` for additional approved addresses. Use `--model` to choose another supported model ID. Open the Gateway and send a short prompt to verify access. To replace a key, follow the [rotation procedure](runbook.md#policy-version-and-key-rotation). Provider revocation is a separate operation.

### Host-managed access

Use the [proxy runbook](runbook.md#host-model-proxy) to keep the upstream key on the host. In this mode the guest key file holds a per-VM token, and the web profile uses the proxy HTTPS URL with the configured route prefix. Keep the `x-opencode-session` header available to the route.

```bash
sudo vmnook model policy --vm demo
```

Choose the Harness default from the allowed models. Use the [proxy configuration](model-proxy.md) for per-VM model controls and usage reports.
