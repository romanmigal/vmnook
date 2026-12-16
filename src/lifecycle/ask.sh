# Sent over the enrolled shell connection. Keep the prompt on stdin for dsh.
set -euo pipefail
umask 077
export PATH=/opt/node/bin:/opt/harness/bin:/usr/bin:/bin
profile="$HOME/.dsh/profiles/web/cordis.patch.yml"
config="$HOME/.config/dsh"
patch=$(mktemp /tmp/vmnook-ask.XXXXXXXX)
trap 'rm -f -- "$patch"' EXIT

# Web and headless have different plugins. Share only the model settings.
node -e '
const fs = require("node:fs");
const load = require("node:module").createRequire("/opt/harness/lib/node_modules/@deepseek-ai/dsh/package.json");
const yaml = load("yaml");
const entries = yaml.parse(fs.readFileSync(process.argv[1], "utf8"));
const ids = ["agent-default-model", "llm-pi-ai", "llm-deepseek"];
const model = entries.filter(entry => ids.includes(entry.id));
if (!model.some(entry => entry.id === "agent-default-model")) {
    console.error("No default model configured for this VM");
    process.exit(1);
}
// A one-shot prompt does not need a second model call to name the session.
model.push({id: "session-title-llm", disabled: true});
process.stdout.write(yaml.stringify(model));
' "$profile" </dev/null >"$patch"

if [ -r "$config/api-key" ]; then
    DEEPSEEK_API_KEY=$(cat "$config/api-key")
    export DEEPSEEK_API_KEY
fi
if [ -r "$config/opencode-go-api-key" ]; then
    OPENCODE_GO_API_KEY=$(cat "$config/opencode-go-api-key")
    export OPENCODE_GO_API_KEY
fi
if [ -r "$config/model-proxy-ca.pem" ]; then
    export NODE_EXTRA_CA_CERTS="$config/model-proxy-ca.pem"
fi
# Do not let jq -e replace a failing dsh status when there is no final event.
answer=$(dsh headless --patch "$patch" --json - | jq -r 'select(.type == "final").text | strings')
if [ -z "$answer" ]; then
    echo "Harness returned no final answer" >&2
    exit 1
fi
printf '%s\n' "$answer"
