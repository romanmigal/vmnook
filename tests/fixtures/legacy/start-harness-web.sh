#!/bin/sh
set -eu
umask 077

export PATH="/opt/node/bin:/opt/harness/bin:/usr/bin:/bin"
if [ -r "$HOME/.config/dsh/api-key" ]; then
    DEEPSEEK_API_KEY=$(cat "$HOME/.config/dsh/api-key")
    export DEEPSEEK_API_KEY
fi
if [ -r "$HOME/.config/dsh/opencode-go-api-key" ]; then
    OPENCODE_GO_API_KEY=$(cat "$HOME/.config/dsh/opencode-go-api-key")
    export OPENCODE_GO_API_KEY
fi
if [ -r "$HOME/.config/dsh/model-proxy-ca.pem" ]; then
    NODE_EXTRA_CA_CERTS="$HOME/.config/dsh/model-proxy-ca.pem"
    export NODE_EXTRA_CA_CERTS
fi

exec dsh web --host 127.0.0.1 --port 8765 --no-open > "$RUNTIME_DIRECTORY/launch.log"
