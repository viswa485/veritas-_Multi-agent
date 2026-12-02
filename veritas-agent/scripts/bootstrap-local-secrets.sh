#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ -e .env ]]; then
  echo "Refusing to overwrite an existing .env file. Back it up or remove it first." >&2
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "OpenSSL is required to generate local signing keys." >&2
  exit 1
fi

umask 077
mkdir -p secrets data

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out secrets/a2a-private.pem
openssl pkey -in secrets/a2a-private.pem -pubout -out secrets/a2a-public.pem

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out secrets/approval-private.pem
openssl pkey -in secrets/approval-private.pem -pubout -out secrets/approval-public.pem

MCP_TOKEN="$(openssl rand -hex 32)"
A2A_TOKEN="$(openssl rand -hex 32)"
OPERATOR_TOKEN="$(openssl rand -hex 32)"
REVIEWER_TOKEN="$(openssl rand -hex 32)"

cat > .env <<EOF
OPENAI_API_KEY=
OPENAI_BASE_URL=https://api.openai.com/v1
VERITAS_MODEL=gpt-4o-mini

MCP_SERVER_URL=http://127.0.0.1:8001/mcp
MCP_BIND_HOST=127.0.0.1
MCP_PORT=8001
MCP_DB_PATH=./data/veritas_ops.db
VERITAS_DEMO_MODE=true
MCP_API_TOKEN=$MCP_TOKEN

A2A_SPECIALIST_URL=http://127.0.0.1:8002
A2A_PUBLIC_URL=http://127.0.0.1:8002/rpc
A2A_TASK_DB_PATH=./data/veritas_a2a_tasks.db
A2A_SIGNING_PRIVATE_KEY_FILE=./secrets/a2a-private.pem
A2A_SIGNING_PUBLIC_KEY_FILE=./secrets/a2a-public.pem
A2A_API_TOKEN=$A2A_TOKEN

VERITAS_APPROVAL_PRIVATE_KEY_FILE=./secrets/approval-private.pem
VERITAS_APPROVAL_PUBLIC_KEY_FILE=./secrets/approval-public.pem
VERITAS_API_TOKENS_JSON='{"operator":"$OPERATOR_TOKEN","sec-lead":"$REVIEWER_TOKEN"}'
VERITAS_REVIEWER_IDENTITIES_JSON='["sec-lead"]'
VERITAS_OPERATOR_TOKEN=$OPERATOR_TOKEN
VERITAS_REVIEWER_TOKEN=$REVIEWER_TOKEN

CHECKPOINT_DB=./data/veritas_checkpoints.sqlite
EOF

chmod 600 .env secrets/*

cat <<'EOF'
Created .env and four RSA key files under secrets/.
Keep these files private and out of version control.

API bearer identities:
  operator  — may start workflow runs
  sec-lead  — may start runs and make human-review decisions

Start the services from this project directory; see README.md.
EOF
