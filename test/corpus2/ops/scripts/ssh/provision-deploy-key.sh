#!/usr/bin/env bash
# Create a fresh read-only deploy key for a repo and hand it to the CI secret
# store. The private half only ever exists in a tmpfs dir and in the GitHub
# secret; nothing touches disk outside $WORK.
#
#   provision-deploy-key.sh org/repo [SECRET_NAME]
set -euo pipefail

REPO="${1:?usage: $0 org/repo [SECRET_NAME]}"
SECRET_NAME="${2:-DEPLOY_SSH_KEY}"

# org policy: no RSA deploy keys; ECDSA until the GHE appliance supports more
KEY_TYPE="${KEY_TYPE:-ecdsa}"
KEY_BITS="${KEY_BITS:-384}"

WORK="$(mktemp -d -p /dev/shm deploykey.XXXXXX)"
trap 'shred -u "$WORK"/* 2>/dev/null || true; rmdir "$WORK"' EXIT

keyfile="$WORK/id_deploy"
title="ci-deploy $(date -u +%Y-%m-%d)"

ssh-keygen -q \
  -t "$KEY_TYPE" \
  -b "$KEY_BITS" \
  -N '' \
  -C "deploy@${REPO}" \
  -f "$keyfile"

gh repo deploy-key add "${keyfile}.pub" --repo "$REPO" --title "$title"
gh secret set "$SECRET_NAME" --repo "$REPO" < "$keyfile"

echo "deploy key '${title}' installed on ${REPO}; secret ${SECRET_NAME} updated"
