#!/bin/sh
# Prefer CloFix lab kubectl when the CKS terminal sets CLOFIX_CKS_LAB=1.
set -eu
if [ "${CLOFIX_CKS_LAB:-0}" = "1" ] || [ "${CLOFIX_KUBERNETES_FAKE:-0}" = "1" ]; then
  if [ -x /usr/local/lib/clofix/cks-bin/cks-kubectl ]; then
    exec /usr/local/lib/clofix/cks-bin/cks-kubectl "$@"
  fi
fi
if [ -x /usr/local/lib/clofix/kubectl.real ]; then
  exec /usr/local/lib/clofix/kubectl.real "$@"
fi
if command -v kubectl.real >/dev/null 2>&1; then
  exec kubectl.real "$@"
fi
echo "kubectl is not installed on this worker" >&2
exit 127
