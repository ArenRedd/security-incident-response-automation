#!/usr/bin/env bash
set -euo pipefail

MODE="${1:---local}"

if [[ "$MODE" == "--local" ]]; then
  echo "[LOCAL] Cleaning up local state artifacts..."
  rm -f "$(dirname "$0")/../infra/terraform/tfplan"
  rm -rf "$(dirname "$0")/../infra/terraform/.build"
  echo "[LOCAL] Cleanup complete."
  exit 0
fi

cd "$(dirname "$0")/../infra/terraform"
terraform destroy -auto-approve
