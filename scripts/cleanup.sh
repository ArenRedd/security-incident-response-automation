#!/usr/bin/env bash
set -euo pipefail

MODE="${1:---mock}"

if [[ "$MODE" == "--mock" ]]; then
  echo "[MOCK MODE] Cleaning up simulated state artifacts..."
  rm -f "$(dirname "$0")/../infra/terraform/tfplan"
  rm -rf "$(dirname "$0")/../infra/terraform/.build"
  echo "[MOCK MODE] Cleanup complete."
  exit 0
fi

cd "$(dirname "$0")/../infra/terraform"
terraform destroy -auto-approve
