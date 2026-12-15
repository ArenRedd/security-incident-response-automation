#!/usr/bin/env bash
set -euo pipefail

MODE="${1:---local}"

if [[ "$MODE" == "--local" ]]; then
  echo "[LOCAL] Validating Terraform & running Security Incident Response workflow..."
  python3 "$(dirname "$0")/simulate_incident.py" --fast
  echo "[LOCAL] Console state updated at console/data/incident-state.json"
  exit 0
fi

echo "Deploying Security Incident Response Automation with Terraform..."
cd "$(dirname "$0")/../infra/terraform"
terraform init
terraform plan -out=tfplan
terraform apply -auto-approve tfplan
