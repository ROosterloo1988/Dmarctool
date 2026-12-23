#!/usr/bin/env bash
# Install a Signet release in Azure Container Apps (run it in Azure Cloud Shell or anywhere with `az`).
#
#   SIGNET_RG=rg-signet deploy/azure/update.sh 1.3.0
#
# Order: database migrations first (job <prefix>-migrate), then the worker, then the API. Stops at the
# first failure; nothing is changed before the migration has succeeded. Rolling back to an older
# version only works when no migration ran in between; otherwise restore the database (see
# docs/azure-container-apps.md, "Terugdraaien").
set -euo pipefail

usage() { echo "usage: SIGNET_RG=<resource group> [SIGNET_PREFIX=signet] [SIGNET_IMAGE=ghcr.io/<owner>/signet] $0 <version>" >&2; exit 2; }
[ $# -eq 1 ] || usage
version="${1#v}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a version: $1" >&2; exit 2; }
rg="${SIGNET_RG:?set SIGNET_RG to the resource group}"
prefix="${SIGNET_PREFIX:-signet}"
image="${SIGNET_IMAGE:-ghcr.io/roosterloo1988/signet}:v${version}"

echo "== Signet ${version} -> ${rg} (${image})"
echo "-- 1/3 migrations"
az containerapp job update -g "$rg" -n "${prefix}-migrate" --image "$image" -o none
run=$(az containerapp job start -g "$rg" -n "${prefix}-migrate" --query name -o tsv)
for _ in $(seq 1 90); do
  status=$(az containerapp job execution show -g "$rg" -n "${prefix}-migrate" --job-execution-name "$run" \
           --query properties.status -o tsv)
  case "$status" in
    Succeeded) echo "   migrations done"; break ;;
    Failed|Stopped|Degraded)
      echo "   migration ${status}: worker and API keep the old version. Logs:" >&2
      echo "   az containerapp job logs show -g $rg -n ${prefix}-migrate --execution $run --container migrate" >&2
      exit 1 ;;
  esac
  sleep 10
done
[ "${status:-}" = "Succeeded" ] || { echo "   migration did not finish within 15 minutes" >&2; exit 1; }

echo "-- 2/3 worker"
az containerapp update -g "$rg" -n "${prefix}-worker" --image "$image" -o none
echo "-- 3/3 api"
az containerapp update -g "$rg" -n "${prefix}-api" --image "$image" -o none

fqdn=$(az containerapp show -g "$rg" -n "${prefix}-api" --query properties.configuration.ingress.fqdn -o tsv)
echo "== done. Check Settings -> About in the portal (version ${version}); API: ${fqdn}"
