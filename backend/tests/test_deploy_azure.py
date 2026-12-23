"""The Azure Container Apps template (deploy/azure): static checks, no Azure calls.

The template itself is built and linted with the Bicep CLI in CI; these tests guard the choices that
must not change unnoticed: no secrets, private networking, exactly one worker, migrations first.
"""

import re
from pathlib import Path

import pytest

from dmarc.cli import build_parser

ROOT = Path(__file__).resolve().parents[2]
AZ = ROOT / "deploy" / "azure"
if not (AZ / "main.bicep").exists():
    pytest.skip("needs the repository checkout (deploy/azure): runs in CI, not in the image", allow_module_level=True)

MAIN = (AZ / "main.bicep").read_text()
EXAMPLE = (AZ / "main.example.bicepparam").read_text()
UPDATE = (AZ / "update.sh").read_text()


def _block(name: str) -> str:
    """The body of `resource <name> ...` up to the next top-level resource/module/output."""
    m = re.search(rf"^resource {name} .*?(?=^(resource|module|output|var|//) )", MAIN, re.S | re.M)
    assert m, name
    return m.group(0)


def test_no_secrets_in_template_or_example():
    for text in (MAIN, EXAMPLE):
        assert not re.search(r"(?i)(password|secret)\s*[:=]\s*'[^'<]", text)
    assert "@secure" not in MAIN  # nothing secret is passed as a parameter at all
    assert "passwordAuth: 'Disabled'" in MAIN and "activeDirectoryAuth: 'Enabled'" in MAIN
    assert "{ name: 'DMARC_SECRET_KEY', secretRef: 'secret-key' }" in MAIN and "keyVaultUrl:" in MAIN


def test_private_networking():
    assert "internal: true" in _block("env")
    assert "publicNetworkAccess: 'Disabled'" in _block("pg")
    assert "allowInsecure: allowHttpFromVnet" in _block("api") and "param allowHttpFromVnet bool = false" in MAIN


def test_exactly_one_worker_without_ingress():
    w = _block("worker")
    assert "scale: { minReplicas: 1, maxReplicas: 1 }" in w and "ingress" not in w
    assert "args: ['worker', '--health-port', '8081']" in w and "port: 8081" in w


def test_container_args_are_real_cli_commands():
    """Every args list in the template parses with Signet's own CLI."""
    parser = build_parser()
    lists = re.findall(r"args: \[([^\]]*)\]", MAIN)
    assert len(lists) == 3
    for raw in lists:
        args = re.findall(r"'([^']*)'", raw)
        parser.parse_args(args)


def test_settings_in_template_exist():
    from dmarc.config import Settings

    names = set(re.findall(r"name: 'DMARC_([A-Z_]+)'", MAIN))
    fields = {f.upper() for f in Settings.model_fields}
    assert names and names <= fields, names - fields


def test_update_runs_migrations_before_the_apps():
    i_job, i_worker, i_api = (UPDATE.index(s) for s in ("job start", '-n "${prefix}-worker"', '-n "${prefix}-api"'))
    assert i_job < i_worker < i_api
    assert "set -euo pipefail" in UPDATE and "exit 1" in UPDATE
