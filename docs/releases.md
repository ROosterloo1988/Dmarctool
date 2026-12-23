# Signet: een release maken

Een release is een git-tag `vMAJOR.MINOR.PATCH` op `main`. Servers halen die op met
`sudo signet update` (zie [updaten.md](updaten.md)). Het image wordt op de server zelf gebouwd,
uit de broncode van de tag.

## Versienummer kiezen

| Wijziging | Voorbeeld | Nieuw nummer |
|---|---|---|
| Alleen reparaties | Een fout in de DNS-check | 1.0.0 → 1.0.**1** |
| Nieuwe functie, niets te doen voor de beheerder | Een nieuwe grafiek | 1.0.1 → 1.**1**.0 |
| De beheerder moet iets doen | Een verplichte nieuwe `.env`-variabele, een nieuwe API-permissie | 1.1.0 → **2**.0.0 |

## Stappen

1. Zet het nieuwe nummer op twee plekken:
   - `backend/dmarc/version.py` (`__version__ = "1.1.0"`);
   - `frontend/package.json` (`"version": "1.1.0"`). Draai daarna `npm install` in `frontend/`,
     zodat `package-lock.json` meeloopt.
2. Voeg bovenaan `CHANGELOG.md` een stuk `## [1.1.0] - JJJJ-MM-DD` toe, met minimaal
   **Actie nodig** ("Geen" als er niets te doen is). Dit stuk ziet de beheerder bij
   `signet update` en in het portaal.
3. Controleer:
   ```bash
   python3 scripts/release_check.py v1.1.0
   ```
4. Merge naar `main` via een pull request.
5. Zet de tag op de merge-commit op `main` en push hem:
   ```bash
   git checkout main
   ```
   ```bash
   git pull
   ```
   ```bash
   git tag -a v1.1.0 -m "Signet 1.1.0"
   ```
   ```bash
   git push origin v1.1.0
   ```
   Je kunt de tag ook in GitHub aanmaken, via **Releases → Draft a new release → Choose a tag**.
   De workflow maakt de release dan niet opnieuw aan, maar faalt bij de laatste stap. Gebruik
   daarom bij voorkeur de commando's hierboven.
6. De workflow **Release** (tabblad Actions) doet dan het volgende:
   - controleert de tag;
   - bouwt de frontend;
   - draait alle tests met PostgreSQL;
   - maakt de GitHub Release aan, met de tekst uit `CHANGELOG.md`.

   Faalt een stap, dan komt er geen release. Herstel het, verwijder de tag en zet hem opnieuw:
   ```bash
   git push --delete origin v1.1.0
   ```
   ```bash
   git tag -d v1.1.0
   ```
7. Binnen een dag ziet elke server de nieuwe versie onder **Settings → About**.

## Optioneel

- **Getekende tags:** maak de tag met `git tag -s` en zet op de servers
  `SIGNET_VERIFY_TAGS=true` in `/etc/signet.conf`. Zie [updaten.md](updaten.md).
- **Image op GHCR:** zet onder **Settings → Secrets and variables → Actions → Variables** de
  variabele `SIGNET_PUBLISH_IMAGE` op `true`. De workflow publiceert dan ook
  `ghcr.io/<eigenaar>/signet:vX.Y.Z`, met een build-attestation. Servers gebruiken dit alleen
  met `SIGNET_SOURCE=ghcr` in `/etc/signet.conf`. Standaard bouwen ze zelf.

## Afhankelijkheden bijwerken

Python-pakketten staan vast in `backend/requirements.lock` (productie) en
`backend/requirements-dev.lock` (tests en tools), met hashes. Het image installeert alleen
wat daarin staat. Dependabot stelt wekelijks updates voor, en die gaan eerst door CI.

Na een wijziging in `backend/pyproject.toml` maak je de lockfiles opnieuw (vanuit `backend/`,
met [uv](https://docs.astral.sh/uv/)):

```bash
uv pip compile --python-version 3.12 --python-platform x86_64-manylinux_2_28 --generate-hashes pyproject.toml -o requirements.lock
```

```bash
uv pip compile --python-version 3.12 --python-platform x86_64-manylinux_2_28 --generate-hashes --extra dev pyproject.toml -o requirements-dev.lock
```

De lockfiles gelden voor Linux op x86_64, zoals een standaard Azure-VM. Voor een ARM-VM
maak je ze opnieuw met `--python-platform aarch64-manylinux_2_28`.

## CI

Bij elke pull request en op `main` draait de workflow **CI**:
- `ruff`, de tests met PostgreSQL en `pip-audit`;
- de frontend-build met typecheck, de contrastcontrole en `npm audit`;
- een build van het productie-image, de controle dat er geen testtools in zitten, en een
  Trivy-scan op HIGH en CRITICAL waarvoor een oplossing bestaat.

Merge pas als CI groen is.
