# Signet: updaten

Een nieuwe versie installeer je op de server met één commando:

```bash
sudo signet update
```

Het portaal **controleert** alleen of er een nieuwe versie is (**Settings → About**, en een
melding in de zijbalk voor beheerders). Installeren gebeurt altijd op de server. Geen enkele
container kan zichzelf bijwerken of bij de Docker-socket.

## Eenmalig: `signet` installeren

Voorwaarde: de installatie op de server is een `git clone` van deze repository, zoals in de
README. Voer dit uit in die map (bijvoorbeeld `/opt/signet`).

**Draai je al een versie van vóór 1.0.0?** Zet de map dan eerst één keer met de hand op
`v1.0.0`. Oudere versies maken nog geen controleerbare back-up, dus `signet update` weigert
vanaf daar (en verandert dan niets). Maak eerst een back-up op de oude manier:

```bash
docker compose run --rm --entrypoint /bin/sh backup /backup.sh now
```

```bash
git fetch --tags origin
```

```bash
git checkout --detach v1.0.0
```

```bash
SIGNET_VERSION=1.0.0 docker compose up -d --build
```

Installeer daarna het commando:

```bash
sudo scripts/install-signet
```

Dit doet het volgende:
- kopieert `scripts/signet` naar `/usr/local/bin/signet`;
- schrijft `/etc/signet.conf`, maar alleen als dat bestand er nog niet is;
- maakt `/var/lib/signet` (status) en `/var/log/signet` (logboek) aan.

Controleer:

```bash
signet status
```

### `/etc/signet.conf`

| Instelling | Standaard | Betekenis |
|---|---|---|
| `SIGNET_DIR` | de map waaruit je installeerde | Map met `docker-compose.yml` en `.env` |
| `SIGNET_REPO` | uit `git remote` | De enige repository waaruit geïnstalleerd wordt |
| `SIGNET_SOURCE` | `build` | `build`: het image op de server bouwen uit de release-tag. `ghcr`: het image ophalen van GHCR en de build-attestation controleren (vraagt de `gh` CLI op de server) |
| `SIGNET_VERIFY_TAGS` | `false` | `true`: alleen tags met een geldige handtekening (`git verify-tag`). De sleutel moet op de server bekend zijn |
| `SIGNET_HEALTH_TIMEOUT` | `240` | Seconden die de nieuwe versie krijgt om gezond te worden |
| `SIGNET_MIN_FREE_GB` | `3` | Minimale vrije schijfruimte |

## Gebruik

| Commando | Wat het doet |
|---|---|
| `signet version` | De geïnstalleerde versie |
| `signet status` | Versies, containers, laatste back-up en laatste update. Verandert niets |
| `sudo signet update --check` | Alleen kijken. Exitcode 10 als er een update is |
| `sudo signet update` | Bijwerken naar de nieuwste release, na bevestiging |
| `sudo signet update --version v1.2.0` | Bijwerken naar een bepaalde release |
| `sudo signet update --yes` | Zonder te vragen (voor automatisering) |
| `sudo signet rollback` | Terug naar de versie van vóór de laatste update |

## Wat `signet update` doet

1. **Lock:** er draait maar één `signet` tegelijk.
2. **Controles.** Bij een fout stopt het script en is er niets veranderd:
   - `origin` is `SIGNET_REPO` op github.com;
   - er zijn geen lokale wijzigingen in bestanden die in git staan;
   - er is genoeg schijfruimte;
   - `docker compose` werkt.
3. **Ophalen** met `git fetch`. Lukt dat niet (GitHub onbereikbaar), dan stopt het script en
   is er niets veranderd. Is een bestaande release-tag op GitHub verplaatst, dan weigert
   `signet` en stopt het.
4. **Kiezen:** de hoogste tag `vX.Y.Z` die op `main` staat. Tags op andere branches en
   pre-releases tellen niet mee. Optioneel wordt de handtekening gecontroleerd.
5. **Release-tekst tonen** uit `CHANGELOG.md`, voor elke versie die je overslaat. Lees vooral
   **Actie nodig**.
6. **Nieuwe variabelen melden.** Je ziet de namen van variabelen die in `.env.example` van de
   nieuwe versie staan maar niet in jouw `.env`. Alleen namen, nooit waarden. Vul ze zo nodig
   aan na de update. `.env` zelf wordt nooit gewijzigd.
7. **Bevestigen** met `y`, tenzij je `--yes` gebruikt.
8. **Bouwen:** het nieuwe image `dmarc-app:X.Y.Z` wordt gebouwd uit een tijdelijke kopie van
   de tag (`.signet/`), terwijl de huidige versie gewoon draait. Mislukt de build, dan is er
   niets veranderd.
9. **Back-up:** de worker stopt, zodat er niets meer naar de database schrijft. Dan maakt het
   script een back-up `dmarc-…-pre-X.Y.Z.dump` en controleert die. Mislukt dit, dan start de
   worker weer en is er niets veranderd.
10. **Overschakelen:** `git checkout` van de tag. Daarna `docker compose up -d`, waarbij de
    migraties draaien.
11. **Healthcheck:**
    - de api wordt gezond;
    - de api draait echt de nieuwe versie (het label op het image);
    - de worker draait;
    - de migratie eindigde zonder fout.
12. **Automatisch terugdraaien** als een migratie of de healthcheck faalt: de vorige code, het
    vorige image (`dmarc-app:rollback`) en de database uit de back-up van stap 9 komen terug.
13. **Afronden.** Alles staat in `/var/log/signet/update.log`. Oude images worden opgeruimd; de
    laatste drie blijven. Heeft de release een nieuwe versie van `signet` zelf, dan meldt het
    script dat. Installeer die dan met `sudo scripts/install-signet`. Het script voert de nieuwe
    versie nooit zelf uit.

Wat `signet` **nooit** aanraakt: `.env`, `secrets/`, `backups/` (behalve dat het er een nieuwe
back-up bij zet) en de Docker-volumes.

Na een update staat de map op een tag (detached HEAD). Gebruik geen `git pull` maar `signet`.

### Exitcodes

| Code | Betekenis |
|---|---|
| 0 | Gelukt, of al up-to-date |
| 1 | Gestopt; er is niets veranderd |
| 2 | Update mislukt en teruggedraaid; de vorige versie draait |
| 3 | Terugdraaien mislukt; handwerk nodig (zie hieronder) |
| 10 | `--check`: er is een update |

## Terugdraaien met de hand

```bash
sudo signet rollback
```

Dit gaat terug naar de versie van vóór de laatste update. Eerst maakt het script een back-up
van de huidige database (`…-pre-rollback.dump`).

- **Zonder migraties tussen beide versies** blijft de database zoals hij is.
- **Met migraties** gaat de database terug naar de back-up van vlak vóór de update.
  Rapporten en wijzigingen van daarna gaan dan verloren. Mail die al verplaatst is, wordt
  niet opnieuw opgehaald. De `pre-rollback`-back-up blijft bewaard.

## Als terugdraaien mislukt

`signet` toont dan de commando's met de juiste namen ingevuld. In de installatiemap:

```bash
git checkout --detach <vorige commit uit de melding>
```

```bash
docker tag dmarc-app:rollback dmarc-app:latest
```

```bash
docker compose stop api worker
```

```bash
docker compose run --rm backup restore <back-up uit de melding>
```

```bash
docker compose up -d --no-build
```

Kijk daarna in `/var/log/signet/update.log` wat er misging.

## Netwerk

Uitgaand HTTPS (poort 443) nodig vanaf de VM:

| Wie | Naar | Waarvoor |
|---|---|---|
| Host (`signet`) | `github.com` | `git fetch` van de release-tags |
| Host (Docker-build) | `registry-1.docker.io`, `registry.npmjs.org`, `pypi.org`, `files.pythonhosted.org` | Basis-images en pakketten tijdens de build |
| Worker (portaal) | `api.github.com` | De dagelijkse controle; zet hem uit onder Settings → About |
| Host, alleen bij `SIGNET_SOURCE=ghcr` | `ghcr.io` | Image ophalen |

## Privé-repository

Wordt de repository privé, dan heeft:
- **de host** leesrechten nodig voor `git fetch`, bijvoorbeeld met een deploy key (alleen
  lezen) voor de eigenaar van de installatiemap;
- **het portaal** een fine-grained token, met alleen leesrecht op *Contents* van deze ene
  repository. Vul het in onder **Settings → About → GitHub token**. Het wordt versleuteld
  opgeslagen en is daarna niet meer zichtbaar.
