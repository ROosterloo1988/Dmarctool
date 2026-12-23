# Changelog

Alle noemenswaardige wijzigingen in Signet. Het formaat volgt
[Keep a Changelog](https://keepachangelog.com/nl/1.1.0/) en de versies volgen
[Semantic Versioning](https://semver.org/lang/nl/): MAJOR bij wijzigingen die handwerk vragen,
MINOR bij nieuwe functies, PATCH bij reparaties.

`signet update` toont het stuk van de nieuwe versie voordat er iets verandert. Schrijf daarom bij
elke versie onder **Actie nodig** wat de beheerder zelf moet doen (nieuwe `.env`-variabelen,
stappen in Entra ID of Exchange), of "Geen".

## [1.3.0] - 2026-12-23

### Actie nodig
- Geen voor een bestaande VM-installatie: alles blijft werken zoals het was.
- Nieuw: Signet kan ook in **Azure Container Apps** draaien. Wil je dat, volg dan
  docs/azure-container-apps.md (ook voor een overstap vanaf de VM).

### Toegevoegd
- Installatie in Azure Container Apps met een Bicep-template (`deploy/azure`): drie managed
  identities, Azure Database for PostgreSQL met alleen Entra-login, een interne Container
  Apps-omgeving achter de Application Gateway, een migratiejob, en `deploy/azure/update.sh` voor
  updates. Handleiding: docs/azure-container-apps.md.
- Database zonder wachtwoord: `DMARC_DATABASE_AUTH=managed_identity` gebruikt bij elke nieuwe
  verbinding een Entra-token als wachtwoord.
- `dmarc migrate --create-database`: maakt de database aan als die nog niet bestaat.
- `dmarc worker --health-port`: een HTTP-healthcheck op de hartslag van de worker, voor
  platforms zonder exec-healthchecks.
- `dmarc identity-check` werkt ook in Container Apps en controleert de database-identity.
- CI bouwt en lint de Bicep-template en controleert het updatescript met shellcheck.

### Gewijzigd
- Settings → About toont het updatecommando dat past bij de installatie (`DMARC_DEPLOYMENT`).
- De worker haalt de GeoIP-database elk uur opnieuw op zolang die ontbreekt (bijvoorbeeld na een
  herstart van een container), in plaats van pas de volgende dag.
- README: stap 5 van de installatie noemde nog een client secret; met managed identity is dat
  niet nodig.

## [1.2.1] - 2026-12-23

### Actie nodig
- Geen. Wie zelf Python-pakketten bijwerkt: dat gaat nu met `uv lock` (docs/releases.md).

### Gewijzigd
- Python-afhankelijkheden staan vast in `backend/uv.lock` in plaats van
  `backend/requirements*.lock`. Daardoor kan Dependabot de lockfile zelf bijwerken; het image
  installeert nog steeds alleen vaste versies met hashes. CI controleert dat `uv.lock` bij
  `pyproject.toml` past.
- Dependabot bundelt minor- en patch-updates in één PR per ecosysteem en negeert hoofdversies
  (onder andere PostgreSQL en Python), omdat die handwerk vragen.

## [1.2.0] - 2026-12-23

### Actie nodig
- **Advies volgens RFC 9989.** `pct` bestaat niet meer. Staat er `pct=` in je DMARC-record, dan
  krijg je een waarschuwing. Gebruik `t=y` voor een testperiode en haal `pct` weg.
- Optioneel: stel onder Settings → Notifications een **webhook** in (Teams, Slack of JSON). De
  server moet dan uitgaand HTTPS mogen naar die host (proxy en NSG).
- Optioneel, aanbevolen: stel een alarm in Azure Monitor in dat afgaat als Signet stilstaat
  (docs/bewaking.md). Laat de bestaande health probe van de Application Gateway op `/healthz`.
- De databasemigratie (0008) draait automatisch bij de update.

### Toegevoegd
- DNS-check volgens RFC 9989: de DNS Tree Walk (maximaal 8 opvragingen, `psd=y/n`), de tags
  `t` en `psd`, waarschuwingen voor de vervallen tags `pct`, `rf` en `ri`, voor `np` zwakker
  dan `p` en voor `psd=y` op een eigen domein. De DNS-pagina toont de Tree Walk.
- Een waarschuwing als het organisatiedomein volgens de Tree Walk afwijkt van de Public Suffix
  List (Signet berekent alignment in rapporten nog met de PSL).
- Meldingen als Signet zelf vastloopt: een job die *N* keer achter elkaar faalt, en een domein
  zonder rapporten. Beide direct, en ook naar de webhook.
- Webhook als tweede kanaal: Microsoft Teams (Workflows), Slack of JSON, met een testknop. De
  URL wordt versleuteld opgeslagen en nooit getoond of gelogd.
- Hartslag van de worker: een healthcheck op de container, "Worker last seen" op Mail
  processing, en `/healthz?deep=1` voor bewaking van buitenaf.
- Het voorbeeldrapport uit RFC 9990 als testfixture; de disposition `pass` uit RFC 9990.

### Gewijzigd
- Stappenplan naar handhaving: `p=none` → `p=quarantine; t=y` → `p=quarantine` (minstens
  30 dagen) → `p=reject`. Het advies `pct=25` is weg.
- Voor `p=reject` gelden twee extra criteria: ≥ 98% van de legitieme mail is DKIM-ondertekend
  met je eigen domein, en `p=quarantine` is minstens 30 dagen toegepast. Het advies noemt het
  risico voor mailinglijsten (RFC 9989, §7.4).
- De gereedheids-API geeft `testing` en `dkim_rate` in plaats van `pct`.

## [1.1.0] - 2026-12-23

### Actie nodig
- **Body-opslag van RUF staat nu standaard uit.** Wil je de body van gerapporteerde mail blijven
  bewaren, zet dan `DMARC_RUF_STORE_BODY=true` in `.env`. Bestaande bodies blijven staan tot hun
  bewaartermijn om is; verwijderen kan nu direct (zie hieronder).
- Wie de tests in Docker draait: `docker compose run cli` bouwt nu een apart testimage
  (`dmarc-app:test`). De eerste keer duurt dat iets langer.

### Toegevoegd
- RUF-bodies verwijderen: knop **Remove stored bodies** op de pagina Failure reports en het
  commando `dmarc ruf-purge-bodies`. Headers en analyse blijven; de actie komt in het auditlog.
- CI bij elke pull request: lint (ruff), tests met PostgreSQL, frontend-build met typecheck,
  contrastcontrole, `pip-audit`, `npm audit`, een build van het image en een Trivy-scan.
- Dependabot voor Python, npm, GitHub Actions en de Docker-images.

### Gewijzigd
- Python-afhankelijkheden staan vast in lockfiles met hashes (`backend/requirements*.lock`).
- Het productie-image bevat geen testtools en geen tests meer.
- GitHub Actions zijn vastgezet op een commit.
- README opgeschoond: geen verwijzingen meer naar ontwikkelfases.

### Opgelost
- `docker compose run --rm --entrypoint pytest cli` faalde sinds 1.0.0 op tests die de volledige
  repository nodig hebben; die worden in de container nu overgeslagen.
- De README sprak zichzelf tegen over de opslag van RUF-bodies.

## [1.0.0] - 2026-12-23

Eerste versie met versienummer. Eerdere installaties zijn "0.x".

### Actie nodig
- Eenmalig: installeer het hostscript `signet` (zie docs/updaten.md). Daarna update je met
  `sudo signet update`.
- Wie al draaide vóór de managed identities: zie docs/managed-identity.md (optioneel).
- Mailregels die filteren op het oude onderwerp "DMARC daily summary" moeten "Signet:" vooraan
  verwachten.

### Toegevoegd
- Rollen via Entra ID-groepen die aan app-rollen zijn gekoppeld (`DMARC.Admin`, `DMARC.Viewer`),
  sessies aan de serverkant en een controle elk uur of iemand nog toegang heeft.
- Managed identities: Graph zonder secret of certificaat, en inloggen met een federated identity
  credential. Netwerkscheiding in Compose, en het commando `identity-check`.
- Huisstijl Signet: logo, favicons, kleuren en de naam op één plek.
- Updates: versienummers, releases, de controle op nieuwe versies in het portaal
  (Settings → About) en het hostscript `signet` met back-up, healthcheck en automatisch
  terugdraaien.

### Gewijzigd
- `backup.sh now` geeft een foutcode als de back-up mislukt en controleert de dump.
- Meldingsmails beginnen met "Signet:".
