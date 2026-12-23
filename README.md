<p><img src="frontend/public/logo-lockup.svg" alt="Signet – DMARC monitoring &amp; enforcement" height="64"></p>

# Signet — DMARC monitoring & enforcement

Signet leest DMARC-aggregate reports (RUA) en forensic/failure reports (RUF) in, slaat ze op
in PostgreSQL en toont de resultaten in een webinterface. Het doel is veilig naar
`p=quarantine` / `p=reject` gaan voor je eigen domeinen.

> De naam: een *signet* is een zegelring. Het zegel bewijst wie de afzender is, en dat is
> precies wat DMARC controleert. Logo en kleuren: [docs/huisstijl.md](docs/huisstijl.md).
>
> Technische namen blijven zoals ze waren, zodat bestaande installaties blijven werken: het
> CLI-commando `dmarc`, het prefix `DMARC_`, de database en het Compose-project `dmarc`.

> **Versie:** zie [CHANGELOG.md](CHANGELOG.md). Updaten gaat met `sudo signet update`
> ([docs/updaten.md](docs/updaten.md)).

## Installatie

Er zijn twee manieren om Signet in Azure te draaien. Beide werken zonder secrets op de server,
met managed identities.

| | Docker-host (VM) | Azure Container Apps |
|---|---|---|
| Wat draait er | Eén VM met Docker Compose: API, worker, PostgreSQL en backups | `signet-api`, `signet-worker` en Azure Database for PostgreSQL |
| Handleiding | Hieronder | [docs/azure-container-apps.md](docs/azure-container-apps.md) |
| Updaten | `sudo signet update` op de VM | `deploy/azure/update.sh` in Cloud Shell |
| Backups | Dagelijkse dump op de VM (`backup.sh`) | Automatisch door Azure, terugzetten naar elk moment |
| Beheer van het OS | Zelf (patches, Docker) | Door Azure |

### Docker-host in Azure

0. **Code ophalen,** als gewone gebruiker (niet als root), op de nieuwste release:
   ```bash
   git clone https://github.com/ROosterloo1988/Dmarctool.git /opt/signet
   ```
   ```bash
   cd /opt/signet
   ```
   ```bash
   git checkout --detach "$(git tag --list 'v*' --merged origin/main --sort=v:refname | tail -1)"
   ```
1. **Koppelingen met Microsoft en de Application Gateway:**
   - Mailbox en SSO zonder secrets, met managed identities: volg
     [docs/managed-identity.md](docs/managed-identity.md).
   - De portal-app met de groepen en de Application Gateway: volg
     [docs/app-registratie.md](docs/app-registratie.md) §2, §2.1 en §2.2.
2. **Configuratie:**
   ```bash
   cp .env.example .env
   ```
   ```bash
   python3 -c "import secrets; print(secrets.token_urlsafe(48))"
   ```
   Vul in `.env` in:
   - `POSTGRES_PASSWORD`;
   - de portal: `DMARC_SECRET_KEY` (de uitvoer van het commando hierboven),
     `DMARC_OIDC_TENANT_ID` (de tenant-GUID), `DMARC_OIDC_CLIENT_ID`,
     `DMARC_OIDC_AUTH_MODE=federated_identity` en `DMARC_OIDC_MANAGED_IDENTITY_CLIENT_ID`;
   - de mailbox: `DMARC_GRAPH_AUTH_MODE=managed_identity` en
     `DMARC_GRAPH_MANAGED_IDENTITY_CLIENT_ID` (kan ook later in het portaal);
   - `FORWARDED_ALLOW_IPS`: het subnet van de Application Gateway.
3. **Starten:** dit voert de migraties uit en start `api` (poort 8080), `worker` en `backup`.
   `SIGNET_VERSION` zet het versienummer op het image.
   ```bash
   SIGNET_VERSION="$(git describe --tags --exact-match | sed 's/^v//')" docker compose up -d --build
   ```
   Installeer daarna het update-commando (zie [docs/updaten.md](docs/updaten.md)):
   ```bash
   sudo scripts/install-signet
   ```
4. **Noodaccount (aanbevolen):** zo kom je ook binnen als Entra ID of de gateway niet
   werkt. Dit account staat standaard uit.
   ```bash
   docker compose run --rm cli user add noodbeheer --role admin
   ```
   Zet het alleen aan als het nodig is, met `DMARC_LOCAL_LOGIN_ENABLED=true` in `.env`,
   gevolgd door `docker compose up -d api`.
5. **Inloggen:** open https://dmarc.example.com en kies **Sign in with
   Microsoft**. Daarna, onder **Settings**:
   - het domein toevoegen;
   - het mailboxadres instellen;
   - onder **Microsoft 365 connection** controleren dat de methode *managed identity* is (uit
     stap 2), en **Test connection** kiezen. Een client secret is alleen nodig als je geen
     managed identity gebruikt ([docs/app-registratie.md §1](docs/app-registratie.md)).
6. **Meldingen instellen:** ga in de UI naar **Settings → Notifications**, vul daar de
   ontvangers in en kies **Send test mail**.
7. **Mailbox testen:**
   ```bash
   docker compose run --rm cli graph-check --other-mailbox iemand@example.com
   ```
   Daarna in de UI: **Mail processing → Fetch mail → Run now**.

## Webinterface

**Inloggen en rechten:**
- Via Microsoft Entra ID (OIDC, authorization code + PKCE, alleen jullie tenant;
  `DMARC_OIDC_TENANT_ID` moet de tenant-GUID zijn).
- De rol komt **alleen** uit de app-rol in het token. Groepsnamen spelen geen rol: een
  groep koppel je in Entra aan een app-rol (zie
  [docs/app-registratie.md §2.1](docs/app-registratie.md)).
  - **DMARC.Admin**: alles;
  - **DMARC.Viewer**: alles lezen en exporteren, behalve RUF;
  - beide rollen: admin;
  - geen of een onbekende rol: geen toegang.
- **Herbevestiging:** elke Entra-sessie wordt na `DMARC_SESSION_REVALIDATE_MINUTES`
  (standaard 60) opnieuw bij Entra ID bevestigd. Dat gebeurt op de achtergrond met het
  refresh token van de login, zonder redirect. Wat er dan gebeurt:
  - **Rol ingetrokken, account niet meer toegewezen, uitgeschakeld of geblokkeerd:** alle
    sessies van die gebruiker vervallen direct.
  - **Rol gewijzigd:** de nieuwe rol geldt meteen, en de wijziging komt in het auditlog.
  - **Entra ID onbereikbaar:** de sessie loopt nog `DMARC_SESSION_REVALIDATE_GRACE_MINUTES`
    (standaard 15) door.
  - **Entra vraagt een nieuwe login** (bijvoorbeeld MFA): de gebruiker logt opnieuw in in
    een apart venster. De open pagina en wat in een formulier staat blijven bewaard, en
    het onderbroken verzoek wordt daarna opnieuw verstuurd.

  Wie uit de groep wordt gehaald, verliest de toegang dus binnen maximaal 60 minuten (plus
  de uitstelperiode als Entra ID onbereikbaar is).
- **Sessies** staan server-side in de database. De cookie bevat alleen een willekeurig
  token. Een sessie duurt maximaal `DMARC_SESSION_HOURS` (standaard 8). Uitloggen of een
  account uitschakelen beëindigt de sessies direct.
- **Auditlog:**
  - bij elke login: welke app-rollen in het token zaten en welke portaalrol daaruit volgde;
  - bij een geweigerde login: een vaste reden (`no_role`, `other_tenant`, `disabled`,
    `invalid_token`, `entra_error`);
  - rolwijzigingen en ingetrokken sessies;
  - tokens worden nooit gelogd.
- **Lokale noodaccounts:** argon2-hashes, een lockout van 15 minuten na 5 foute pogingen
  en een rate-limit per IP. Ze worden niet bij Entra herbevestigd.

**Pagina's:**

| Pagina | Inhoud |
|---|---|
| Dashboard | Volume, % DMARC-pass, SPF/DKIM-alignment, trend per dag (grafiek of tabel), "Ready for p=reject?" met de volgende DNS-stap, top-aanbevelingen, top-bronnen |
| Sending sources | Per provider/ASN: volume, aandeel, pass- en alignment-%, IP's, bounce- en DKIM-domeinen, selectors. Admins markeren hier legitiem/onbekend/misbruik met een notitie. CSV-export |
| Recommendations | Alle aanbevelingen in gewone taal |
| DNS check | Het DMARC-record, de SPF-boom met lookup-telling, DKIM-selectors met sleutellengte, alle bevindingen met de oplossing, en "Check now" |
| Records | Filters op domein, periode, rapporteur, resultaat, disposition, IP en bron; detail per record met SPF/DKIM-resultaten; CSV-export (max. 200.000 rijen) |
| Reports | Rapporten per rapporteur, met detail en download van de originele XML |
| IP detail | PTR (met forward-confirmatie), ASN, land, herkende verzender, en of het IP in jullie huidige SPF staat |
| Failure reports | RUF, alleen voor admins. Elke keer dat iemand er een bekijkt, komt dat in het auditlog |
| Mail processing | Status van de worker-jobs met "Run now", en alle verwerkte mail met de problemen bovenaan |
| Settings | Domeinen beheren (ook "parked"), en mailboxadres, mappen en interval wijzigen |
| Users & audit | Per gebruiker de rol, de herkomst ("Entra app role" of lokaal account), wanneer Entra de rol het laatst bevestigde, de app-rollen uit het laatste token en het aantal open sessies; gebruikers uitschakelen; het auditlog (logins, weigeringen, rolwijzigingen, instellingen, exports) |

**Beveiliging:**
- Het Graph client secret staat versleuteld in de database (Fernet, met een sleutel
  afgeleid van `DMARC_SECRET_KEY`). De API geeft het nooit terug, en het auditlog
  registreert alleen dát het gewijzigd is.
- Het refresh token van een Entra-login staat versleuteld in de database (met een eigen
  sleutel, afgeleid van `DMARC_SECRET_KEY`). Het wordt gewist bij uitloggen of intrekken.
- Sessiecookie: HttpOnly, Secure, SameSite=Lax; de sessie zelf staat in de database.
- CSRF-token op alle wijzigende verzoeken.
- Strikte Content-Security-Policy, X-Frame-Options en HSTS.
- CSV-cellen worden beschermd tegen formula-injectie.
- XML-downloads gaan als bijlage met `nosniff`.
- Overige secrets (`DMARC_SECRET_KEY`, database-wachtwoord, het secret van de portal-app)
  staan in `.env`.

**Lokaal proberen zonder Entra ID:**

```bash
docker compose run --rm cli user add admin --role admin
```

Zet in `.env` `DMARC_LOCAL_LOGIN_ENABLED=true` en `DMARC_COOKIE_SECURE=false`. Daarna:

```bash
docker compose up -d
```

Open http://localhost:8080.

**Frontend ontwikkelen:** dit gebruikt een Vite-devserver die `/api` doorstuurt naar
poort 8080.

```bash
cd frontend && npm install && npm run dev
```

## Failure reports (RUF): analyse

**RUF ontvangen:**
- Zet in het DMARC-record `ruf=mailto:<rapportadres>; fo=1`. Met `fo=1` krijg je een
  rapport zodra SPF *of* DKIM faalt. De DNS-check geeft een tip als `fo=1` ontbreekt.
- Google, Microsoft en Yahoo sturen geen RUF.

**Privacy:** een RUF-rapport bevat persoonsgegevens (adressen, onderwerp, soms de hele mail).
- Alleen admins zien RUF. Elke keer dat iemand een rapport bekijkt of exporteert, komt in het
  auditlog.
- Na `DMARC_RUF_RETENTION_DAYS` (30) dagen wordt een rapport automatisch verwijderd.
- **De body van de gerapporteerde mail wordt standaard niet bewaard**, alleen de headers.
  Die zijn genoeg voor de analyse hieronder; alleen de linkanalyse heeft de body nodig.
- Wil je de body wel bewaren, zet dan `DMARC_RUF_STORE_BODY=true`. Dat geldt alleen voor
  nieuwe rapporten. Bovenaan de pagina Failure reports zie je dan hoeveel rapporten een body
  hebben.
- **Bodies verwijderen:** met de knop **Remove stored bodies** op de pagina Failure reports,
  of met `docker compose run --rm cli ruf-purge-bodies`. Headers en analyse blijven bewaard;
  de actie komt in het auditlog. Dit kan niet ongedaan worden gemaakt.

> **Bijwerken vanaf 1.0.x:** tot en met 1.0.x stond body-opslag standaard aan. Staat
> `DMARC_RUF_STORE_BODY` niet in je `.env`, dan worden nieuwe bodies vanaf 1.1.0 niet meer
> bewaard. Bestaande bodies blijven staan tot hun bewaartermijn om is, of tot je ze verwijdert.

**Wat het portaal per rapport toont:**
- **Oordeel van de ontvanger:** de uitgelezen `Authentication-Results` (DMARC/SPF/DKIM met
  domeinen) en de `DKIM-Signature` (d=, s=).
- **Route van de mail:** de `Received`-hops, oudste eerst, met IP, PTR, provider en land.
  Interne IP's worden gemarkeerd.
- **Wat opvalt:**
  - een Reply-To of Return-Path op een ander domein;
  - een display name met een ander adres;
  - een Message-ID van een ander domein;
  - de gebruikte mailer;
  - links naar andere domeinen.
- **Links en bijlagen:**
  - links ontmanteld (`hxxps://pay[.]…`) en per domein geteld;
  - bijlagen met naam, type, grootte en SHA-256.

  Het portaal opent nooit links, voert nooit bijlagen uit en rendert geen HTML; de tekst
  wordt als platte tekst getoond.
- **Campagnes:** rapporten gegroepeerd per verzendend IP en onderwerp. Vanaf de pagina
  Sending sources klik je door naar de RUF van een bron.
- **Export als `.eml`:** de adressen van ontvangers zijn vervangen door
  `redacted@<domein>`, en de body zit er optioneel in. Bedoeld om te delen met een
  provider of CERT.

## Meldingen

De job `alerts` draait elk kwartier en verstuurt de mail via Graph vanuit de DMARC-mailbox
(`Mail.Send`). Directe meldingen gaan ook naar de webhook, als die is ingesteld.

| Wat | Wanneer |
|---|---|
| Nieuwe DNS-**fout**, bijvoorbeeld een tweede DMARC-record, SPF met meer dan 10 lookups of een te korte DKIM-sleutel | **Direct** |
| Nieuwe DNS-waarschuwing | Dagelijkse samenvatting |
| Opgelost DNS-probleem | Dagelijkse samenvatting |
| Nieuwe onbekende verzender. Voorwaarden: eerste keer gezien in de laatste 7 dagen, niet herkend en niet geclassificeerd, en minimaal *N* berichten (standaard 50) | Dagelijkse samenvatting |
| Daling van het DMARC-pass-percentage: de laatste 7 dagen tegenover de 7 dagen ervoor, met ≥ *X* procentpunt (standaard 5). Bronnen die als misbruik zijn gemarkeerd tellen niet mee | Dagelijkse samenvatting, hooguit wekelijks |
| **Signet zelf:** een job (bijvoorbeeld mail ophalen) faalt *N* keer achter elkaar (standaard 3) | **Direct** |
| **Signet zelf:** een domein heeft *N* dagen geen aggregate report ontvangen (standaard 3; geparkeerde domeinen niet) | **Direct** |
| Een job of domein werkt weer | Dagelijkse samenvatting |

**Instellen:** onder Settings → Notifications in de UI stel je in:
- de ontvangers;
- aan/uit;
- het uur van de samenvatting (standaard 06:00 UTC);
- de drempels.

Daar staat ook de knop **Send test mail** en de lijst met recent verstuurde meldingen.

**Webhook (tweede kanaal):** als het versturen van mail zelf kapot is, hoor je dat niet per
mail. Stel daarom onder Settings → Notifications een webhook in:
- formaat **Microsoft Teams (Workflows)**, **Slack** of **Other (JSON)**;
- de URL wordt versleuteld opgeslagen, omdat er een token in zit. Je ziet daarna alleen de
  host; ook in logs en het auditlog staat de URL nooit;
- alleen directe meldingen gaan naar de webhook. Mislukt het, dan wordt het een dag lang
  elk kwartier opnieuw geprobeerd;
- de server moet uitgaand HTTPS mogen naar de host van de webhook (proxy en NSG).

Een Teams-webhook maak je in Teams: kanaal → **…** → **Workflows** → *Post to a channel
when a webhook request is received*. Kopieer de URL die je krijgt.

**Bewaking van buitenaf:** zie [docs/bewaking.md](docs/bewaking.md). Daar staat hoe de
worker zijn hartslag bijhoudt, wat `/healthz?deep=1` controleert, en hoe je Azure Monitor
laat alarmeren als Signet helemaal stilstaat.

**Hoe het werkt:**
- Elk probleem wordt één keer gemeld, tot het is opgelost (tabel `alert_state`).
- Mislukt het versturen, dan wordt het de volgende run opnieuw geprobeerd.
- Staan meldingen uit, dan wordt er wel gedetecteerd. Er gaat dus niets verloren als je ze
  later aanzet.

## Ophalen van mail

- **Worker:** de `worker`-container leest elke `mailbox.poll_minutes` minuten (standaard
  15) de map `mailbox.source_folder` (standaard `Inbox`). Hij verwerkt de oudste mail eerst,
  maximaal `mailbox.batch_size` berichten per run.
- **Verplaatsen:** na het opslaan (commit) gaat de mail naar **Verwerkt** (status
  processed/duplicate) of naar **Fout** (partial/failed). De mappen worden automatisch
  aangemaakt. Paden zoals `Inbox/DMARC/Verwerkt` kunnen ook. Mail wordt nooit verwijderd.
- **Mislukt verplaatsen:** dan staat het resultaat al in de database. De volgende run
  herkent de mail en probeert alleen het verplaatsen opnieuw, zonder hem opnieuw te
  verwerken.
- **Netwerk- of throttlingfout bij het downloaden:** de mail blijft staan en gaat de
  volgende run opnieuw mee. Graph-throttling (429/503) wordt opnieuw geprobeerd, met
  respect voor `Retry-After`.
- **Te grote mail** (`DMARC_MAX_MESSAGE_BYTES`) gaat naar **Fout** en wordt gelogd.
- **Één actieve worker:** er draait altijd maar één actieve worker, via een PostgreSQL
  advisory lock. Een tweede instantie wacht als standby.
- **Runs in `job_run`:** elke run wordt vastgelegd in `job_run`, met tellingen of een
  foutmelding. In de UI start je een job direct met "Run now" (Mail processing); op de CLI
  met `dmarc queue fetch`.
- **Retentie:** dagelijks na `DMARC_PURGE_HOUR_UTC` (standaard 03:00 UTC) draait de purge
  volgens de bewaartermijnen.

## DNS-controle, verrijking en aanbevelingen

**DNS-controle** (job `dnscheck`, elk uur) voor elk domein in `dmarc domain list`:
- **DMARC:**
  - precies één geldig record; meerdere records is een fout, want dan wordt DMARC genegeerd;
  - syntax en waarden volgens RFC 9989: `p`, `sp`, `np`, `t`, `psd`, `adkim`, `aspf`, `fo`,
    `rua` en `ruf`;
  - de tags `pct`, `rf` en `ri` bestaan niet meer in RFC 9989. Je krijgt een waarschuwing met
    advies; `pct=0` vervang je door `t=y`;
  - `t=y` (testmodus): ontvangers passen één niveau lager toe (`quarantine` wordt `none`,
    `reject` wordt `quarantine`);
  - het record wordt gezocht met de **DNS Tree Walk** van RFC 9989 (maximaal 8 opvragingen,
    met `psd=y`/`psd=n`), net als ontvangers dat doen. De DNS-pagina toont welke namen zijn
    opgevraagd en welk organisatiedomein dat oplevert;
  - wijkt dat organisatiedomein af van de Public Suffix List, dan volgt een waarschuwing.
    Signet berekent alignment in rapporten nog met de PSL (offline en stabiel); bij zo'n
    verschil kunnen onze alignment-cijfers afwijken van die van ontvangers;
  - de *external destination verification* als `rua`/`ruf` naar een ander domein wijzen.
- **SPF:**
  - precies één record, en de syntax;
  - het aantal DNS-lookups (maximaal 10) en het aantal void lookups (maximaal 2);
  - waarschuwingen bij `+all`, `?all`, een ontbrekende `all`, `ptr` en include-loops;
  - de volledige include-boom wordt opgeslagen, zodat we offline kunnen bepalen of een IP
    geautoriseerd is.
- **DKIM:**
  - de selectors die in de rapporten van de laatste 30 dagen voorkomen, ook op subdomeinen;
  - de sleutellengte: een waarschuwing onder 2048 bit en een fout onder 1024 bit;
  - ingetrokken sleutels en `t=y`.
- **Geparkeerde domeinen** (`dmarc domain add x --parked`): advies voor `v=spf1 -all`,
  `p=reject` en een null-MX.

**Verrijking** (job `enrich`, elk kwartier):
- **Reverse DNS**, forward-confirmed. Een PTR telt alleen als de naam terug resolvet naar
  hetzelfde IP; zo kan een spoofer zich niet "Flowmailer" noemen.
- **ASN, provider en land** uit **DB-IP Lite**. Die database downloadt de worker zelf en
  houdt hij maandelijks actueel. De licentie is CC BY 4.0, dus de UI vermeldt "IP data by
  DB-IP". Liever MaxMind GeoLite2? Zet dan `DMARC_GEOIP_ASN_PATH` en
  `DMARC_GEOIP_COUNTRY_PATH` op die `.mmdb`-bestanden.
- **Herkenning van bekende verzenders** via `backend/dmarc/senders.yaml`: Microsoft 365,
  Google Workspace, Flowmailer, Mailchimp/Mandrill, SendGrid, Mailgun, Amazon SES,
  Postmark, Brevo, HubSpot, Salesforce MC, Zendesk en Mimecast. De herkenning gaat op
  PTR, DKIM-domein, bounce-domein en (alleen waar het eenduidig is) ASN.
- **Eigen verzenders toevoegen:** maak een eigen YAML-bestand en wijs het aan met
  `DMARC_SENDERS_CATALOG_PATH`. Draai daarna `dmarc enrich --reassign`.
- **Elke record krijgt een bron:** `sender:<naam>`, `asn:<nummer>` of `ip:<adres>`.
- **Dagtotalen per domein en bron** (`daily_stat`) voor de trendgrafieken. Die blijven ook
  na de purge van de details (2 jaar) bewaard.

**Analyse** (het dashboard en de pagina Recommendations; ook via `dmarc analyze example.com`):
- **Overzicht per bron:** volume, % DMARC-pass, SPF- en DKIM-pass, alignment, gebruikte
  bounce- en DKIM-domeinen en selectors.
- **Aanbevelingen in gewone taal.** Voorbeelden:
  - *"Flowmailer sends ~1,200 mails/week on behalf of example.com; 100% fails DMARC —
    DKIM is signed with flowmailer.net instead of your own domain … → Set up DKIM with your
    own domain: …"*
  - *"Add include:spf.protection.outlook.com to the SPF record"*, met een waarschuwing als
    je al dicht bij de 10 lookups zit.
  - *"There are 2 DMARC records … Remove all but one"*
  - onbekende bronnen met veel falende mail, die je zelf als legitiem, onbekend of misbruik
    markeert.
- **"Klaar voor de volgende stap"-indicator** (`ready`, `almost` of `not_ready`). Dat is
  gebaseerd op zes criteria:
  - geldige DMARC;
  - `rua` aanwezig;
  - geldige SPF;
  - minimaal 14 dagen data;
  - ≥ 98% pass voor legitieme mail;
  - geen legitieme verzender met significante fouten.

  Voor de stap naar `p=reject` gelden twee extra criteria (RFC 9989, §7.4):
  - ≥ 98% van de legitieme mail is DKIM-ondertekend met je eigen domein, want `p=reject` mag
    niet alleen op SPF leunen;
  - `p=quarantine` is volgens de rapporten minstens 30 dagen toegepast
    (`DMARC_REJECT_READY_QUARANTINE_DAYS`).

  De indicator geeft ook de volgende stap als concrete DNS-waarde:
  `p=none` → `p=quarantine; t=y` (testmodus, ongeveer twee weken) → `p=quarantine`
  (minstens 30 dagen) → `p=reject`. Bij `p=reject` staat de waarschuwing uit RFC 9989:
  posten mensen met een adres in dit domein op mailinglijsten, houd dan `p=quarantine`.
- **Wat telt als legitiem:** bronnen die je als legitiem hebt gemarkeerd, plus
  ongemarkeerde bronnen die herkend zijn of die meestal slagen. Bronnen die je als misbruik
  markeert tellen niet mee, en doorgestuurde of mailinglijst-mail ook niet.

Een bron markeer je op de pagina Sending sources, of met de CLI:

```bash
docker compose run --rm cli classify example.com sender:flowmailer legit --note "Facturen"
```

**Netwerk vanaf de Docker-host:** DNS naar de resolver (standaard de resolver van de host,
of `DMARC_DNS_NAMESERVERS`) en HTTPS naar `download.db-ip.com`.

## Instellingen die je tijdens bedrijf kunt wijzigen

Het mailboxadres, de mappen, het interval, de batchgrootte, aan/uit, de meldingen en de
updatecontrole staan in de database. Je wijzigt ze onder **Settings** in de UI, of met de CLI:

```bash
docker compose run --rm cli settings
```

```bash
docker compose run --rm cli settings set mailbox.poll_minutes 30
```

```bash
docker compose run --rm cli settings reset mailbox.poll_minutes
```

Een waarde in de database gaat vóór de `DMARC_*`-variabele uit `.env`. Secrets zoals het
Graph client secret staan versleuteld in de database (met `DMARC_SECRET_KEY`), of in de
environment; nooit als leesbare tekst.

> **Let op:** wijzig je het mailboxadres, pas dan eerst de Exchange-scope aan
> (zie [docs/app-registratie.md §1.4](docs/app-registratie.md)).

## Verwerking van rapporten

- Uitpakken van `.xml`, `.xml.gz`, `.zip` (ook meerdere bestanden, en een `.gz` in een zip)
  en XML inline in de mailbody. De herkenning gaat op inhoud, niet op bestandsnaam of
  content-type.
- Een RUA-parser voor RFC 9990 en het oudere RFC 7489-formaat (namespace, `np`, `testing`,
  `generator`) en voor afwijkingen per rapporteur: verkeerde encoding-declaratie, spaties,
  hoofdletters, ISO-datums, IPv4-mapped IPv6, ontbrekende `header_from` en een extra
  wrapper-element.
- **Eigen berekening van SPF- en DKIM-alignment** (relaxed/strict, op basis van de
  meegeleverde Public Suffix List). Een SPF-pass op HELO-scope telt niet mee.
- Een RUF-parser voor ARF (RFC 5965/6591), met `message/rfc822`, `text/rfc822-headers` en
  base64-gecodeerde onderdelen.
- **Privacy:** van RUF slaan we standaard alleen de headers op, geen body. De standaard
  bewaartermijn is 30 dagen (zie [Failure reports](#failure-reports-ruf-analyse)).
- **Idempotent:** de sleutel is `org_name + report_id + domain`. Een RUF-rapport wordt
  herkend aan een fingerprint.
- **Robuust:** elk rapport wordt in een eigen savepoint opgeslagen. Elke mail krijgt een
  logregel in `inbound_message` met status `processed`, `duplicate`, `partial` of `failed`
  en de foutmeldingen.
- **Veiligheid:**
  - XML lezen we met `defusedxml`, dus XXE en entity expansion worden geweigerd.
  - Bij het uitpakken gelden limieten voor de grootte per bestand en in totaal, het aantal
    bestanden, de compressieverhouding en de nesting. Daarmee worden zip- en gzip-bombs
    afgewezen.
  - Er wordt niets naar schijf geschreven en niets uitgevoerd.

## Lokaal testen

### Met Docker

```bash
cp .env.example .env        # zet POSTGRES_PASSWORD
docker compose up -d db
docker compose run --rm cli migrate
docker compose run --rm --entrypoint pytest cli -q   # incl. tests tegen een nagebootste Graph
```

De `cli`-container gebruikt een apart testimage (`dmarc-app:test`) met pytest en de tests;
het productie-image bevat die niet. Tests die de volledige repository nodig hebben
(`scripts/`, `docker/`, `CHANGELOG.md`) worden in de container overgeslagen. Ze draaien wel
in CI en lokaal zonder Docker.

Eigen rapporten importeren: zet `.eml`-, `.xml`-, `.gz`- of `.zip`-bestanden in `./import`
en voer uit:

```bash
docker compose run --rm cli import /import
docker compose run --rm cli parse /import/bestand.eml   # alleen tonen, niets opslaan
```

Een `.eml` exporteer je uit Outlook door de mail naar een map te slepen, of via
"Opslaan als".

### Zonder Docker (Python 3.12+)

```bash
python -m venv .venv
.venv/bin/pip install uv
.venv/bin/uv export --project backend --frozen --extra dev --no-emit-project -o /tmp/requirements-dev.lock
.venv/bin/pip install --require-hashes --no-deps -r /tmp/requirements-dev.lock
.venv/bin/pip install --no-deps -e backend
cd backend
../.venv/bin/ruff check .                    # lint
../.venv/bin/pytest -q                       # parsertests; databasetests worden overgeslagen
# Draai PostgreSQL met de host-poort open (alleen voor ontwikkeling, niet op de productie-VM):
#   docker compose -f docker-compose.yml -f docker-compose.dbport.yml up -d db
DMARC_TEST_DATABASE_URL=postgresql+psycopg://dmarc:PASS@localhost:5432/dmarc_test ../.venv/bin/pytest -q
```

**Let op:** de testsuite wist het schema van `DMARC_TEST_DATABASE_URL`. Gebruik daarvoor
nooit de productiedatabase.

### CLI

| Commando | Doel |
|---|---|
| `dmarc parse <bestanden/mappen>` | Parsen en als JSON tonen, zonder database |
| `dmarc import <bestanden/mappen>` | Importeren in de database |
| `dmarc migrate` | Databasemigraties uitvoeren (Alembic) |
| `dmarc domain add example.com [--parked]` | Domein toevoegen dat bewaakt wordt |
| `dmarc purge` | RUF en oude RUA verwijderen volgens de bewaartermijn |
| `dmarc ruf-purge-bodies [--yes]` | De bewaarde body van alle RUF-rapporten verwijderen; headers blijven |
| `dmarc settings [set\|reset] [key] [value]` | Instellingen tonen of wijzigen (mailbox, mappen, interval) |
| `dmarc graph-check [--other-mailbox x]` | Mailboxkoppeling en mailboxrechten stap voor stap controleren (elke authenticatiemethode) |
| `dmarc identity-check [--other-mailbox x]` | De managed identities testen: IMDS of Container Apps, database, mailbox, beperking, portal-identity en federated credential; toont nooit tokens |
| `dmarc fetch` | Eén keer direct mail ophalen, buiten de worker om |
| `dmarc queue fetch\|enrich\|dnscheck\|geoip\|purge\|alerts` | De draaiende worker vragen om een job direct uit te voeren |
| `dmarc worker` | De worker starten (doet de `worker`-container) |
| `dmarc worker-health` | Healthcheck: exit 0 als de worker recent actief was (zie docs/bewaking.md) |
| `dmarc worker --health-port 8081` | De worker, met een HTTP-healthcheck op `/healthz` (voor Container Apps) |
| `dmarc migrate --create-database` | Eerst de database aanmaken als die nog niet bestaat (Azure: de identity wordt eigenaar) |
| `dmarc dns-check [--domain x --selector s]` | DNS-controle van alle domeinen, of ad hoc van één domein |
| `dmarc enrich [--reassign]` | PTR/ASN ophalen, bronnen toekennen, dagtotalen herberekenen |
| `dmarc geoip-update` | DB-IP Lite direct downloaden |
| `dmarc analyze <domein> [--days n] [--json]` | Bronnen, aanbevelingen en p=reject-indicator |
| `dmarc classify <domein> <bron> legit\|unknown\|abuse` | Een bron markeren |
| `dmarc user list\|add\|password\|disable\|enable [naam] [--role]` | Lokale noodaccounts beheren |
| `dmarc api [--port 8080]` | De webinterface/API starten (doet de `api`-container) |
| `dmarc graph-secret status\|set\|delete` | Graph client secret beheren; bij `set` wordt de waarde van stdin gelezen |

## Configuratie

Alle instellingen gaan via environment variables met de prefix `DMARC_`, zie `.env.example`.
Secrets staan nooit in de code.

## Datamodel

- **`inbound_message`**: elke verwerkte mail of elk verwerkt bestand, met status en fouten.
- **`aggregate_report`**: metadata en de gepubliceerde policy. De ruwe XML staat
  gzip-gecomprimeerd in de database, zodat we opnieuw kunnen parsen. Er geldt een
  unieke sleutel op `org_name + report_id + domain`.
- **`aggregate_record`**: bron-IP, aantal, disposition, `header_from`, `envelope_from` en
  `envelope_to`, plus de alignment- en pass-velden.
- **`auth_result`**: per SPF- of DKIM-uitslag het domein, de selector of scope, het resultaat
  en of de uitslag aligned is.
- **`forensic_report`**: de ARF-velden en headers. De body staat er alleen in als die
  instelling aan staat. Elk rapport heeft een `expires_at` voor het opschonen.
- **`domain`**: de eigen domeinen die bewaakt worden.
- **`app_setting`**: instellingen die je tijdens bedrijf kunt wijzigen, met wie ze wanneer
  heeft gewijzigd.
- **`job_run`**: de geschiedenis van de worker-jobs en de wachtrij voor "nu uitvoeren".
- **`inbound_message.moved_to` / `move_error`**: naar welke map de mail is verplaatst, of
  waarom dat niet lukte.
- **`aggregate_record.source_key`**: de toegekende bron: `sender:<x>`, `asn:<n>` of `ip:<a>`.
- **`ip_info`**: PTR (met een vlag of hij forward-confirmed is), ASN, provider, land en de
  herkende verzender.
- **`dns_check`**: de geschiedenis van de DNS-controles, met het volledige resultaat
  (inclusief de SPF-boom) en de bevindingen.
- **`daily_stat`**: dagtotalen per domein en bron.
- **`source_classification`**: legitiem, onbekend of misbruik per domein en bron.
- **`app_user`**: Entra ID-gebruikers (aangemaakt bij de eerste login) en lokale
  noodaccounts, met per Entra-gebruiker de laatste bevestiging en de laatste app-rollen.
- **`audit_log`**: wie wat wanneer deed: logins, mislukte logins, classificaties,
  instellingen, exports en het inzien van RUF.
- **`alert_state`**: welke problemen al gemeld zijn en of ze opgelost zijn.
- **`alert_event`**: de meldingen en hun verzendstatus.
- **`user_session`**: server-side sessies, met het versleutelde refresh token voor de
  herbevestiging.
- **`secret_setting`**: versleutelde, write-only secrets, zoals het Graph client secret.

## Testfixtures

`backend/tests/fixtures/src/*.xml` zijn geanonimiseerde rapporten in de vorm van Google,
Microsoft, Yahoo, Mail.ru, DMARCbis en een "quirky" rapporteur. Ze gebruiken
voorbeelddomeinen en documentatie-IP's. Uit deze bronnen genereert
`build_fixtures.py` de `.eml`-, `.gz`- en `.zip`-varianten, de kapotte varianten en de
RUF-fixtures:

```bash
cd backend && python tests/fixtures/build_fixtures.py
```

Zip- en gzip-bombs worden in de tests zelf gegenereerd.

## Updaten

- **Melding:** het portaal kijkt één keer per dag of er een nieuwe release is, en toont die
  onder **Settings → About** en in de zijbalk (alleen voor beheerders). Optioneel staat de
  melding ook in de dagelijkse samenvatting.
- **Installeren:** gebeurt op de server, met `sudo signet update`:
  - toont eerst de release-tekst en vraagt om bevestiging;
  - maakt een gecontroleerde back-up;
  - draait automatisch terug als de nieuwe versie niet goed start.
- **Meer:** [docs/updaten.md](docs/updaten.md). Zelf een release maken:
  [docs/releases.md](docs/releases.md).

## Backup

- **Wat:** de `backup`-container maakt dagelijks na `BACKUP_HOUR_UTC` (standaard 02:00 UTC)
  een `pg_dump` in custom-formaat.
- **Waar:** de dumps staan in `BACKUP_DIR` (standaard `./backups`) en worden
  `BACKUP_KEEP_DAYS` dagen bewaard (standaard 14).
- **Buiten de host:** neem die map mee in de Azure-backup, of mount er een Azure Files-share
  op.

Direct een back-up maken. Het script controleert de dump en geeft een foutcode als het misgaat:

```bash
docker compose run --rm backup now
```

Een dump controleren:

```bash
docker compose run --rm backup verify dmarc-YYYYMMDDTHHMMSSZ.dump
```

Terugzetten, met api en worker gestopt. Dit vervangt de hele database door de dump:

```bash
docker compose stop api worker
```

```bash
docker compose run --rm backup restore dmarc-YYYYMMDDTHHMMSSZ.dump
```

```bash
docker compose up -d
```

`sudo signet update` maakt vóór elke update zelf een gecontroleerde back-up
(`dmarc-…-pre-X.Y.Z.dump`) en zet die terug als de update mislukt.

Bewaar daarnaast `.env` en `secrets/` op een veilige plek, bijvoorbeeld in Azure Key Vault.
Die zitten niet in de databasedump.
