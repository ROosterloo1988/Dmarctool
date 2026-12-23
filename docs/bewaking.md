# Bewaking: merken dat Signet zelf stilstaat

Signet meldt problemen met je DMARC-configuratie. Maar wie meldt het als Signet zelf niets meer
doet? Daarvoor zijn er drie lagen:

| Laag | Wat het ziet | Waar je het ziet |
|---|---|---|
| **Meldingen** (job `alerts`) | Een job faalt *N* keer achter elkaar; een domein krijgt *N* dagen geen rapporten | Mail en webhook (Settings → Notifications) |
| **Healthcheck van de worker** | De worker-loop draait niet meer of hangt | `docker compose ps`, de pagina Mail processing |
| **`/healthz?deep=1`** van buitenaf | Worker staat stil, of mail ophalen/DNS-check faalt steeds | Azure Monitor (zelf in te stellen, zie hieronder) |

De meldingen draaien in de worker. Staat de worker helemaal stil, dan komt er dus ook geen
melding. Alleen de derde laag vangt dat op, en die moet je zelf in Azure instellen.

## 1. Hartslag van de worker

Na elke ronde (standaard elke 30 seconden) schrijft de worker:
- een bestand in de container (`/tmp/signet-worker-heartbeat`). De healthcheck in
  `docker-compose.yml` (`dmarc worker-health`) controleert dat. Is het bestand ouder dan
  `DMARC_WORKER_STALE_MINUTES` (30), dan wordt de container *unhealthy*;
- een regel in de database (`worker_heartbeat`). De pagina Mail processing toont "Worker last
  seen" en een rode melding als hij te oud is.

Op de server:

```bash
docker compose ps worker
```

```bash
docker compose logs --tail 100 worker
```

Docker herstart een *unhealthy* container niet vanzelf. Een gecrashte container wordt wel
herstart (`restart: unless-stopped`).

## 2. `/healthz?deep=1`

| Aanroep | Antwoord |
|---|---|
| `GET /healthz` | 200 als de API en de database werken. Dit is de probe van de Application Gateway; **laat die zo** |
| `GET /healthz?deep=1` | 200 als ook de worker in de laatste 30 minuten actief was, en de jobs `fetch`, `dnscheck`, `enrich`, `purge` en `alerts` niet *N* keer achter elkaar faalden. Anders 503 |

Voorbeeld van een 503:

```json
{"status": "degraded", "checks": {"database": "ok", "worker": "stale", "jobs": "ok"}}
```

Er staan bewust geen foutmeldingen in: het endpoint is zonder inloggen bereikbaar.

> **Zet `?deep=1` niet in de bestaande health probe van de Application Gateway.** Valt de
> worker uit, dan markeert de gateway de backend als ongezond en is het portaal onbereikbaar,
> terwijl het portaal zelf nog werkt.

## 3. Alarm in Azure Monitor (instructie)

> Ik heb geen toegang tot je tenant. Onderstaande stappen heb ik niet zelf kunnen testen.
> Controleer de namen in de portal; Microsoft wijzigt die geregeld.

Kies de variant die past bij hoe het portaal bereikbaar is.

### Variant A: het portaal is alleen intern bereikbaar (standaard)

De beschikbaarheidstests van Azure Monitor komen van internet en bereiken een privé-frontend
niet. Gebruik daarom de Application Gateway zelf als meetpunt, met een **aparte** probe die
het portaal niet beïnvloedt.

1. **Application Gateway → Health probes → Add**
   - Name: `signet-deep`
   - Protocol: HTTP
   - Host: `dmarc.example.com` (de hostnaam van het portaal)
   - Path: `/healthz?deep=1`
   - Interval 60 s, timeout 30 s, unhealthy threshold 3
   - *Use probe matching conditions*: nee (200–399 is gezond)
2. **Backend settings → Add**: naam `signet-deep-setting`, HTTP, poort `8080`, en koppel de
   probe `signet-deep`. *Override with new host name*: nee.
3. **Listeners → Add**: naam `signet-deep-listener`, op hetzelfde privé-frontend-IP, HTTPS 443,
   *Multi site*, hostnaam bijvoorbeeld `dmarc-health.example.com`, met hetzelfde
   wildcard-certificaat. Deze hostnaam hoeft niemand te gebruiken; je maakt er geen DNS-record
   voor aan.
4. **Rules → Add**: naam `signet-deep-rule`, listener `signet-deep-listener`, backend pool
   dezelfde als het portaal, backend setting `signet-deep-setting`. Geef de regel een
   prioriteit (bijvoorbeeld 200).
5. Controleer na een paar minuten bij **Backend health** dat `signet-deep-setting` *Healthy* is.
6. **Monitoring → Alerts → Create → Alert rule** op de Application Gateway:
   - Signal: **Unhealthy Host Count**
   - Split by dimension **BackendSettingsPool**, en selecteer de waarde die eindigt op
     `~signet-deep-setting`
   - Condition: *Maximum* groter dan `0`, evaluatie elke 5 minuten over 15 minuten
   - Action group: mail, sms of Teams naar de beheerders. Kies een kanaal dat niet van de
     DMARC-mailbox afhangt.
7. Test het alarm: stop de worker even met `docker compose stop worker`. Binnen ongeveer
   30 minuten (`DMARC_WORKER_STALE_MINUTES`) plus de evaluatietijd moet het alarm afgaan.
   Start hem weer met `docker compose start worker`.

### Variant B: het portaal is publiek bereikbaar

1. Maak een **Application Insights**-resource, of gebruik een bestaande.
2. **Availability → Add Standard test**
   - URL: `https://dmarc.example.com/healthz?deep=1`
   - Test frequency 5 minuten, minimaal 3 testlocaties
   - Success criteria: HTTP 200
3. Het alarm wordt automatisch aangemaakt. Koppel er een action group aan, zoals bij variant A
   stap 6.
4. Test het zoals bij variant A stap 7.

## Instellingen

| Instelling | Standaard | Waar |
|---|---|---|
| `notify.job_failures` | 3 | Settings → Notifications |
| `notify.no_reports_days` | 3 | Settings → Notifications |
| `notify.webhook_format` en de URL | uit | Settings → Notifications |
| `DMARC_WORKER_STALE_MINUTES` | 30 | `.env` |
