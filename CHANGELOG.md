# Changelog

Alle noemenswaardige wijzigingen in Signet. Het formaat volgt
[Keep a Changelog](https://keepachangelog.com/nl/1.1.0/) en de versies volgen
[Semantic Versioning](https://semver.org/lang/nl/): MAJOR bij wijzigingen die handwerk vragen,
MINOR bij nieuwe functies, PATCH bij reparaties.

`signet update` toont het stuk van de nieuwe versie voordat er iets verandert. Schrijf daarom bij
elke versie onder **Actie nodig** wat de beheerder zelf moet doen (nieuwe `.env`-variabelen,
stappen in Entra ID of Exchange), of "Geen".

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
