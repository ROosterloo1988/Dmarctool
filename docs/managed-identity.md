# Signet: overstappen op managed identities

> Dit document gaat over de **VM-installatie**. Installeer je in Azure Container Apps, volg dan
> [azure-container-apps.md](azure-container-apps.md): daar zijn de identities vanaf het begin
> ingericht.

Na deze overstap staan er geen client secrets en geen certificaten meer op de server. Er zijn
twee koppelingen, elk met een eigen **user-assigned managed identity** die aan de VM hangt.

| Koppeling | Identity (voorbeeldnaam) | Hoe |
|---|---|---|
| Mailbox lezen, verplaatsen en meldingen versturen (Graph, app-only) | `id-dmarc-mailbox` | De worker vraagt rechtstreeks een Graph-token op met de identity. Exchange beperkt de toegang tot alleen de DMARC-mailbox. |
| Inloggen op het portaal (SSO) | `id-dmarc-portal` | De portal-app-registratie blijft bestaan, want gebruikers loggen in op een app, niet op een identity. Alleen het client secret verdwijnt: daarvoor in de plaats komt een **federated identity credential** met de identity. |

> ⚠️ **Ken in Entra ID géén tenantbrede `Mail.*`-rechten toe**, niet aan de identity en niet
> aan een app-registratie. Doe dus geen "API permissions → Microsoft Graph →
> Application → Mail.ReadWrite", en ook geen `az rest … appRoleAssignments` voor Graph. Zulke
> rechten gelden voor *alle* mailboxen in de tenant en gaan vóór de beperking in Exchange. De
> toegang loopt alleen via Exchange RBAC for Applications (stap 2).

Lees eerst alles door. Tot en met stap 4 blijven de oude secrets en het certificaat werken,
zodat je steeds terug kunt.

Wat ik **niet zelf heb kunnen testen** (ik heb geen toegang tot jouw tenant): de echte
IMDS-aanroep vanuit de containers, de Exchange-registratie van een managed identity en het
federated credential. Het commando `dmarc identity-check` (stap 4) controleert dit stap voor
stap op jouw server.

## Voorbereiding

Je hebt nodig:
- de Azure CLI (`az login`), met rechten op de resourcegroep van de VM;
- in Entra ID de rol *Application Administrator* of eigenaar van de portal-app;
- Exchange Online PowerShell met de rol *Exchange Administrator*.

```bash
RG=rg-dmarc          # resourcegroep van de VM
VM=vm-dmarc          # naam van de VM
LOC=westeurope
TENANT_ID=$(az account show --query tenantId -o tsv)
PORTAL_APP_ID=<Application (client) ID van "DMARC-rapportage (portal)">
```

## 1. Identities aanmaken en aan de VM koppelen

```bash
az identity create -g "$RG" -n id-dmarc-mailbox -l "$LOC"
```

```bash
az identity create -g "$RG" -n id-dmarc-portal -l "$LOC"
```

```bash
az vm identity assign -g "$RG" -n "$VM" --identities \
  "$(az identity show -g "$RG" -n id-dmarc-mailbox --query id -o tsv)" \
  "$(az identity show -g "$RG" -n id-dmarc-portal --query id -o tsv)"
```

Noteer van beide identities het **Client ID** en het **Principal (Object) ID**:

```bash
az identity show -g "$RG" -n id-dmarc-mailbox --query "{clientId:clientId, principalId:principalId}" -o table
```

```bash
az identity show -g "$RG" -n id-dmarc-portal --query "{clientId:clientId, principalId:principalId}" -o table
```

Het Client ID van een managed identity is ook de **App ID** van de bijbehorende *Enterprise
application* in Entra ID, en het Principal ID is de **Object ID** daarvan.

## 2. Mailbox-identity registreren in Exchange Online

Dit gebeurt in Exchange Online PowerShell. De scope `DMARC mailbox` bestaat al uit
[app-registratie.md §1.3](app-registratie.md).

```powershell
Connect-ExchangeOnline

$MiAppId    = "<clientId van id-dmarc-mailbox>"      # App ID van de Enterprise application
$MiObjectId = "<principalId van id-dmarc-mailbox>"   # Object ID van de Enterprise application
$Mailbox    = "dmarc@example.com"

New-ServicePrincipal -AppId $MiAppId -ObjectId $MiObjectId -DisplayName "id-dmarc-mailbox"

New-ManagementRoleAssignment -App $MiAppId -Role "Application Mail.ReadWrite" -CustomResourceScope "DMARC mailbox"
New-ManagementRoleAssignment -App $MiAppId -Role "Application Mail.Send"      -CustomResourceScope "DMARC mailbox"

# InScope moet True zijn voor de DMARC-mailbox...
Test-ServicePrincipalAuthorization -Identity $MiAppId -Resource $Mailbox | Format-Table
# ...en False voor een andere mailbox:
Test-ServicePrincipalAuthorization -Identity $MiAppId -Resource "iemand@example.com" | Format-Table
```

Het kan 30 minuten tot 2 uur duren voordat de rechten actief zijn.

## 3. Federated credential op de portal-app

```bash
PORTAL_PRINCIPAL_ID=$(az identity show -g "$RG" -n id-dmarc-portal --query principalId -o tsv)
cat > fic.json <<EOF
{
  "name": "dmarc-portal-vm",
  "issuer": "https://login.microsoftonline.com/${TENANT_ID}/v2.0",
  "subject": "${PORTAL_PRINCIPAL_ID}",
  "audiences": ["api://AzureADTokenExchange"],
  "description": "Managed identity id-dmarc-portal on the DMARC VM"
}
EOF
az ad app federated-credential create --id "$PORTAL_APP_ID" --parameters @fic.json
```

- **subject** is het **Principal (Object) ID** van `id-dmarc-portal`, niet het client ID.
- De app-registratie en de identity moeten in dezelfde tenant staan.
- In de portal kan het ook: **App registrations → DMARC-rapportage (portal) → Certificates &
  secrets → Federated credentials → Add credential**. Kies dan scenario *Other issuer* en vul
  dezelfde issuer, subject (*Value*) en audience in.

## 4. Omschakelen en testen

1. Pas `.env` op de server aan:

   ```
   DMARC_GRAPH_AUTH_MODE=managed_identity
   DMARC_GRAPH_MANAGED_IDENTITY_CLIENT_ID=<clientId van id-dmarc-mailbox>
   DMARC_GRAPH_CERTIFICATE_PATH=

   DMARC_OIDC_AUTH_MODE=federated_identity
   DMARC_OIDC_MANAGED_IDENTITY_CLIENT_ID=<clientId van id-dmarc-portal>
   ```

   De twee Graph-waarden kun je ook in het portaal zetten, onder **Settings → Microsoft 365
   connection**. Waarden in het portaal gaan vóór `.env`.
2. Laat de containers de nieuwe waarden inlezen (`restart` doet dat niet):

   ```bash
   docker compose up -d
   ```

3. Test beide koppelingen. Het commando toont nooit tokens, alleen het app ID, het object ID,
   de audience en de verlooptijd.

   ```bash
   docker compose run --rm cli identity-check --other-mailbox iemand@example.com
   ```

   Verwachte uitvoer:

   ```
   [ OK ] IMDS: reachable (VM vm-dmarc, westeurope)
   [ OK ] Mailbox identity token: client ID …, object ID …, audience https://graph.microsoft.com, valid until …
   [ OK ] Mailbox access: 'Inbox' in dmarc@example.com: 3 message(s) waiting
   [ OK ] Restriction: no access to iemand@example.com
   [ OK ] Portal identity token: client ID …, object ID … (= subject of the federated credential), audience api://AzureADTokenExchange
   [ OK ] Sign-in metadata: issuer https://login.microsoftonline.com/…/v2.0
   [ OK ] Federated credential: the portal app … accepts the managed identity as credential
   ```

4. Controleer het in het portaal:
   - log in (SSO zonder secret);
   - kies onder **Settings → Microsoft 365 connection** de knop **Test connection**;
   - kies onder **Mail processing → Fetch mail** de knop **Run now**;
   - kies onder **Settings → Notifications** de knop **Send test mail**.

Laat dit een paar dagen draaien. Kijk na een uur ook of je nog ingelogd bent: de uurlijkse
herbevestiging uit fase 1 gebruikt nu ook het federated credential.

| Melding | Oorzaak |
|---|---|
| `IMDS … is not reachable` | Geen Azure-VM, een host-firewall blokkeert 169.254.169.254, of een proxy staat ertussen (`NO_PROXY` moet `169.254.169.254` bevatten; compose zet dit al) |
| `Managed identity … is not attached to this VM` | Stap 1 is niet (goed) gedaan, of het client ID klopt niet |
| `Graph error 403 … New-ServicePrincipal …` | Stap 2 ontbreekt, of de rechten zijn nog niet actief (maximaal 2 uur) |
| `Restriction: the identity can ALSO read …` | Er staan tenantbrede `Mail.*`-rechten op de identity. Verwijder die direct |
| `AADSTS70021` / `700213` bij *Federated credential* | Issuer, subject (het principal ID) of audience in stap 3 klopt niet |
| `AADSTS700016` | `DMARC_OIDC_CLIENT_ID` hoort niet bij een app in deze tenant |

## 5. Pas daarna opruimen

Ruim pas op als stap 4 een paar dagen goed werkt.

1. **Client secret van de portal-app:** haal `DMARC_OIDC_CLIENT_SECRET` uit `.env` en
   verwijder het secret bij de app.

   ```bash
   az ad app credential list --id "$PORTAL_APP_ID" -o table
   ```

   ```bash
   az ad app credential delete --id "$PORTAL_APP_ID" --key-id <keyId>
   ```

2. **Opgeslagen Graph-secret en certificaat:**

   ```bash
   docker compose run --rm cli graph-secret delete
   ```

   Verwijder daarna `secrets/graph-cert.pem` en de regels `DMARC_GRAPH_CLIENT_SECRET`,
   `DMARC_GRAPH_TENANT_ID` en `DMARC_GRAPH_CLIENT_ID` uit `.env`.
3. **Oude mailbox-app-registratie:** eerst uit Exchange halen, dan uit Entra ID.

   ```powershell
   $OldAppId = "<Application (client) ID van DMARC-rapportage (mailbox)>"
   Get-ManagementRoleAssignment -RoleAssignee $OldAppId | Remove-ManagementRoleAssignment
   Remove-ServicePrincipal -Identity $OldAppId
   ```

   ```bash
   az ad app delete --id <Application (client) ID van DMARC-rapportage (mailbox)>
   ```

## Terugdraaien

- **Vóór stap 5:**
  1. Zet `DMARC_GRAPH_AUTH_MODE` en `DMARC_OIDC_AUTH_MODE` terug (leeg, of `client_secret`
     of `certificate`).
  2. Zet `DMARC_GRAPH_CERTIFICATE_PATH` terug als je een certificaat gebruikte.
  3. Voer `docker compose up -d` uit.

  Heb je de Graph-modus in het portaal gezet, zet hem daar terug op *Automatic* of op de oude
  methode. De oude credentials werken dan direct weer.
- **Na stap 5:** maak een nieuw client secret aan voor de portal-app, en voor de mailbox een
  nieuwe app-registratie volgens [app-registratie.md](app-registratie.md). Zet die waarden in
  `.env` of in het portaal.
- **De identities zelf** kunnen blijven staan. Wil je ze weg: verwijder het federated
  credential, haal de Exchange-registratie weg (`Remove-ManagementRoleAssignment`,
  `Remove-ServicePrincipal`), koppel ze los van de VM (`az vm identity remove`) en verwijder
  ze (`az identity delete`).

## Risico's en maatregelen

- **Elke container met een route naar buiten kan tokens opvragen voor álle identities op de
  VM.** IMDS controleert niet welk proces vraagt.
  - Daarom staan `db`, `backup` en `migrate` in `docker-compose.yml` alleen op het netwerk
    `internal` (`internal: true`). Dat netwerk heeft geen route naar buiten, dus ook niet naar
    169.254.169.254.
  - `api`, `worker` en `cli` hebben IMDS wel nodig.
  - Een scheiding per identity tussen `api` en `worker` kan IMDS niet afdwingen. De schade is
    beperkt: de portal-identity kan alleen het inloggen van de portal-app bevestigen en heeft
    zelf geen rechten in Graph. De mailbox-identity kan alleen bij de DMARC-mailbox (Exchange).
- **Extra beveiliging op de host (optioneel):** blokkeer IMDS voor alle Docker-netwerken
  behalve dat van `api`, `worker` en `cli`, met een regel in de iptables-keten
  `DOCKER-USER`. Bijvoorbeeld:

  ```bash
  iptables -I DOCKER-USER -d 169.254.169.254 ! -s <subnet van dmarc_default> -j DROP
  ```

  Zoek het subnet op met:

  ```bash
  docker network inspect dmarc_default -f '{{(index .IPAM.Config 0).Subnet}}'
  ```

  Maak de regel blijvend met je gebruikelijke firewalltooling.
- **PostgreSQL vanaf de host:** heb je dat lokaal nodig, gebruik dan
  `docker-compose.dbport.yml`. Dat zet `db` ook op het netwerk met een route naar buiten,
  dus gebruik het niet op de productie-VM.
