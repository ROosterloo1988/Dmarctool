# Signet installeren in Azure Container Apps

Deze handleiding installeert Signet van een leeg abonnement tot een werkend portaal, zonder VM en
zonder één wachtwoord of secret op een server. Wil je liever één VM met Docker Compose, volg dan
de [installatie in de README](../README.md#installatie).

> **Niet door mij getest.** Ik heb geen toegang tot je tenant. De template bouwt foutloos met de
> Bicep-compiler, en de code is getest met nagebootste Azure-diensten. Maar de echte deployment,
> managed identity in Container Apps, de Entra-login op PostgreSQL, de koppeling met de
> Application Gateway en Exchange heb ik niet kunnen uitvoeren. Controleer elke stap en lees de
> uitvoer. `dmarc identity-check` (stap 9) test de koppelingen stap voor stap.

## Overzicht

```
gebruiker ──HTTPS──> Application Gateway ──HTTPS──> signet-api ─┐
                     (privé frontend-IP)            (Container   ├──> PostgreSQL Flexible Server
                                                     Apps, intern)│    (privé, alleen Entra-login)
                                   signet-worker ───────────────┘
                                   (1 replica, geen ingress) ──> Microsoft Graph (DMARC-mailbox)
```

| Onderdeel | Wat | Hoe het inlogt |
|---|---|---|
| `signet-api` | Webportaal en API, 1–2 replica's | — |
| `signet-worker` | Mail ophalen, DNS-checks, meldingen; precies 1 replica | — |
| `signet-migrate` | Job: databasemigraties, gestart bij elke update | — |
| `id-signet-mailbox` | Managed identity voor de mailbox | Exchange beperkt hem tot de DMARC-mailbox |
| `id-signet-portal` | Managed identity voor SSO | Federated credential op de portal-app |
| `id-signet-db` | Managed identity voor de database | Entra-beheerder van de (eigen) PostgreSQL-server; leest ook het geheim uit Key Vault |
| PostgreSQL | Flexible Server 16, privé in je VNet | Wachtwoordlogin staat **uit** |
| Key Vault | Alleen het geheim `signet-secret-key` | — |

Alles behalve het netwerk, de Key Vault, de app-registratie en Exchange maakt de Bicep-template
in [`deploy/azure`](../deploy/azure) aan.

## 1. Voorbereiding

Je hebt nodig:
- de Azure CLI 2.60 of nieuwer, met de extensie voor Container Apps. Azure Cloud Shell heeft
  beide al;
- op de resourcegroep de rol **Owner**, of **Contributor** plus **User Access Administrator**:
  de template geeft de database-identity leesrecht op de Key Vault;
- in Entra ID de rol *Application Administrator*;
- voor Exchange Online PowerShell de rol *Exchange Administrator*;
- een bestaand VNet met je Application Gateway, of een VNet dat ermee gepeerd is;
- een release van Signet vanaf **1.3.0**.

```bash
az extension add --name containerapp --upgrade
```

```bash
az provider register --namespace Microsoft.App
```

```bash
az provider register --namespace Microsoft.DBforPostgreSQL
```

```bash
az provider register --namespace Microsoft.OperationalInsights
```

Zet de namen die je in de volgende stappen gebruikt. Vul je eigen waarden in:

```bash
RG=rg-signet
LOC=westeurope
NET_RG=rg-network
VNET=vnet-hub
KV=kv-signet-$RANDOM
TENANT_ID=$(az account show --query tenantId -o tsv)
```

```bash
az group create -n "$RG" -l "$LOC"
```

## 2. Het image

De Release-workflow publiceert bij elke tag `ghcr.io/roosterloo1988/signet:vX.Y.Z`. Container
Apps haalt het image zonder inloggegevens op als het package **publiek** is.

1. Ga op GitHub naar het profiel van de eigenaar → **Packages** → **signet** → **Package
   settings**.
2. Kies bij **Danger Zone** de optie **Change visibility** → **Public**.

Het package bevat alleen de code, die al publiek staat. Wil je het privé houden, dan heeft
Container Apps een registry-login nodig. Dat valt buiten deze handleiding.

## 3. Netwerk: twee subnets

Maak in je VNet twee lege subnets aan. Kies adresruimtes die nog vrij zijn.

```bash
az network vnet subnet create -g "$NET_RG" --vnet-name "$VNET" -n snet-signet-apps \
  --address-prefixes 10.20.4.0/27 --delegations Microsoft.App/environments
```

```bash
az network vnet subnet create -g "$NET_RG" --vnet-name "$VNET" -n snet-signet-db \
  --address-prefixes 10.20.4.32/28 --delegations Microsoft.DBforPostgreSQL/flexibleServers
```

```bash
APPS_SUBNET_ID=$(az network vnet subnet show -g "$NET_RG" --vnet-name "$VNET" -n snet-signet-apps --query id -o tsv)
DB_SUBNET_ID=$(az network vnet subnet show -g "$NET_RG" --vnet-name "$VNET" -n snet-signet-db --query id -o tsv)
```

**Uitgaand verkeer.** Gaat het verkeer uit je VNet via een firewall, een NAT of een UDR, sta dan
HTTPS (443) toe naar:

| Host | Waarvoor |
|---|---|
| `login.microsoftonline.com` | Tokens en SSO |
| `graph.microsoft.com` | De DMARC-mailbox |
| `ghcr.io`, `pkg-containers.githubusercontent.com` | Het image ophalen |
| `download.db-ip.com` | De GeoIP-database (maandelijks) |
| `api.github.com` | De updatecontrole (optioneel) |
| de host van je webhook | Meldingen via Teams of Slack (optioneel) |

Ook DNS-opvragingen moeten werken; de DNS-checks vragen DMARC-, SPF- en DKIM-records op. Met de
standaard Azure DNS werkt dat vanzelf.

## 4. Key Vault en het geheim

Signet versleutelt opgeslagen secrets en ondertekent sessies met `DMARC_SECRET_KEY`. Die komt in
een Key Vault te staan, en niet in de template.

```bash
az keyvault create -g "$RG" -n "$KV" -l "$LOC" --enable-rbac-authorization true
```

Geef jezelf tijdelijk het recht om secrets te schrijven:

```bash
az role assignment create --role "Key Vault Secrets Officer" \
  --assignee "$(az ad signed-in-user show --query id -o tsv)" \
  --scope "$(az keyvault show -n "$KV" --query id -o tsv)"
```

Maak het geheim aan. De waarde verschijnt nergens op je scherm:

```bash
az keyvault secret set --vault-name "$KV" -n signet-secret-key -o none \
  --value "$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
```

- **Kom je van een VM-installatie?** Gebruik dan dezelfde waarde als `DMARC_SECRET_KEY` in de
  oude `.env`. Anders zijn de opgeslagen secrets onleesbaar (zie stap 13).
- **Raak je het geheim kwijt,** dan moet je de opgeslagen secrets opnieuw invoeren: de
  webhook-URL, het GitHub-token en eventueel het client secret van Graph. Rapporten en
  instellingen blijven bewaard.

## 5. De portal-app in Entra ID

Volg [app-registratie.md §2](app-registratie.md#2-portal-app-voor-sso), stap 1 en 3 tot en met 5:
- de redirect-URI `https://dmarc.example.com/auth/callback`;
- de app-rollen `DMARC.Admin` en `DMARC.Viewer`;
- de API-rechten en *Assignment required*.

Maak **geen** client secret aan; dat regelt het federated credential in stap 7. Ken de rollen toe
aan je groepen ([§2.1](app-registratie.md#21-rechten-via-groepen-en-app-rollen)).

```bash
PORTAL_APP_ID=<Application (client) ID van de portal-app>
```

## 6. Deployen met Bicep

Vanuit een checkout van de repository, op de tag die je installeert:

```bash
git clone https://github.com/ROosterloo1988/Dmarctool.git signet && cd signet
```

```bash
git checkout v1.3.0
```

```bash
cp deploy/azure/main.example.bicepparam deploy/azure/main.bicepparam
```

Vul `deploy/azure/main.bicepparam` in:

| Parameter | Waarde |
|---|---|
| `imageTag` | De release, bijvoorbeeld `v1.3.0` |
| `appsSubnetId`, `databaseSubnetId` | `$APPS_SUBNET_ID` en `$DB_SUBNET_ID` uit stap 3 |
| `keyVaultName` | `$KV` |
| `publicUrl` | `https://dmarc.example.com`: het adres waarop gebruikers het portaal openen |
| `portalAppClientId` | `$PORTAL_APP_ID` |

Zet `main.bicepparam` niet in git; er staan gegevens van je tenant in.

```bash
az deployment group create -g "$RG" -n signet -f deploy/azure/main.bicep -p deploy/azure/main.bicepparam
```

Dit duurt 10 tot 20 minuten; de PostgreSQL-server duurt het langst. Haal daarna de uitvoer op:

```bash
az deployment group show -g "$RG" -n signet --query properties.outputs -o json
```

Je hebt hieruit nodig: `apiFqdn`, `mailboxIdentity` (clientId en principalId) en
`portalIdentity.principalId`. Geen van deze waarden is geheim.

> `signet-api` en `signet-worker` starten nu al, maar de database bestaat nog niet. Ze herstarten
> tot stap 6b klaar is. Dat is normaal.

### 6b. De database aanmaken en migreren

```bash
SIGNET_RG="$RG" deploy/azure/update.sh 1.3.0
```

Het script start de job `signet-migrate`. Die maakt de database `dmarc` aan, met de
database-identity als eigenaar, en voert de migraties uit. Daarna zet het script de worker en de
API op de versie. Binnen een paar minuten zijn beide gezond:

```bash
az containerapp replica list -g "$RG" -n signet-api -o table
```

## 7. Federated credential op de portal-app

```bash
PORTAL_PRINCIPAL_ID=$(az identity show -g "$RG" -n id-signet-portal --query principalId -o tsv)
cat > fic.json <<EOF
{
  "name": "signet-container-apps",
  "issuer": "https://login.microsoftonline.com/${TENANT_ID}/v2.0",
  "subject": "${PORTAL_PRINCIPAL_ID}",
  "audiences": ["api://AzureADTokenExchange"],
  "description": "Managed identity id-signet-portal in Azure Container Apps"
}
EOF
az ad app federated-credential create --id "$PORTAL_APP_ID" --parameters @fic.json
```

Het **subject** is het principal (object) ID van `id-signet-portal`, niet het client ID.

## 8. De mailbox in Exchange Online

Maak eerst een gedeelde mailbox aan, bijvoorbeeld `dmarc@example.com`, als die er nog niet is.
Daarna, in Exchange Online PowerShell:

```powershell
Connect-ExchangeOnline

$MiAppId    = "<mailboxIdentity.clientId uit stap 6>"
$MiObjectId = "<mailboxIdentity.principalId uit stap 6>"
$Mailbox    = "dmarc@example.com"

New-ServicePrincipal -AppId $MiAppId -ObjectId $MiObjectId -DisplayName "id-signet-mailbox"
New-ManagementScope -Name "DMARC mailbox" -RecipientRestrictionFilter "PrimarySmtpAddress -eq '$Mailbox'"
New-ManagementRoleAssignment -App $MiAppId -Role "Application Mail.ReadWrite" -CustomResourceScope "DMARC mailbox"
New-ManagementRoleAssignment -App $MiAppId -Role "Application Mail.Send"      -CustomResourceScope "DMARC mailbox"

# InScope moet True zijn voor de DMARC-mailbox...
Test-ServicePrincipalAuthorization -Identity $MiAppId -Resource $Mailbox | Format-Table
# ...en False voor een andere mailbox:
Test-ServicePrincipalAuthorization -Identity $MiAppId -Resource "iemand@example.com" | Format-Table
```

Bestaat de scope `DMARC mailbox` al van een eerdere installatie, sla `New-ManagementScope` dan
over. Het kan 30 minuten tot 2 uur duren voordat de rechten actief zijn.

> ⚠️ Ken in Entra ID **geen** tenantbrede `Mail.*`-rechten toe aan de identity. Die gelden voor
> alle mailboxen en gaan vóór de beperking in Exchange.

## 9. De koppelingen testen

```bash
az containerapp exec -g "$RG" -n signet-worker --command "dmarc identity-check --other-mailbox iemand@example.com"
```

Verwachte uitvoer:

```
[ OK ] Platform: Azure Container Apps (app signet-worker): tokens from the identity endpoint
[ OK ] Database identity: client ID …, object ID …; signed in to PostgreSQL with it (…)
[ OK ] Mailbox identity token: client ID …, object ID …, audience https://graph.microsoft.com, …
[ OK ] Mailbox access: 'Inbox' in dmarc@example.com: 0 message(s) waiting
[ OK ] Restriction: no access to iemand@example.com
[ OK ] Portal identity token: client ID …, object ID … (= subject of the federated credential), …
[ OK ] Sign-in metadata: issuer https://login.microsoftonline.com/…/v2.0
[ OK ] Federated credential: the portal app … accepts the managed identity as credential
```

Het mailboxadres zet je pas in stap 11. Tot die tijd meldt de stap *Mailbox access*
`mailbox.address is not set`; dat is normaal.

| Melding | Oorzaak |
|---|---|
| `Managed identity … is not attached here` | Het client ID klopt niet, of de identity hangt niet aan de app. Deploy de template opnieuw |
| `Graph error 403 … New-ServicePrincipal …` | Stap 8 ontbreekt, of de rechten zijn nog niet actief (maximaal 2 uur) |
| `Restriction: the identity can ALSO read …` | Er staan tenantbrede `Mail.*`-rechten op de identity. Verwijder die direct |
| `AADSTS70021` / `700213` | Issuer, subject of audience in stap 7 klopt niet |
| De opdracht start niet: `password authentication failed` of `no pg_hba.conf entry` | De database-identity is geen Entra-beheerder van de server. Controleer in de portal: PostgreSQL-server → **Security → Authentication** |

## 10. De Application Gateway

Het portaal is alleen bereikbaar vanuit je VNet. De gateway is de voordeur, net als bij de
VM-installatie.

| Onderdeel | Instelling |
|---|---|
| Backend pool | FQDN: de `apiFqdn` uit stap 6 (`signet-api.<omgeving>.<regio>.azurecontainerapps.io`) |
| Backend setting | **HTTPS**, poort 443, *Use well known CA certificate*: ja, **Override with new host name: ja → Pick host name from backend target** |
| Health probe | HTTPS, *Pick host name from backend settings*, pad `/healthz`, verwacht 200–399 |
| Listener | Je bestaande HTTPS-listener voor `dmarc.example.com`, met het wildcard-certificaat |
| Rule | Listener → de nieuwe backend pool en backend setting |

- **Host-header.** Container Apps routeert op de hostnaam. Daarom vervangt de gateway de Host
  door de FQDN van de app. Signet bouwt zijn adressen op uit `DMARC_PUBLIC_URL`, dus dat is geen
  probleem.
- **DNS.** De template maakt een privé-DNS-zone voor de omgeving aan en koppelt die aan het
  VNet van de apps. Staat de gateway in een ander, gepeerd VNet, koppel de zone dan ook daaraan:
  privé-DNS-zone met de naam van de omgeving → **Virtual network links → Add**.
- **Werkt HTTPS naar de backend niet?** Bijvoorbeeld omdat de gateway het certificaat van
  Container Apps niet vertrouwt: zet dan `allowHttpFromVnet = true` in `main.bicepparam` en deploy
  opnieuw. Kies in de backend setting HTTP, poort 80. Het verkeer blijft dan binnen het VNet,
  maar is daar niet versleuteld.
- **Bewaking.** Een aparte probe op `/healthz?deep=1` beschrijft [bewaking.md](bewaking.md),
  variant A. Gebruik als backend dezelfde FQDN.

## 11. Eerste login en instellingen

1. Open `https://dmarc.example.com` en kies **Sign in with Microsoft**.
2. Onder **Settings**:
   - voeg je domeinen toe;
   - zet onder **Mailbox** het adres van de DMARC-mailbox;
   - laat onder **Microsoft 365 connection** de methode op *managed identity* staan (komt uit de
     template), en kies **Test connection**;
   - vul onder **Notifications** de ontvangers in en kies **Send test mail**. Stel eventueel een
     webhook in.
3. Kies onder **Mail processing → Fetch mail** de knop **Run now**.

**Noodaccount (aanbevolen).** Hiermee kom je ook binnen als Entra ID niet werkt. Het staat
standaard uit.

```bash
az containerapp exec -g "$RG" -n signet-api --command "dmarc user add noodbeheer --role admin"
```

Zet het alleen aan als het nodig is, en daarna weer uit:

```bash
az containerapp update -g "$RG" -n signet-api --set-env-vars DMARC_LOCAL_LOGIN_ENABLED=true
```

## 12. DNS: rapporten naar de mailbox

Zet per domein een DMARC-record, beginnend met `p=none`:

```
_dmarc.example.com.  TXT  "v=DMARC1; p=none; rua=mailto:dmarc@example.com"
```

Staat de mailbox in een ander domein dan het domein dat je bewaakt, dan moet dat andere domein
de rapporten toestaan (RFC 9990, §4). De DNS-pagina in Signet controleert dit en geeft het
record dat je nodig hebt.

## 13. Overstappen vanaf de VM-installatie

Zo neem je je bestaande gegevens mee. Ook dit heb ik niet zelf kunnen testen.

1. **Zelfde geheim.** Zet in stap 4 de waarde van `DMARC_SECRET_KEY` uit de oude `.env` in de
   Key Vault.
2. **Deploy, maar migreer nog niet:** stap 6 zonder 6b. Stop de oude worker op de VM:
   `docker compose stop worker`.
3. **Dump** op de VM:

   ```bash
   docker compose exec -T db pg_dump -U dmarc -d dmarc -Fc --no-owner > signet.dump
   ```

4. **Maak jezelf tijdelijk Entra-beheerder** van de nieuwe server:

   ```bash
   PG=$(az postgres flexible-server list -g "$RG" --query "[0].name" -o tsv)
   ```

   ```bash
   az postgres flexible-server ad-admin create -g "$RG" -s "$PG" \
     -u "$(az ad signed-in-user show --query userPrincipalName -o tsv)" \
     -i "$(az ad signed-in-user show --query id -o tsv)" -t User
   ```

5. **Zet de dump terug** vanaf een machine in het VNet, bijvoorbeeld de VM met `psql`/`pg_restore`
   16. Doe het als de database-identity (`--role`), zodat die eigenaar wordt van alle tabellen:

   ```bash
   export PGPASSWORD=$(az account get-access-token --resource-type oss-rdbms --query accessToken -o tsv)
   HOST=$(az postgres flexible-server show -g "$RG" -n "$PG" --query fullyQualifiedDomainName -o tsv)
   ME=$(az ad signed-in-user show --query userPrincipalName -o tsv)
   ```

   ```bash
   psql "host=$HOST dbname=postgres user=$ME sslmode=require" -c 'CREATE DATABASE dmarc' \
     -c 'GRANT "id-signet-db" TO CURRENT_USER' -c 'ALTER DATABASE dmarc OWNER TO "id-signet-db"'
   ```

   ```bash
   pg_restore -h "$HOST" -U "$ME" -d dmarc --no-owner --role=id-signet-db signet.dump
   ```

6. **Verwijder jezelf weer als beheerder:**

   ```bash
   az postgres flexible-server ad-admin delete -g "$RG" -s "$PG" -i "$(az ad signed-in-user show --query id -o tsv)" --yes
   ```

7. Ga verder met stap 6b. Dat voert alleen migraties uit die nog ontbreken. Daarna volgen de
   stappen 7 tot en met 11.
8. Zet de Application Gateway om naar de nieuwe backend (stap 10). Laat de VM een paar dagen
   staan voordat je hem opruimt.

De mailbox-identity en de portal-identity zijn **nieuwe** identities. Doe stap 7 en 8 dus ook
bij een overstap. De oude kun je daarna verwijderen, zoals in
[managed-identity.md](managed-identity.md), stap 5.

## 14. Updaten

Settings → About meldt een nieuwe versie en toont het commando. Lees eerst de release notes,
vooral **Actie nodig**. Daarna, in Cloud Shell, vanuit een checkout van de nieuwe tag:

```bash
SIGNET_RG="$RG" deploy/azure/update.sh 1.3.1
```

Het script voert eerst de migraties uit. Mislukt dat, dan blijven de worker en de API op de oude
versie. Daarna zet het de worker en de API om. Container Apps start een nieuwe revisie pas als die
gezond is.

Wijzigt een release de template zelf (dat staat dan bij *Actie nodig*), deploy hem dan opnieuw
met het nieuwe `imageTag`, en draai daarna `update.sh`.

### Terugdraaien

- **Zonder databasemigratie ertussen:** `update.sh` met de vorige versie.
- **Met een databasemigratie ertussen:** het oude image begrijpt de nieuwe database niet. Zet de
  database terug naar een moment vóór de update (hieronder) en draai daarna `update.sh` met de
  oude versie.

## 15. Backups en terugzetten

Azure maakt automatisch backups van de PostgreSQL-server, standaard 14 dagen
(`backupRetentionDays`). Je kunt terug naar elk moment in die periode. Een restore maakt een
**nieuwe** server aan:

```bash
az postgres flexible-server restore -g "$RG" --source-server "$PG" -n "${PG}-restore" \
  --restore-time "2027-01-15T08:00:00Z"
```

Controleer daarna in de portal of `id-signet-db` Entra-beheerder is van de nieuwe server
(**Security → Authentication**); voeg hem anders toe. Zet dan de nieuwe servernaam in
`DMARC_DATABASE_URL` van `signet-api`, `signet-worker` en de job `signet-migrate`:

```bash
NEW="postgresql+psycopg://id-signet-db@${PG}-restore.postgres.database.azure.com:5432/dmarc?sslmode=require"
```

```bash
for app in signet-api signet-worker; do az containerapp update -g "$RG" -n "$app" --set-env-vars DMARC_DATABASE_URL="$NEW" -o none; done
```

```bash
az containerapp job update -g "$RG" -n signet-migrate --set-env-vars DMARC_DATABASE_URL="$NEW" -o none
```

Een volgende deployment van de template wijst weer naar de oorspronkelijke server. Pas daarom
daarna de template aan, of zet de restore terug onder de oude naam.

Het geheim in de Key Vault hoort bij de database. Bewaar het zolang je backups bewaart. Zet op de
Key Vault *soft delete* en *purge protection* aan.

## 16. Logs en bewaking

- **Logs:** Log Analytics-workspace `log-signet` → **Logs**:

  ```
  ContainerAppConsoleLogs_CL
  | where ContainerAppName_s in ("signet-worker", "signet-api")
  | project TimeGenerated, ContainerAppName_s, Log_s
  | order by TimeGenerated desc
  ```

- **Worker:** heeft een liveness-probe op zijn hartslag (poort 8081). Hangt de worker langer dan
  `DMARC_WORKER_STALE_MINUTES` (30), dan herstart Container Apps hem.
- **Meldingen:** Signet meldt mislukte jobs en domeinen zonder rapporten per mail en webhook
  ([bewaking.md](bewaking.md)). Een alarm in Azure Monitor op `/healthz?deep=1` vangt op dat
  Signet helemaal stilstaat.
- **CLI-commando's** draai je met `az containerapp exec`, bijvoorbeeld:

  ```bash
  az containerapp exec -g "$RG" -n signet-worker --command "dmarc dns-check --json"
  ```

## Instellingen in de template

De template zet deze variabelen; wijzig ze in `main.bicep` of met
`az containerapp update --set-env-vars`.

| Variabele | Waarde |
|---|---|
| `DMARC_DEPLOYMENT` | `containerapps`: Settings → About toont `update.sh` als updatecommando |
| `DMARC_DATABASE_AUTH` | `managed_identity`: wachtwoord = Entra-token, per nieuwe verbinding |
| `DMARC_DATABASE_MANAGED_IDENTITY_CLIENT_ID` | Client ID van `id-signet-db` |
| `DMARC_DATABASE_URL` | `postgresql+psycopg://id-signet-db@<server>:5432/dmarc?sslmode=require`, zonder wachtwoord |
| `DMARC_SECRET_KEY` | Uit de Key Vault (`signet-secret-key`) |
| `DMARC_OIDC_AUTH_MODE` | `federated_identity` |
| `DMARC_GRAPH_AUTH_MODE` | `managed_identity` |
| `FORWARDED_ALLOW_IPS` | `*`: alleen het VNet kan de omgeving bereiken, en alle verkeer gaat via de ingress van Container Apps |

**GeoIP.** De GeoIP-database staat in de container zelf, niet op een gedeelde schijf. Na een
herstart haalt de worker hem binnen het uur opnieuw op. Tot dan ontbreken land en ASN alleen
bij nieuwe IP-adressen.
