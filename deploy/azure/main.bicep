// Signet in Azure Container Apps: everything except the network, the Key Vault secret, the Entra app
// registration and Exchange (see docs/azure-container-apps.md for the full order of steps).
//
// Creates:
// - three user-assigned identities: mailbox (Graph), portal (federated credential), database;
// - Azure Database for PostgreSQL Flexible Server: private (delegated subnet), Entra authentication
//   only (no password exists), automatic backups; the database identity is its Entra administrator;
// - a Container Apps environment in your VNet with internal ingress (reachable only from the VNet,
//   e.g. from your Application Gateway), plus a private DNS zone for its domain;
// - container apps signet-api and signet-worker, and the job signet-migrate;
// - a Log Analytics workspace for the container logs.
//
// No secret is in this template or its parameters: DMARC_SECRET_KEY comes from your Key Vault.

targetScope = 'resourceGroup'

@description('Short prefix for resource names, e.g. signet.')
@minLength(3)
@maxLength(12)
param prefix string = 'signet'

param location string = resourceGroup().location

@description('Container image without tag. The release workflow publishes ghcr.io/<owner>/signet.')
param imageRepository string = 'ghcr.io/roosterloo1988/signet'

@description('Release tag to run, e.g. v1.3.0.')
param imageTag string

@description('Resource ID of an empty subnet for the Container Apps environment (/27 or larger), delegated to Microsoft.App/environments.')
param appsSubnetId string

@description('Resource ID of an empty subnet for PostgreSQL (/28 or larger), delegated to Microsoft.DBforPostgreSQL/flexibleServers.')
param databaseSubnetId string

@description('Name of an existing Key Vault (RBAC mode) in this resource group with the secret signet-secret-key.')
param keyVaultName string

@description('Public address of the portal, e.g. https://dmarc.example.com (as users open it through the Application Gateway).')
param publicUrl string

@description('Tenant ID (GUID) of your Entra ID tenant.')
param tenantId string = subscription().tenantId

@description('Application (client) ID of the portal app registration.')
param portalAppClientId string

@description('Address range of the Application Gateway subnet: the only proxy whose X-Forwarded-* headers are trusted. Container Apps ingress itself always forwards; "*" trusts every proxy in front of it.')
param forwardedAllowIps string = '*'

@description('PostgreSQL compute size. Burstable B1ms is enough for a few hundred domains.')
param databaseSku string = 'Standard_B1ms'

@allowed(['Burstable', 'GeneralPurpose', 'MemoryOptimized'])
param databaseTier string = 'Burstable'

@minValue(7)
@maxValue(35)
param backupRetentionDays int = 14

@minValue(1)
@maxValue(10)
param apiMaxReplicas int = 2

@description('Allow plain HTTP to signet-api from within the VNet. Only if your Application Gateway cannot use HTTPS to the backend; traffic then stays inside the VNet unencrypted.')
param allowHttpFromVnet bool = false

param tags object = { app: 'signet' }

var vnetId = substring(appsSubnetId, 0, indexOf(appsSubnetId, '/subnets/'))
var image = '${imageRepository}:${imageTag}'
var dbName = 'dmarc'
var keyVaultSecretsUser = '4633458b-17de-408a-b874-0445c86b69e6'

// --- Identities -----------------------------------------------------------------------------------

resource idMailbox 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-${prefix}-mailbox'
  location: location
  tags: tags
}

resource idPortal 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-${prefix}-portal'
  location: location
  tags: tags
}

resource idDatabase 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-${prefix}-db'
  location: location
  tags: tags
}

// --- Key Vault: the database identity may read secrets (DMARC_SECRET_KEY) -------------------------

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: keyVaultName
}

resource vaultReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(vault.id, idDatabase.id, keyVaultSecretsUser)
  scope: vault
  properties: {
    principalId: idDatabase.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', keyVaultSecretsUser)
  }
}

// --- PostgreSQL -----------------------------------------------------------------------------------

resource pgDns 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: '${prefix}-db.private.postgres.database.azure.com'
  location: 'global'
  tags: tags
}

resource pgDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = {
  parent: pgDns
  name: 'vnet'
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: { id: vnetId }
  }
}

resource pg 'Microsoft.DBforPostgreSQL/flexibleServers@2024-08-01' = {
  name: '${prefix}-db-${uniqueString(resourceGroup().id)}'
  location: location
  tags: tags
  sku: { name: databaseSku, tier: databaseTier }
  properties: {
    version: '16'
    storage: { storageSizeGB: 32, autoGrow: 'Enabled' }
    backup: { backupRetentionDays: backupRetentionDays, geoRedundantBackup: 'Disabled' }
    network: {
      delegatedSubnetResourceId: databaseSubnetId
      privateDnsZoneArmResourceId: pgDns.id
      publicNetworkAccess: 'Disabled'
    }
    authConfig: {
      activeDirectoryAuth: 'Enabled'
      passwordAuth: 'Disabled'
      tenantId: tenantId
    }
    highAvailability: { mode: 'Disabled' }
  }
  dependsOn: [pgDnsLink]
}

module pgAdmin 'modules/pg-admin.bicep' = {
  name: 'pg-admin'
  params: {
    serverName: pg.name
    principalId: idDatabase.properties.principalId
    principalName: idDatabase.name
    tenantId: tenantId
  }
}

// --- Container Apps environment -------------------------------------------------------------------

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: 'log-${prefix}'
  location: location
  tags: tags
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
  }
}

resource env 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: 'cae-${prefix}'
  location: location
  tags: tags
  properties: {
    vnetConfiguration: {
      infrastructureSubnetId: appsSubnetId
      internal: true
    }
    workloadProfiles: [
      { name: 'Consumption', workloadProfileType: 'Consumption' }
    ]
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logs.properties.customerId
        sharedKey: logs.listKeys().primarySharedKey
      }
    }
  }
}

module envDns 'modules/env-dns.bicep' = {
  name: 'env-dns'
  params: {
    zoneName: env.properties.defaultDomain
    staticIp: env.properties.staticIp
    vnetId: vnetId
    tags: tags
  }
}

// --- Shared container settings --------------------------------------------------------------------

var identities = {
  type: 'UserAssigned'
  userAssignedIdentities: {
    '${idMailbox.id}': {}
    '${idPortal.id}': {}
    '${idDatabase.id}': {}
  }
}

var secrets = [
  {
    name: 'secret-key'
    keyVaultUrl: '${vault.properties.vaultUri}secrets/signet-secret-key'
    identity: idDatabase.id
  }
]

var envVars = [
  { name: 'DMARC_DEPLOYMENT', value: 'containerapps' }
  { name: 'DMARC_DATABASE_AUTH', value: 'managed_identity' }
  { name: 'DMARC_DATABASE_MANAGED_IDENTITY_CLIENT_ID', value: idDatabase.properties.clientId }
  { name: 'DMARC_DATABASE_URL', value: 'postgresql+psycopg://${idDatabase.name}@${pg.properties.fullyQualifiedDomainName}:5432/${dbName}?sslmode=require' }
  { name: 'DMARC_SECRET_KEY', secretRef: 'secret-key' }
  { name: 'DMARC_PUBLIC_URL', value: publicUrl }
  { name: 'DMARC_OIDC_TENANT_ID', value: tenantId }
  { name: 'DMARC_OIDC_CLIENT_ID', value: portalAppClientId }
  { name: 'DMARC_OIDC_AUTH_MODE', value: 'federated_identity' }
  { name: 'DMARC_OIDC_MANAGED_IDENTITY_CLIENT_ID', value: idPortal.properties.clientId }
  { name: 'DMARC_GRAPH_AUTH_MODE', value: 'managed_identity' }
  { name: 'DMARC_GRAPH_MANAGED_IDENTITY_CLIENT_ID', value: idMailbox.properties.clientId }
  { name: 'FORWARDED_ALLOW_IPS', value: forwardedAllowIps }
]

// --- Database migrations: started by deploy/azure/update.sh before every update --------------------

resource migrate 'Microsoft.App/jobs@2024-03-01' = {
  name: '${prefix}-migrate'
  location: location
  tags: tags
  identity: identities
  properties: {
    environmentId: env.id
    workloadProfileName: 'Consumption'
    configuration: {
      triggerType: 'Manual'
      manualTriggerConfig: { parallelism: 1, replicaCompletionCount: 1 }
      replicaTimeout: 900
      replicaRetryLimit: 1
      secrets: secrets
    }
    template: {
      containers: [
        {
          name: 'migrate'
          image: image
          args: ['migrate', '--create-database']
          env: envVars
          resources: { cpu: json('0.5'), memory: '1Gi' }
        }
      ]
    }
  }
  dependsOn: [pgAdmin, vaultReader]
}

// --- Web UI and API -------------------------------------------------------------------------------

resource api 'Microsoft.App/containerApps@2024-03-01' = {
  name: '${prefix}-api'
  location: location
  tags: tags
  identity: identities
  properties: {
    environmentId: env.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      secrets: secrets
      ingress: {
        external: true // within an internal environment: reachable from the VNet only, not from the internet
        targetPort: 8080
        transport: 'http'
        allowInsecure: allowHttpFromVnet
      }
    }
    template: {
      containers: [
        {
          name: 'api'
          image: image
          args: ['api', '--port', '8080']
          env: envVars
          resources: { cpu: json('0.5'), memory: '1Gi' }
          probes: [
            { type: 'Liveness', httpGet: { path: '/healthz', port: 8080 }, periodSeconds: 30, failureThreshold: 3 }
            { type: 'Readiness', httpGet: { path: '/healthz', port: 8080 }, periodSeconds: 10, failureThreshold: 3 }
          ]
        }
      ]
      scale: { minReplicas: 1, maxReplicas: apiMaxReplicas }
    }
  }
  dependsOn: [pgAdmin, vaultReader]
}

// --- Worker: exactly one replica, no ingress -------------------------------------------------------

resource worker 'Microsoft.App/containerApps@2024-03-01' = {
  name: '${prefix}-worker'
  location: location
  tags: tags
  identity: identities
  properties: {
    environmentId: env.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      secrets: secrets
    }
    template: {
      containers: [
        {
          name: 'worker'
          image: image
          args: ['worker', '--health-port', '8081']
          env: envVars
          resources: { cpu: json('0.5'), memory: '1Gi' }
          probes: [
            // The heartbeat file is renewed every round; stale (30 min) = stuck loop: restart.
            { type: 'Startup', httpGet: { path: '/healthz', port: 8081 }, initialDelaySeconds: 30, periodSeconds: 30, failureThreshold: 10 }
            { type: 'Liveness', httpGet: { path: '/healthz', port: 8081 }, periodSeconds: 60, failureThreshold: 3 }
          ]
        }
      ]
      scale: { minReplicas: 1, maxReplicas: 1 }
    }
  }
  dependsOn: [pgAdmin, vaultReader]
}

// --- What the next steps need (no secrets) ---------------------------------------------------------

output apiFqdn string = api.properties.configuration.ingress.fqdn
output environmentStaticIp string = env.properties.staticIp
output databaseServer string = pg.properties.fullyQualifiedDomainName
output mailboxIdentity object = { name: idMailbox.name, clientId: idMailbox.properties.clientId, principalId: idMailbox.properties.principalId }
output portalIdentity object = { name: idPortal.name, clientId: idPortal.properties.clientId, principalId: idPortal.properties.principalId }
output databaseIdentity object = { name: idDatabase.name, clientId: idDatabase.properties.clientId, principalId: idDatabase.properties.principalId }
