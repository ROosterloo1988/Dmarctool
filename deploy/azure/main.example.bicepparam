// Copy to main.bicepparam and fill in. Contains no secrets; keep real tenant data out of git.
using 'main.bicep'

param prefix = 'signet'
param imageTag = 'v1.3.0'
param appsSubnetId = '/subscriptions/<subscription-id>/resourceGroups/<rg-network>/providers/Microsoft.Network/virtualNetworks/<vnet>/subnets/snet-signet-apps'
param databaseSubnetId = '/subscriptions/<subscription-id>/resourceGroups/<rg-network>/providers/Microsoft.Network/virtualNetworks/<vnet>/subnets/snet-signet-db'
param keyVaultName = 'kv-signet-<unique>'
param publicUrl = 'https://dmarc.example.com'
param portalAppClientId = '<application-client-id-of-the-portal-app>'
param forwardedAllowIps = '*'
