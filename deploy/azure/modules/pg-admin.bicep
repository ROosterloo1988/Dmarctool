// The database identity as Entra administrator of the (dedicated) PostgreSQL server, so it can create
// the database itself and own it. A module because the name must be the identity's object ID.
param serverName string
param principalId string
param principalName string
param tenantId string

resource pg 'Microsoft.DBforPostgreSQL/flexibleServers@2024-08-01' existing = {
  name: serverName
}

resource admin 'Microsoft.DBforPostgreSQL/flexibleServers/administrators@2024-08-01' = {
  parent: pg
  name: principalId
  properties: {
    principalType: 'ServicePrincipal'
    principalName: principalName
    tenantId: tenantId
  }
}
