# The reporting job's identity in Entra ID, and its client secret, kept in the production Key Vault.
resource "azuread_application" "reporting" {
  display_name = "acme-reporting"

  required_resource_access {
    resource_app_id = "00000003-0000-0000-c000-000000000000" # Microsoft Graph

    resource_access {
      id   = "7ab1d382-f21e-4acd-a863-ba3e13f7da61" # Directory.Read.All
      type = "Role"
    }
  }
}

resource "azuread_service_principal" "reporting" {
  client_id = azuread_application.reporting.client_id
}

resource "azuread_application_password" "reporting" {
  application_id = azuread_application.reporting.id
  display_name   = "terraform"
}

resource "azurerm_key_vault_secret" "reporting_client_secret" {
  name         = "reporting-client-secret"
  value        = azuread_application_password.reporting.value
  key_vault_id = data.azurerm_key_vault.prod.id
}

data "azurerm_key_vault" "prod" {
  name                = "acme-prod-kv"
  resource_group_name = "prod-shared"
}
