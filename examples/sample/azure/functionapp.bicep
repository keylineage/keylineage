param keyVaultName string

resource app 'Microsoft.Web/sites@2023-12-01' = {
  name: 'rag-ingest'
  properties: {
    siteConfig: {
      appSettings: [
        {
          name: 'PINECONE_API_KEY'
          value: '@Microsoft.KeyVault(SecretUri=https://example-kv.vault.azure.net/secrets/pinecone-api-key/)'
        }
        {
          name: 'AZURE_OPENAI_KEY'
          value: '@Microsoft.KeyVault(VaultName=example-kv;SecretName=azure-openai-key)'
        }
        {
          name: 'LANGSMITH_API_KEY'
          value: '@Microsoft.KeyVault(VaultName=${keyVaultName};SecretName=langsmith-api-key)'
        }
      ]
    }
  }
}
