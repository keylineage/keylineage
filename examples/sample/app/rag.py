"""A small service, for the sample: it reads four keys and sends each one somewhere."""

import os

import requests
from openai import AzureOpenAI
from pinecone import Pinecone

index = Pinecone(api_key=os.environ["PINECONE_API_KEY"])
langsmith_key = os.getenv("LANGSMITH_API_KEY")


def answer(question: str, deployment: str) -> str:
    client = AzureOpenAI(api_key=os.environ.get("AZURE_OPENAI_KEY"), azure_endpoint="https://example-openai.openai.azure.com")
    nist = os.environ.get("NIST_API_KEY", "").strip()
    requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0", headers={"apiKey": nist}, timeout=10)
    requests.post("https://api.smith.langchain.com/runs", headers={"X-API-Key": langsmith_key}, timeout=10)
    return client.chat.completions.create(model=deployment, messages=[{"role": "user", "content": question}]).choices[0].message.content
