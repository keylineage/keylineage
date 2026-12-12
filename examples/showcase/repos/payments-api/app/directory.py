"""Who a customer's account manager is, from the company directory in Microsoft Graph."""

import os

import requests
from azure.identity import ClientSecretCredential

credential = ClientSecretCredential(
    "deadbeef-0000-4000-8000-000000000001",
    "deadbeef-0000-4000-8000-0000000000a1",
    os.environ["AZURE_CLIENT_SECRET"],
)


def manager_of(user_id: str) -> dict:
    token = credential.get_token("https://graph.microsoft.com/.default").token
    reply = requests.get(
        f"https://graph.microsoft.com/v1.0/users/{user_id}/manager",
        headers={"Authorization": f"Bearer {token}"},
        timeout=10,
    )
    reply.raise_for_status()
    return reply.json()
