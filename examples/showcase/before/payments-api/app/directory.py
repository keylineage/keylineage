"""Who a customer's account manager is, from the company directory in Microsoft Graph."""

import os

import requests
from azure.identity import ClientSecretCredential

credential = ClientSecretCredential(
    "4d2e8a51-7c3b-4f09-9b1e-6a5c3e2d1f80",
    "0b7f3c2a-9d14-4e6b-8a51-2c7e9f40d6b3",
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
