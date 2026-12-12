"""Receipts, sent by email through Postmark."""

import os

import requests

POSTMARK_SERVER_TOKEN = os.environ["POSTMARK_SERVER_TOKEN"]


def send_receipt(to: str, html: str) -> None:
    requests.post(
        "https://api.postmarkapp.com/email",
        headers={"X-Postmark-Server-Token": POSTMARK_SERVER_TOKEN, "Accept": "application/json"},
        json={"From": "receipts@acme.example", "To": to, "Subject": "Your receipt", "HtmlBody": html},
        timeout=10,
    )
