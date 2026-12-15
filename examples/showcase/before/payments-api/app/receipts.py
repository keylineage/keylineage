"""Receipts, sent by email through SendGrid."""

import os

import requests

SENDGRID_API_KEY = os.environ["SENDGRID_API_KEY"]


def send_receipt(to: str, html: str) -> None:
    requests.post(
        "https://api.sendgrid.com/v3/mail/send",
        headers={"Authorization": f"Bearer {SENDGRID_API_KEY}"},
        json={
            "personalizations": [{"to": [{"email": to}]}],
            "from": {"email": "receipts@acme.example"},
            "subject": "Your receipt",
            "content": [{"type": "text/html", "value": html}],
        },
        timeout=10,
    )
