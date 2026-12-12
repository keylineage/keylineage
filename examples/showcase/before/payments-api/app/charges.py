"""Card charges, through Stripe."""

import os

import stripe

stripe.api_key = os.environ["STRIPE_SECRET_KEY"]


def charge(customer: str, cents: int, currency: str = "usd") -> str:
    intent = stripe.PaymentIntent.create(customer=customer, amount=cents, currency=currency, confirm=True)
    return intent.id
