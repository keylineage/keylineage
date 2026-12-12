# Billing's secrets in AWS Secrets Manager; their values are set out of band.
resource "aws_secretsmanager_secret" "billing_stripe" {
  name = "prod/billing/stripe"
}

resource "aws_secretsmanager_secret" "billing_db" {
  name = "prod/billing/db"
}
