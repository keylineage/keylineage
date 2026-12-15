// Checkout: the storefront asks the payments API to charge the card.
const PAYMENTS_API_TOKEN = process.env.PAYMENTS_API_TOKEN;

export async function charge(customer: string, cents: number) {
  const reply = await fetch("https://payments.acme.example/v1/charges", {
    method: "POST",
    headers: { Authorization: `Bearer ${PAYMENTS_API_TOKEN}`, "Content-Type": "application/json" },
    body: JSON.stringify({ customer, cents }),
  });
  if (!reply.ok) throw new Error(`charge failed: ${reply.status}`);
  return reply.json();
}
