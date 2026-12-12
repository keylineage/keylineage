// The billing worker: each night it closes the day's invoices in Stripe.
package main

import (
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
)

func main() {
	key := os.Getenv("STRIPE_SECRET_KEY")
	form := url.Values{"status": {"open"}}
	req, err := http.NewRequest("POST", "https://api.stripe.com/v1/invoices/search", strings.NewReader(form.Encode()))
	if err != nil {
		log.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	if _, err := http.DefaultClient.Do(req); err != nil {
		log.Fatal(err)
	}
}
