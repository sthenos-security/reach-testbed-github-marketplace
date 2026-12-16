package handlers

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
)

func SupportExport(w http.ResponseWriter, _ *http.Request) {
	log.Printf("Processing patient record with email redacted")

	w.Header().Set("Content-Type", "text/csv")
	_, _ = w.Write([]byte("name,email,ssn,phone,card_number,last4\n"))
	_, _ = w.Write([]byte("Avery Example," + redactEmail("avery@example.invalid") + ",REDACTED,+1-415-555-0199,REDACTED,4242\n"))
}

func SupportProfile(w http.ResponseWriter, _ *http.Request) {
	// All values are synthetic DLP fixture markers.
	_ = json.NewEncoder(w).Encode(map[string]string{
		"name":            "Jordan Example",
		"email":           "jordan@example.invalid",
		"date_of_birth":   "1978-04-23",
		"tax_identifier":  "078-05-1120",
		"routing_number":  "021000021",
		"account_number":  "000123456789",
		"passport_number": "X12345678",
	})
}

func redactEmail(value string) string {
	parts := strings.Split(value, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "REDACTED"
	}
	return parts[0][:1] + "***@" + parts[1]
}
