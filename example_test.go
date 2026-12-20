package argus_test

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/panoptid/argus-go"
)

func Example() {
	client, err := argus.New(argus.Config{
		APIKey:            os.Getenv("ARGUS_API_KEY"),
		HMACSecret:        os.Getenv("ARGUS_HMAC_SECRET"),
		DefaultCountryISO: "ID", // reads 0812... as +62812...
	})
	if err != nil {
		log.Fatal(err)
	}

	http.HandleFunc("POST /otp", func(w http.ResponseWriter, r *http.Request) {
		decision := client.EvaluateOTPSend(r.Context(), argus.EvaluateInput{
			IP:      r.Header.Get("X-Real-IP"), // as set by your own trusted proxy
			Phone:   r.FormValue("phone"),      // hashed locally, never sent
			Channel: argus.ChannelSMS,
		})
		switch {
		case decision.Blocked():
			http.Error(w, "try again later", http.StatusTooManyRequests)
			return
		case decision.Challenged():
			http.Error(w, "captcha required", http.StatusForbidden)
			return
		}
		// Send the OTP and keep decision.DecisionID next to it.
	})

	http.HandleFunc("POST /otp/verify", func(_ http.ResponseWriter, r *http.Request) {
		decisionID := "..." // stored when the OTP was sent
		// ... check the code ...
		client.RecordOutcomeAsync(r.Context(), argus.OutcomeInput{
			DecisionID: decisionID,
			Type:       argus.OutcomeOTPVerify,
		})
	})
}

func ExampleClient_EvaluateLoginAttempt() {
	client, err := argus.New(argus.Config{Disabled: true}) // development: no network
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	decision := client.EvaluateLoginAttempt(ctx, argus.EvaluateInput{
		IP:        "203.0.113.42",
		AccountID: "user_42@example.com",
	})
	fmt.Println(decision.Decision, decision.FailOpen, decision.FailOpenReason)
	// Output: allow true disabled
}

func ExampleNewEntityHasher() {
	hasher, err := argus.NewEntityHasher("argus-example-hmac-secret-change-me", "v1")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(hasher.HashPhone("+12025550100"))
	// Output: v1:06bf8ce17689765d9dde5877a7900c0b3206b4eec711bcad1ed93447e68e0ac5
}

func ExampleCountryISOFromPhonePrefix() {
	for _, prefix := range []string{"+62812", "+77086", "+18095"} {
		iso, _ := argus.CountryISOFromPhonePrefix(prefix)
		fmt.Println(prefix, iso)
	}
	// Output:
	// +62812 ID
	// +77086 KZ
	// +18095 DO
}
