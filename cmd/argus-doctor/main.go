// Command argus-doctor checks a host before it goes live with the Argus SDK.
//
// It answers the questions that otherwise surface in production as silent
// fail-open: can this host reach Argus, how long do cold and keep-alive requests
// take from here and which timeouts follow, is the API key accepted, does hashing
// produce the documented values, and is the clock close enough to the server's.
// Pass --no-network to validate runtime, hashing, secret hygiene and URL config
// offline without contacting the endpoint.
//
//	ARGUS_API_KEY=... go run github.com/panoptid/argus-go/cmd/argus-doctor@latest
//
// It only reads: nothing is written on the server, and no secret is printed. The
// exit status is 0 when no check failed, 1 when one did and 2 on a usage error.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/panoptid/argus-go"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	env := func(name, fallback string) string {
		if value := getenv(name); value != "" {
			return value
		}
		return fallback
	}

	flags := flag.NewFlagSet("argus-doctor", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		_, _ = fmt.Fprint(stderr, "Usage: argus-doctor [options]\n\n"+
			"Checks reachability, latency, API key, hashing and clock skew, and recommends timeouts.\n"+
			"Run it on the host that will run your application (pass --no-network for offline checks).\n\nOptions:\n")
		flags.PrintDefaults()
	}
	// Environment values are not used as flag defaults: PrintDefaults would show them.
	baseURL := flags.String("base-url", "", "Argus endpoint (env ARGUS_BASE_URL, default "+argus.DefaultBaseURL+")")
	apiKey := flags.String("api-key", "", "API key; prefer the environment variable ARGUS_API_KEY,\ncommand lines are visible to other users of the host")
	samples := flags.Int("samples", 20, "measured requests per connection mode, 3 to 100")
	noNetwork := flags.Bool("no-network", false, "skip network reachability, latency, API key and clock checks")
	asJSON := flags.Bool("json", false, "print the report as JSON")
	version := flags.Bool("version", false, "print the version and exit")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "argus-doctor: unexpected argument %q\n", flags.Arg(0))
		return 2
	}
	if *version {
		_, _ = fmt.Fprintln(stdout, "argus-doctor "+argus.Version)
		return 0
	}

	d := doctor{
		baseURL:    *baseURL,
		apiKey:     *apiKey,
		hmacSecret: getenv("ARGUS_HMAC_SECRET"),
		samples:    min(max(*samples, 3), 100),
		noNetwork:  *noNetwork,
	}
	if d.baseURL == "" {
		d.baseURL = env("ARGUS_BASE_URL", argus.DefaultBaseURL)
	}
	if d.apiKey == "" {
		d.apiKey = getenv("ARGUS_API_KEY")
	}

	report := d.run(ctx)
	if *asJSON {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		_ = encoder.Encode(report)
	} else {
		report.print(stdout)
	}
	if !report.OK {
		return 1
	}
	return 0
}
