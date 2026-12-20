# Contributing

Thank you for helping to improve the PanoptID Argus Go SDK.

## Getting started

```bash
git clone https://github.com/panoptid/argus-go.git
cd argus-go
go vet ./...
go test -race -count=1 ./...
```

The tests need no network access and no credentials: they run against servers on
loopback ports. Continuous integration runs them on Go 1.22, 1.23, 1.24 and the
current stable release. To try an older version locally:

```bash
GOTOOLCHAIN=go1.22.12 go test -race -count=1 ./...
```

## Rules of this code base

**Dependencies.** Standard library only. `go.mod` has no `require`, and a test keeps it
that way. An integration with a third-party library belongs in an example or in a
module of its own.

**Compatibility.** The code must build with Go 1.22. An API of a newer standard library
goes into a file with a build constraint, as in `internal/transport/health_go124.go`.

**Behaviour.**

- Fail open. A method that talks to Argus recovers from panics, respects its timeout
  and returns a usable value. Only `New` reports configuration errors.
- Never log or send a phone number, an account id, a device id, a secret or a response
  body. An IP address is sent, but never logged.
- Send only fields defined by the API contract. The server rejects unknown ones.

**Public repository hygiene.** `hygiene_test.go` checks every file:

- endpoints are `https://api.panoptid.online`, `*.example.com` or loopback;
- IP addresses come from the documentation ranges `192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24` and `2001:db8::/32`;
- phone numbers are obviously synthetic, such as `+12025550100`;
- no real credential, private host name, home directory path or data of a real person,
  not even in a commit message.

## Updating the phone prefix tables

`phone_country.go` holds the country tables of the Argus server, so that both sides
resolve a phone prefix to the same country. The server treats the prefix as
authoritative, so a difference would make the two disagree about the same number.

Do not edit the tables or `CountryISOFromPhonePrefix` by hand. When the server's
`phone_country.go` changes:

1. Copy the tables and the function body as they are. Only the package name
   and the doc comments may differ.
2. Update the sizes in `TestCountryTablesAreComplete` and add the server's new test
   cases to `phone_test.go`.
3. Release it as a minor version with a changelog entry.

## Changing the hashing or normalization rules

Argus accumulates history per hash. A change that alters the hash of an existing input
(trimming, lower-casing, phone normalization, the HMAC message) silently resets that
history for every integration, and makes this SDK disagree with those for other
languages. Such a change needs a major version, the same change in every PanoptID SDK
and new golden vectors in `hash_test.go`, `cmd/argus-doctor` and the README.

## Pull requests

- Branch from `master`; never commit to it directly.
- Add or update tests with every behaviour change, and a `CHANGELOG.md` entry under an
  `Unreleased` heading.
- Keep one topic per pull request. Conventional commit prefixes (`feat:`, `fix:`,
  `docs:`, `chore:`) are appreciated.
- All CI checks must pass.

## Releasing

Set `Version` in `version.go`, date the changelog entry, merge, then tag the merge
commit `vX.Y.Z`.

## Reporting bugs

Open an issue with the SDK version, the Go version and, for connection problems, the
output of `argus-doctor`. Remove secrets, phone numbers and customer data first. For
security problems follow [SECURITY.md](SECURITY.md) instead.
