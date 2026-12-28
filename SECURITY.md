# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 1.x | yes |

Security fixes are released as patch versions of the latest minor release.

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please report them privately using one of the following channels:

1. **GitHub Security Advisories (preferred):** Open a private vulnerability report on
   the [Security tab](https://github.com/panoptid/argus-go/security) of this repository
   under **Security → Advisories → Report a vulnerability**.
2. **Email:** Send the report to [security@panoptid.online](mailto:security@panoptid.online).
   This address is reserved for vulnerability reports.

Please do not submit security reports through the pilot request form on panoptid.online.

### What to include

Include, as far as you can:

- the SDK version (or commit SHA) and the Go version;
- what an attacker can do and what is needed to do it (potential security or privacy
  impact, e.g., PII exposure, secret leakage, bypass, DoS);
- steps to reproduce or a minimal reproduction.

Never include a real API key, HMAC secret, phone number or customer data. If a
credential was exposed, rotate it first.

### Response expectations

- Acknowledgement within **48 hours**
- Coordinated disclosure once a fix and release are available

## Scope

In scope: this module, meaning the client and the `argus-doctor` command. Examples of
what we want to hear about:

- a way to make the SDK send or log a phone number, an account id, a device id or the
  HMAC secret, or log the API key;
- request smuggling, header injection or server-side request forgery through any
  value a caller may pass;
- a way to make the SDK follow a redirect, or send the API key to a host other than
  the configured endpoint;
- a way to make a public method panic or block beyond its timeout, turning an Argus
  outage into an outage of the application.

Out of scope here: the Argus service itself and the PanoptID websites. Report those
privately to [security@panoptid.online](mailto:security@panoptid.online) following the
organization policy in
[`panoptid/.github/SECURITY.md`](https://github.com/panoptid/.github/blob/main/SECURITY.md).

## Your part

- Keep the API key and the HMAC secret out of version control and out of logs.
- Generate the HMAC secret yourself, with at least 32 random bytes
  (`openssl rand -hex 32`), and never share it, not even with PanoptID.
- Pass the end user's real IP address, resolved through a trusted proxy, never a
  client-supplied header taken at face value.
- `EventID` and `IdempotencyKey` are sent as they are. Do not put personal data in
  them.
