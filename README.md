# cmp-client

A Go CMP client library and command-line tool for enrollment, revocation, and protocol testing.
Licensed under Apache-2.0. Requires Go 1.27.4 or newer.

The client uses the shared `cmp`, `crmf`, and `pkiutil` packages in
[`otpki-pkg`](https://github.com/otpki/otpki-pkg). It has no dependency on the
OTPKI server, generated server APIs, Docker, or private repository credentials.

## Capabilities

| Operation | Request protection | Behavior |
| --- | --- | --- |
| IR | PasswordBasedMac, PBMAC1 (PBKDF2/HMAC-SHA256), or certificate signature | Signature or decryption POP; one or more requests |
| CR | Certificate signature | Signature or decryption POP; one or more requests |
| KUR | Certificate signature | New-key Signature or decryption POP; one or more requests |
| P10CR | Certificate signature | Validated PKCS#10 signature |
| Polling | Same protection as enrollment | Verified responses, transaction and nonce continuity, bounded retries/waits |
| Confirmation | Same protection as enrollment | Negotiated implicit confirmation or automatic certConf/pkiConf |
| RR | Legacy PBM, PBMAC1, or signature | One or more certificates; verified per-certificate results |
| Nested (API) | RA signature for added protection; MAC or signature for batches | Preserves inner DER and verifies each response independently |
| Custom messages | Legacy PBM, PBMAC1, or signature | `Exchange` accepts the shared CMP wire model |
| Malformed/security tests | Caller-controlled DER | `SendRaw` performs only bounded HTTP transport |

High-level enrollment verifies response protection, version, transaction ID,
recipient nonce, sender/recipient names, request IDs, and issued public keys.
For signature responses, configure the exact server signing certificate with
`ServerCertificate`; certificates received in `extraCerts` or `caPubs` never
establish trust. Password-based enrollment authenticates MAC responses using the supplied
secret, or requires signature responses when a server certificate is pinned.
Legacy SHA-1 PBM is not enabled. Set `IRRequest.UsePBMAC1` or
`Protection.UsePBMAC1` for PBMAC1; legacy PBM remains the default.
Use `Protection.ExtraCerts` for a signer chain; CLI `--signer-cert` accepts a PEM bundle with the signer first.

Enrollment requests implicit confirmation by default. If the server requires
explicit confirmation, the client hashes the issued certificates and verifies
the protected `pkiConf` before returning success. Set `Client.ExplicitConfirmation`
or CLI `--explicit-confirm` to request that exchange directly. Server confirmation
deadlines are honored. PKCS#10 responses must use request ID `-1`.
Set `Client.ThreeGPP` or CLI `--3gpp` for 3GPP nonce and confirmation handling.

OTPKI accepts `/.well-known/cmp/p/<alias>` and `/.well-known/cmp/<alias>`
for the same alias. `/.well-known/cmp` selects the alias named `cmp`.
Alias policy applies equally to every URL.
Use `OmitSubject` or `--omit-subject` when the requested subject is unknown.

Set `ServerKeyGeneration` on IR/CR/KUR to request a server-generated key
(default CMP v3; set `Version` to 2 for legacy RSA certificate delivery).
The client verifies and decrypts the key package, checks it against the certificate,
and returns `PrivateKey`. Delivery supports immediate issuance using a shared
secret or an RSA encryption-capable authentication certificate; the alias CA
signs the package using RSA or ECDSA. Core handles archival and recovery.

For the CLI, use `--server-keygen --key-out generated-key.pem` instead of `--key`.
Use `--cmp-version 2` with CR/KUR for legacy delivery.
The PKCS#8 file is created with mode 0600 and never overwrites an existing file.
API callers must persist returned keys themselves.

For RSA encryption-only or ML-KEM enrollment, set `EncryptionKey` and choose
`POPMethod`: `crmf.EncryptedCertificate` (the default) or `crmf.ChallengeResponse`.
Message authentication still uses the existing password or signing credential.
The client decrypts the challenge or certificate and completes POP automatically.
These requests default to CMP v3; RSA also supports explicit v2.
The CLI uses `--encryption-pop encrypted-cert` or `--encryption-pop challenge`
with the locally generated PEM key in `--key`.

`BuildCertConfMessage` and `Exchange` support explicit acceptance or rejection.
Enrollment also returns raw response bytes and per-request results.

`Nested` forwards already protected messages supplied as `NestedMessage.DER`.
Set `AddedProtection` to wrap one request with an RA signature; its transaction
ID and sender nonce are retained, and the response is unwrapped. Otherwise it
sends a batch under a separate transaction and returns verified inner responses
in request order. Supply each message's `SharedSecret` for MAC responses, or pin
`ServerCertificate` for signature responses. Inner authentication remains required.
Polling and confirmation messages can be forwarded through the same API; each
new batch uses a fresh outer transaction. Retransmit identical DER with `SendRaw`
when retrying an existing envelope. Envelopes are limited to 64 inner messages.

## Go API

Import the library as `cmpclient "github.com/otpki/cmp-client/client"`.

```go
client := cmpclient.New()
// For an explicitly configured local test system:
client = cmpclient.New(cmpclient.WithInsecureSkipTLSVerify())
// Equivalent when constructing/configuring a Client directly:
client.InsecureSkipTLSVerify = true
```

`InsecureSkipTLSVerify` disables HTTPS certificate verification only. CMP
protection and response correlation remain mandatory. By default TLS verifies
both the certificate chain and hostname. Plain HTTP endpoints are also supported;
use HTTPS when transport confidentiality is needed. A custom `HTTPClient` can
supply trusted CA certificates or mutual TLS; the insecure option supports
`*http.Transport` and leaves the supplied transport unchanged.

Typical initialization (imports abbreviated):

```go
key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
if err != nil { return err }
recipient, err := cmpclient.DirectoryName(pkix.Name{CommonName: "Issuing CA"})
if err != nil { return err }
sender, err := cmpclient.DirectoryName(pkix.Name{})
if err != nil { return err }
ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
defer cancel()
response, err := cmpclient.New().IR(ctx, cmpclient.IRRequest{
    URL: "https://pki.example/cmp/enroll",
    Sender: sender, Recipient: recipient,
    Subject: pkix.Name{CommonName: "device.example"},
    SignerKey: key, // The requested public key is derived from this signer.
    SharedSecret: secret, // Supplied by the caller's credential management.
    SenderKID: []byte("bootstrap-identity"),
})
if err != nil { return err }
_ = response.Certificate
```

For signature-protected IR, omit `SharedSecret` and set
`Protection: cmpclient.Protection{SignerCert: vendorCert, SignerKey: vendorKey}`.
Keep `IRRequest.SignerKey` as the new certificate's POP key and pin the server's
signing certificate with `ServerCertificate`.

For CR/KUR, supply `SignerCert`, `SignerKey`, and `POPSignerKey`, and set the
client's `ServerCertificate`. P10CR takes `CSRDER` and the message-protection
certificate/key. `Requests` accepts multiple CRMF entries with distinct,
non-negative `CertReqID` values. `Extensions` allows SANs and other requested
X.509 extensions. A supplied public key must match its POP signer.

`BuildIRMessage`, `BuildCRMessage`, `BuildKURMessage`, and `BuildP10CRMessage`
return unprotected messages for inspection/mutation. Apply the exported
protection helpers and send raw DER for negative tests. `VerifyResponse` can
verify a separately captured response against its original request. Authenticated
protocol rejection errors are available through `errors.As` as `*ProtocolError`.

`Revoke` takes a `RevokeRequest` with `Certificates` (certificate and numeric RFC 5280
reason), `Sender`, `Recipient`, `SenderKID`, and `Protection`. It supports signature,
PBM, and PBMAC1 protection. Inspect every entry in `RevokeResponse.Statuses`, in
request order: a certificate rejection is a result rather than a transport error.
`BuildRevokeMessage` exposes the unprotected request for protocol tests.

## CLI

Revoke one or more certificates using a shared secret:

```sh
cmp-client revoke --url https://pki.example/cmp/alias \
  --cert issued.pem --reason 1 --sender-kid ra-login --secret-file secret.txt
```

Repeat `--cert` for a batch and add `--pbmac1` for PBMAC1. For signature protection,
use `--signer-cert`, `--signer-key`, and `--server-cert` instead of a secret.
The command prints each certificate's result and exits unsuccessfully if any is
rejected. Shared-secret files contain the exact secret bytes, including newlines.


Build with `go build -o dist/cmp-client ./cmd/cmp-client` or run
`go run ./cmd/cmp-client --help`. After a version is published:

```sh
go install github.com/otpki/cmp-client/cmd/cmp-client@<version>
```

Initialize with a pre-existing PEM private key and a file containing the exact
secret bytes (a trailing newline is part of the secret):

```sh
cmp-client ir --url https://pki.example/cmp/enroll \
  --common-name device.example --recipient 'Issuing CA' \
  --key device-key.pem --sender-kid bootstrap-identity \
  --secret-file bootstrap-secret --out device-cert.pem
```

For a local server with an untrusted TLS certificate, append `--insecure`.
For PBMAC1 enrollment, append `--pbmac1`.
For vendor-certificate authentication, replace `--secret-file` and `--sender-kid`
with `--signer-cert vendor.pem --signer-key vendor-key.pem --server-cert cmp-signer.pem`.
Keep `--key` for the new certificate's key.
To require explicit certificate confirmation, append `--explicit-confirm`.
For an environment-provided secret, use `--secret-env CMP_SECRET` instead of
`--secret-file`. Secrets are never passed as literal CLI arguments or printed.

Signature-protected renewal:

```sh
cmp-client kur --url https://pki.example/cmp/enroll \
  --common-name device.example --key new-device-key.pem \
  --signer-cert device-cert.pem --signer-key device-key.pem \
  --server-cert cmp-signer.pem --out renewed-cert.pem
```

Use `cr` with the same arguments for certification, or `p10cr --csr request.pem`
with `--signer-cert`, `--signer-key`, and `--server-cert`. The CSR may be PEM or
DER. Private keys may be unencrypted PKCS#8, RSA PKCS#1, or EC SEC1 PEM.
`--timeout` covers the whole operation, including polling. `--ca-out` writes
returned CA publications separately. Certificate output defaults to stdout.
The CLI currently handles one certificate request per invocation; use the Go API
for multi-request enrollment or protocol mutation.

## Development and CI

Standard commands follow `otpki-pkg`: `just tools`, `just format`, `just lint`,
`just test`, and `just check`. `just check` includes formatting, lint, tests,
race tests, build, and `go mod tidy -diff`. It does not require a clean development
working tree; CI's shared workflow checks that commands leave tracked files clean.

Workflows reuse `otpki/.github` at `v1` for Go checks, workflow lint, dependency
review, CodeQL, and the fast-forward helper. Renovate and community health files
use organization defaults. Tagged releases run the same checks and package the
CLI for Linux, macOS, and Windows (amd64/arm64) with checksums and generated notes.
No container image is required for the client.

Tests use local HTTP/TLS fixtures and generated test credentials. They need no
running OTPKI server. Server interoperability is validated separately in core's
integration harness. Before publishing a version, verify anonymous dependency
resolution and hosted workflows, including fork PRs, and enable the organization
repository settings for reviews and private vulnerability reporting. Do not
publish local dependency replacements or credentials.
