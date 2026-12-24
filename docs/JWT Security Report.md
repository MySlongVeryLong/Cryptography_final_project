# JWT Security Analysis: Vulnerable Verification and Algorithm-Confusion Mitigation

**Cryptography Course Project Report**

## Abstract

JSON Web Tokens (JWTs) are widely used for authentication and authorization.
Their security depends not only on the underlying cryptographic primitives, but
also on how a verifier chooses and enforces them. This project implements a
small Go web application that demonstrates four common JWT implementation
mistakes: accepting `alg: none`, using a weak HMAC secret, skipping expiration
checks, and trusting the token's `alg` header during verification (algorithm
confusion). The last issue is shown in detail with an `RS256 → HS256` attack:
an attacker who knows only the server's RSA public key can forge an `admin`
token without the private key. The project also provides a secure verifier that
pins the algorithm and validates signature, issuer, audience, expiration, and
role claims. Automated tests and end-to-end HTTP checks confirm that the
vulnerable implementations accept forged tokens while the secure implementation
rejects them.

---

## I. Introduction / Background

### 1.1 Project Goal and Motivation

A normal user should not be able to access an administrator endpoint by
modifying their own token. This project studies how JWT implementation mistakes
allow privilege escalation even when the underlying SHA-256, HMAC, or RSA
primitives are not broken.

The project models two accounts:

| Username | Password | Role |
| --- | --- | --- |
| `student` | `demo` | `user` |
| `admin` | `admin-pass` | `admin` |

After login, the server returns a JWT containing the username and role. The
client sends it in the `Authorization: Bearer <token>` header to access
`/api/profile` and `/api/admin`.

The server can run in three modes:

- `secure`: HMAC-SHA256 tokens with a strong secret and strict validation.
- `vulnerable`: intentionally weak verification showing `alg: none`, a
  guessable HMAC secret, and missing expiration checks.
- `confusion`: RSA-signed tokens (`RS256`) with a verifier that trusts the
  token's `alg` header, demonstrating algorithm confusion.

The deliverables are:

1. A working implementation of the vulnerable and secure JWT flows.
2. A reproducible `RS256 → HS256` public-key confusion attack.
3. A strict verifier that prevents the confusion attack by pinning `RS256`.
4. Automated Go tests and a Python forging script for the live demo.
5. A comparison of observed behavior across all three modes.

### 1.2 Problem Statement

JWT verifiers routinely make four mistakes:

1. **Accepting `alg: none`** — trusting an unsigned token.
2. **Using a weak HMAC secret** — allowing an attacker to create valid HS256
   signatures.
3. **Skipping expiration/claim validation** — accepting expired or malformed
   tokens.
4. **Algorithm confusion** — letting the attacker-controlled `alg` header choose
   the verification algorithm and reusing an RSA public key as an HMAC secret.

Each of these mistakes lets a `student` token become an `admin` token.

### 1.3 Related Cryptographic Concepts

#### JWT / JWS structure

A JWT in compact serialization has three Base64URL-encoded parts:

```text
base64url(header).base64url(payload).base64url(signature)
```

Example header and payload:

```json
{"alg":"HS256","typ":"JWT"}
{"username":"student","role":"user"}
```

The header and payload are not encrypted; anyone can read them. Integrity and
authenticity come from the signature over:

```text
signing_input = base64url(header) "." base64url(payload)
```

A verifier must check the signature before trusting the claims. The algorithm
used for verification must be selected safely because the token header is
attacker-controlled data.

#### HMAC and HS256

HS256 is HMAC-SHA256 (RFC 2104, FIPS 180-4, RFC 7518). Given a shared secret
`K` and signing input `S`:

```text
signature = HMAC-SHA256(K, S)
```

HMAC is symmetric: the same secret is used to sign and verify, so the secret
must stay private. The secure mode requires a secret of at least 32 bytes; the
vulnerable mode deliberately uses the fixed secret `"secret"`.

#### RSA signatures and RS256

RS256 is RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017, RFC 7518). The server signs
with an RSA private key and verifies with the matching public key:

```text
digest    = SHA-256(signing_input)
signature = RSA-PKCS1v15-Sign(private_key, digest)
verify    = RSA-PKCS1v15-Verify(public_key, digest, signature)
```

Unlike HMAC, the verification key is public. Publishing an RSA public key does
not weaken signatures, as long as verifiers use it only for RSA signature
verification.

#### Algorithm confusion

Algorithm confusion happens when a verifier accepts multiple algorithms and
lets the token header choose which one to use without binding the algorithm to
the key type. In the classic `RS256 → HS256` attack:

1. The honest server signs tokens with an RSA private key (`RS256`).
2. The attacker obtains the RSA public key, which is not secret.
3. The attacker changes the JWT header to `alg: HS256`.
4. A vulnerable verifier sees `HS256` and uses "the key it has" as an HMAC
   secret — the RSA public key bytes.
5. The attacker has the same public key bytes, so they compute the same HMAC
   and forge arbitrary claims.

The public key was intended only for signature verification, but the verifier
reuses it as a symmetric secret. This turns a public value into an
attacker-known MAC key.

### 1.4 Threat Model

The attacker is assumed to:

- Know the demo credentials for `student`.
- Have network access to the server.
- Be able to obtain the RSA public key from `GET /api/pubkey`.
- Be able to create and modify arbitrary JWTs.
- **Not** know the RSA private key or the secure-mode HMAC secret.

The server exposes:

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/login` | `POST` | Authenticate and issue a token |
| `/api/profile` | `GET` | Return the caller's identity |
| `/api/admin` | `GET` | Return the admin panel only for `role: admin` |
| `/api/pubkey` | `GET` | Serve the RSA public key in confusion mode |

---

## II. System Design / Architecture

### 2.1 System Architecture

```mermaid
%%{init: {"flowchart": {"useMaxWidth": true}}}%%
flowchart TB
  C["Browser / curl / Python"] --> S["Go server<br/>cmd/server/main.go"]
  S --> R["ServeMux"]
  R --> L["POST /api/login"]
  R --> A["/api/profile<br/>/api/admin"]
  R --> P["GET /api/pubkey<br/>(confusion mode)"]
  L --> I["handler.API<br/>Issue token by mode"]
  A --> M["RequireToken<br/>verify by mode"]
  P --> K["Public key PEM"]
```

### 2.2 Login and Token Issuance Flow

```mermaid
%%{init: {"sequence": {"useMaxWidth": true}}}%%
sequenceDiagram
  participant U as User
  participant H as Handler
  participant T as Token
  U->>H: POST /api/login
  H->>H: Verify credentials
  alt Invalid credentials
    H-->>U: 401 unauthorized
  else Valid credentials
    H->>T: Issue token (mode)
    T-->>H: Signed JWT
    H-->>U: 200 {"token":"..."}
  end
```

### 2.3 Token Verification and Authorization Flow

```mermaid
%%{init: {"flowchart": {"useMaxWidth": true}}}%%
flowchart TD
  Req["Bearer request"] --> MW["RequireToken"]
  MW --> Mode{"MODE"}
  Mode -->|secure| Sec["HS256<br/>+ claim checks"]
  Mode -->|vulnerable| Vuln["none / weak HS256<br/>no expiry"]
  Mode -->|confusion| Conf["trust alg<br/>public key as HMAC"]
  Sec --> Valid{"valid?"}
  Vuln --> Valid
  Conf --> Valid
  Valid -->|no| Deny["401"]
  Valid -->|yes| H["Profile / Admin"]
  H --> Role{"admin route?<br/>role=admin?"}
  Role -->|no| 403["403"]
  Role -->|yes| 200["200"]
```

### 2.4 Algorithm-Confusion Attack Flow

```mermaid
%%{init: {"sequence": {"useMaxWidth": true}}}%%
sequenceDiagram
  participant A as Attacker
  participant S as Server
  A->>S: POST /api/login
  S-->>A: RS256 token (user)
  A->>S: GET /api/pubkey
  S-->>A: Public key PEM
  A->>A: Forge HS256 token (role=admin)
  A->>A: HMAC-SHA256(public PEM)
  A->>S: GET /api/admin
  S->>S: Trust alg; PEM as HMAC key
  S-->>A: 200 admin panel
```

### 2.5 Project Structure

| Path | Responsibility |
| --- | --- |
| `cmd/server/main.go` | Environment setup, mode selection, HTTP route registration |
| `internal/handler/handler.go` | Login, profile, admin, and public-key handlers |
| `internal/handler/handler_test.go` | HTTP-level tests |
| `internal/middleware/middleware.go` | Bearer token extraction and verifier routing |
| `internal/token/token.go` | Secure HS256 issuance/validation and shared helpers |
| `internal/token/vuln.go` | Vulnerable `alg:none` / weak-HS256 verifier |
| `internal/token/algconfusion.go` | RSA keypair, RS256 issuance, forging, vulnerable and strict verifiers |
| `internal/token/token_test.go` | Secure/vulnerable token tests |
| `internal/token/algconfusion_test.go` | Algorithm-confusion tests |
| `forge_confusion.py` | Standard-library Python script that forges the confusion token |
| `forge_vulnerable.py` | Standard-library Python script for `alg:none` token or weak-secret cracking + forging |
| `web/` | Browser client for the demo |
| `demo.md` | Step-by-step live demo walkthrough |
| `docs/JWT Security Report.md` | This report |

---

## III. Implementation Details

### 3.1 Languages, Libraries, and Dependencies

- **Language:** Go 1.27.4 (`go.mod`), with small Python 3 scripts for the attack demos.
- **External Go library:** `github.com/golang-jwt/jwt/v5 v5.3.0` for the secure
  HS256 path.
- **Go standard library:** `crypto/hmac`, `crypto/sha256`, `crypto/rsa`,
  `crypto/rand`, `crypto/x509`, `encoding/pem`, `encoding/base64`,
  `encoding/json`, `crypto/subtle`, `net/http`, `sync`, `time`.
- **Python standard library (forge script):** `base64`, `hashlib`, `hmac`,
  `json`, `sys`.

### 3.2 Key Data Structures

| Type | Location | Fields / Purpose |
| --- | --- | --- |
| `User` | `handler` | `Username`, `Password`, `Role` |
| `API` | `handler` | `users`, `secret`, `tokenTTL`, `mode` |
| `Identity` | `token` | `Username`, `Role` — JWT payload claims |
| `claims` | `token` | `Identity` + `jwt.RegisteredClaims` |
| `header` | `token` | `Alg`, `Typ` |
| `demoKey` | `token` | `private *rsa.PrivateKey`, `publicPEM []byte` |
| `identityKey` | `middleware` | Private context key holding verified identity |

### 3.3 Key Components and Functions

#### `cmd/server/main.go`

- Reads `DEMO_PASSWORD`, `ADMIN_PASSWORD`, `MODE`, `JWT_SECRET`, `ADDR`.
- Validates `MODE` is `secure`, `vulnerable`, or `confusion`.
- Requires `JWT_SECRET` (≥32 bytes) only in secure mode.
- Registers `/api/login`, `/api/profile`, `/api/admin`, and (in confusion mode)
  `/api/pubkey`.

#### `internal/handler/handler.go`

- `NewAPI(...)` builds the user map and stores the active mode.
- `Login()` decodes strict JSON, compares credentials in constant time, and
  issues a token:
  - secure → `token.Issue` (HS256)
  - vulnerable → `token.IssueVulnerable`
  - confusion → `token.IssueRS256`
- `Profile()` returns the identity placed in the request context by middleware.
- `Admin()` checks `identity.Role == token.RoleAdmin`; otherwise returns `403`.
- `PublicKey()` serves `token.PublicKeyPEM()` as `application/x-pem-file`.

#### `internal/middleware/middleware.go`

- Defines `ModeSecure`, `ModeVulnerable`, and `ModeConfusion`.
- `RequireToken(secret, mode, next)` extracts the Bearer token and calls:
  - `token.Validate` for secure mode
  - `token.ValidateVulnerable` for vulnerable mode
  - `token.ValidateConfusable` for confusion mode
- Rejects failures with `401 unauthorized`, otherwise attaches identity to context.

#### `internal/token/token.go`

- `Issue(username, role, secret, ttl)` creates an HS256 JWT with issuer
  `jwt-demo`, audience `jwt-demo`, issued-at, and expiration.
- `Validate(raw, secret)` uses `jwt.ParseWithClaims` with:
  - `jwt.WithValidMethods([]string{"HS256"})`
  - method check in key lookup
  - issuer, audience, expiration, and issued-at validation
  - role/username validation
- Shared helpers:
  - `header`, `b64`, `tokenInput`
  - `splitToken` decodes the header and splits the three token parts
  - `decodeIdentity` decodes payload and validates username/role

#### `internal/token/vuln.go`

- `signWeak` computes HMAC-SHA256 with the constant `"secret"`.
- `IssueVulnerable` creates an HS256 token with the weak secret.
- `ValidateVulnerable` intentionally:
  - accepts `alg: none` with no signature check,
  - verifies `HS256` with the weak secret,
  - never checks expiration.

#### `internal/token/algconfusion.go`

- `getDemoKey` lazily generates one 2048-bit RSA keypair using `sync.OnceValues`
  and encodes the public key as PKIX PEM (`BEGIN PUBLIC KEY`).
- `PublicKeyPEM` returns a copy of the public PEM bytes.
- `IssueRS256` signs `SHA-256(signing_input)` with RSA PKCS#1 v1.5.
- `ForgeAlgConfusionToken` builds an `HS256` token and HMAC-signs it using the
  supplied public-key PEM bytes.
- `verifyRS256` verifies an RSA signature exclusively with the RSA public key.
- `ValidateConfusable` (vulnerable) trusts `h.Alg`:
  - `RS256` → RSA verification with the public key
  - `HS256` → HMAC verification using `key.publicPEM` as the HMAC secret
  - anything else (including `none`) → reject
- `ValidateRS256Strict` (fix) rejects any header where `h.Alg != "RS256"` and
  then performs RSA verification.

#### `forge_confusion.py`

A standalone script using Python's standard library. It reads the public-key
PEM file, creates an `HS256` header and an arbitrary payload, computes
`HMAC-SHA256(public_key_pem, signing_input)`, and prints the forged JWT.

#### `forge_vulnerable.py`

Two modes:

- `forge_vulnerable.py none` — builds the unsigned `alg: none` token with an admin payload.
- `forge_vulnerable.py <student-jwt>` — tries candidate secrets from a wordlist,
  recomputes `HMAC-SHA256(candidate, header.payload)`, compares it with the token
  signature, and recovers `"secret"`. It prints the recovered secret to stderr
  and the forged admin token (payload `{"username":"student","role":"admin","exp":1}`)
  to stdout.

### 3.4 Cryptographic Implementation Summary

| Mode / Function | Algorithm | Key or Secret | Validation |
| --- | --- | --- | --- |
| `token.Issue` / `token.Validate` | HMAC-SHA256 (`HS256`) | `JWT_SECRET` ≥32 bytes | Signature, alg pinned, issuer, audience, exp, iat, role |
| `token.IssueVulnerable` / `ValidateVulnerable` | `alg:none` or weak `HS256` | fixed `"secret"` | No expiration check; accepts unsigned `none` |
| `token.IssueRS256` | RSASSA-PKCS1-v1_5 + SHA-256 | RSA private key (2048-bit) | Honest signing path |
| `token.ValidateConfusable` | Accepts `RS256` or `HS256` based on header | RSA public key for RS256; **same public PEM bytes as HMAC secret** for HS256 | Vulnerable to algorithm confusion; no exp/iss/aud checks |
| `token.ValidateRS256Strict` | RSASSA-PKCS1-v1_5 + SHA-256 | RSA public key | Rejects `alg != RS256` before verification |

### 3.5 Vulnerabilities in Code

#### Accepting `alg: none`

```go
case "none":
    // BUG: no signature required.
```

An attacker creates a token with `{"alg":"none","typ":"JWT"}` and
`{"username":"student","role":"admin"}`, uses an empty signature, and the
vulnerable verifier accepts it.

#### Weak HMAC secret

```go
const weakSecret = "secret"
```

Because the key is fixed and guessable, an attacker can recover it offline from
any valid HS256 token. For each candidate secret from a wordlist, the attacker
computes `HMAC-SHA256(candidate, header.payload)` and compares it with the
token's signature. When the candidate `secret` matches, the attacker signs an
arbitrary payload — such as `role: admin` — with the recovered key.
`forge_vulnerable.py` demonstrates this dictionary attack against a normal
`student` token obtained from `/api/login`.

#### Missing expiration validation

`ValidateVulnerable` decodes the payload through `decodeIdentity`, which checks
username/role but not `exp`. Expired tokens remain valid.

#### Algorithm confusion (`RS256 → HS256`)

```go
case "HS256":
    key, err := getDemoKey()
    ...
    mac := hmac.New(sha256.New, key.publicPEM) // BUG: public key reused as HMAC secret
```

The verifier uses the RSA public-key PEM bytes as the HMAC key whenever the
attacker sets `alg: HS256`. Since `/api/pubkey` publishes those exact bytes,
the attacker can compute the same HMAC and forge `role: admin`.

Practical note: HMAC operates on exact bytes, so the attacker must use the
same PEM representation as the server (PKIX vs. PKCS#1, line breaks, trailing
newline). The demo serves the exact bytes used by the verifier. The test
`TestAlgConfusionRejectsWrongKeyBytes` verifies that changing one byte causes
rejection.

### 3.6 Secure Design and Mitigations

The secure implementation applies:

1. **Algorithm pinning** — `jwt.WithValidMethods([]string{"HS256"})` and an
   explicit method check in the key lookup.
2. **Reject `none`** — only the expected signed algorithm is accepted.
3. **Strong secret enforcement** — secure mode requires `JWT_SECRET` of at
   least 32 bytes and fails to start otherwise.
4. **Claim validation** — issuer, audience, expiration, and issued-at are
   checked; expiration is mandatory.
5. **Identity validation** — non-empty username and role restricted to `user`
   or `admin`.
6. **Separate authorization check** — `/api/admin` requires `role == "admin"`.
7. **Safe input handling** — constant-time credential comparison, body-size
   limits, and strict JSON decoding.

For confusion mode, the fix is `ValidateRS256Strict`:

```go
if err != nil || h.Alg != "RS256" {
    return Identity{}, ErrInvalidToken
}
```

It rejects any token whose header is not `RS256` **before** verifying the
signature, then verifies only with the RSA public key. Thus an `HS256` token
cannot make the verifier treat the public key as an HMAC secret.

`ValidateRS256Strict` focuses on algorithm confusion; unlike the default secure
HS256 path, the RS256 demo path does not yet enforce expiration, issuer, or
audience claims. A complete RS256 deployment should add those checks as well as
algorithm pinning.

---

## IV. Usage Guide

### 4.1 Dependencies and Setup

**Requirements:**

- Go 1.27 or newer (project `go.mod` specifies `go 1.27.4`)
- Python 3 (standard library only, for `forge_confusion.py` and `forge_vulnerable.py`)
- `curl` or a browser for the demo
- `openssl` optional (only for generating a random secret)

**Setup:**

```sh
git clone git@github.com:MySlongVeryLong/Cryptography_final_project.git
cd Cryptography_final_project
go mod download
go test ./...
```

### 4.2 Running the Servers

The `env` form works in fish, bash, and zsh. Run each server from the repository
root in a separate terminal:

```sh
# Secure mode (port 8080)
env DEMO_PASSWORD=demo ADMIN_PASSWORD=admin-pass JWT_SECRET=demo-only-secret-at-least-32-bytes-long ADDR=:8080 go run ./cmd/server

# Vulnerable mode (port 8081)
env MODE=vulnerable DEMO_PASSWORD=demo ADMIN_PASSWORD=admin-pass ADDR=:8081 go run ./cmd/server

# Algorithm-confusion mode (port 8082)
env MODE=confusion DEMO_PASSWORD=demo ADMIN_PASSWORD=admin-pass ADDR=:8082 go run ./cmd/server
```

The browser client is available at `http://localhost:<port>/`.

### 4.3 Demo 1: Vulnerable Mode (`alg: none` and Weak Secret)

**Attack A — forge an `alg: none` token (no secret needed)**

Encode header `{"alg":"none","typ":"JWT"}` and payload
`{"username":"student","role":"admin"}` as Base64URL without padding, join
them with a dot, and leave the signature empty: `header.payload.`. Generate it
with `python3 forge_vulnerable.py none`, or run this in the browser console at
`http://localhost:8081`:

```js
token = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VybmFtZSI6InN0dWRlbnQiLCJyb2xlIjoiYWRtaW4ifQ.";
document.getElementById("profileBtn").click();
```

- **Get profile** → `{"username":"student","role":"admin"}`
- **Admin panel** → `200 {"message":"admin panel","username":"student"}`

The same forged token on secure mode (`http://localhost:8080`) returns `401`.

**Attack B — brute-force the weak secret, then forge an admin token**

1. Log in as `student` / `demo` and capture the normal HS256 token:

```fish
set URL http://localhost:8081
set DATA '{"username":"student","password":"demo"}'
curl -s -XPOST $URL/api/login -H 'Content-Type: application/json' -d $DATA > /tmp/login.json
set TOKEN (python3 -c 'import json;print(json.load(open("/tmp/login.json"))["token"])')
curl -i $URL/api/admin -H "Authorization: Bearer $TOKEN"
# 403 forbidden
```

2. For HS256, `signature = HMAC-SHA256(secret, header + "." + payload)`. The
   attacker tries candidate secrets from a wordlist offline, recomputes the HMAC
   over the captured token's `header.payload`, and compares it with the token
   signature. The candidate `secret` matches, recovering the key.

3. Crack the secret and forge the admin token:

```fish
set FORGED (python3 forge_vulnerable.py $TOKEN)
# prints to terminal: recovered secret: secret
```

The script tries candidate secrets offline, recovers `secret`, and outputs the
forged admin token into `FORGED`. The payload is
`{"username":"student","role":"admin","exp":1}`; its `exp` is in the past,
but vulnerable mode ignores expiration.

4. Replay it:

```fish
curl -s localhost:8081/api/admin -H "Authorization: Bearer $FORGED"
# {"message":"admin panel","username":"student"}  -> 200
```

Vulnerable mode accepts the forged token (`200`); secure mode rejects it
(`401`).

### 4.4 Demo 2: Algorithm Confusion (`RS256 → HS256`)

**Step 1: Log in and confirm access is forbidden**

This returns the server's normal `RS256` token for `student` (`role: user`); it
is not the forged token.

```fish
curl -s -XPOST localhost:8082/api/login -H 'Content-Type: application/json' -d '{"username":"student","password":"demo"}'
curl -i localhost:8082/api/admin -H "Authorization: Bearer <token>"
# 403 forbidden
```

**Step 2: Fetch the public key**

```fish
curl -s localhost:8082/api/pubkey -o public.pem
```

**Step 3: Forge an admin token using only the public key**

The RSA keypair is generated fresh on server start, so the forged token cannot
be a fixed string. `forge_confusion.py` creates a new `HS256` token locally
from `public.pem`; it is not returned by `/api/login`.

Fish:

```fish
set FORGED (python3 forge_confusion.py public.pem)
```

Bash / zsh:

```sh
FORGED=$(python3 forge_confusion.py public.pem)
```

Optional arguments override the defaults (`student`, `admin`):

```fish
python3 forge_confusion.py public.pem <username> <role>
```

**Step 4: Replay the forged token**

```fish
curl -s localhost:8082/api/admin -H "Authorization: Bearer $FORGED"
# {"message":"admin panel","username":"student"}  -> 200
```

The complete live walkthrough is also in `demo.md`.

### 4.5 Automated Tests and Results

Run all tests:

```sh
go test ./... -v
go vet ./...
```

All **13 tests pass**; `go vet` reports no issues; `gofmt` reports no
formatting differences.

Security-relevant test coverage:

- Secure: valid token accepted; modified signature, wrong secret, expired
  token, and `alg: none` rejected.
- Vulnerable: `alg: none` role escalation accepted; weak-secret expired token
  accepted.
- Algorithm confusion: honest RS256 token validated; forged HS256 token signed
  with the public key accepted by `ValidateConfusable` and rejected by
  `ValidateRS256Strict`; wrong key bytes rejected.
- HTTP handlers: secure profile flow, missing token rejection, vulnerable admin
  forgery, and confusion-mode admin forgery.

#### Behavior comparison

| Scenario | Vulnerable mode | Secure mode | Confusion mode |
| --- | --- | --- | --- |
| Student logs in and opens `/api/admin` | `403` | `403` | `403` |
| `alg: none` admin token | `200` | `401` | `401` |
| Weak-secret HS256 admin token | `200` | `401` | `401` |
| Expired weak-secret HS256 token | `200` | `401` | `401` (wrong HMAC key) |
| Tampered signature | Rejected | `401` | Rejected |
| Honest RS256 token on `/api/profile` | N/A | N/A | `200` (`user`) |
| Forged HS256 token signed with public-key PEM | N/A | `401` | `200` (`admin`) |
| Forged confusion token checked by `ValidateRS256Strict` | N/A | N/A | Rejected |

The end-to-end confusion demo confirms:

```text
legit student token -> GET /api/admin  => 403 forbidden
forged admin token  -> GET /api/admin  => 200 {"message":"admin panel","username":"student"}
```

---

## V. Conclusion and Future Work

### 5.1 Conclusion

This project shows that cryptographic algorithms alone do not guarantee
security. The secure HS256 implementation and RSA signatures are not broken at
the primitive level; the failures come from verifier logic:

- accepting `alg: none`,
- choosing a weak shared secret,
- ignoring expiration,
- and letting attacker-controlled header data choose the verification
  algorithm.

The algorithm-confusion demonstration is especially instructive because the
attacker never obtains a private key or HMAC secret. The RSA public key is
public by design; it becomes a usable HMAC key only because a vulnerable
verifier blindly follows `alg`. Pinning the expected algorithm, separating keys
by purpose, and validating all security-relevant claims are essential parts of
correct JWT verification.

### 5.2 Limitations

- The vulnerable modes are intentionally insecure and must never be deployed.
- Demo credentials and the HS256 secret come from environment variables; a real
  system needs a user database, password hashing, and secret management.
- The RSA keypair is generated at process start, so tokens become invalid after
  a restart and there is no key rotation or revocation.
- The demo uses a single process without TLS, rate limiting, or persistent
  sessions.
- The strict `RS256` verifier is unit-tested but not exposed as a separate
  running server mode.

### 5.3 Future Work

- Add an `rs256` server mode that wires `ValidateRS256Strict` through the
  handler/middleware and enforces expiration, issuer, and audience.
- Add key rotation using explicit `kid` headers and a JWKS endpoint.
- Replace demo credentials with a database and hashed passwords.
- Add TLS, rate limiting, logout/revocation, and refresh-token handling.
- Add a browser UI control demonstrating the confusion forge flow.
- Add continuous integration to run `go test ./...`, `go vet ./...`, and
  formatting checks on every commit.

---

## VI. References

1. M. Jones, J. Bradley, and N. Sakimura, "JSON Web Token (JWT)," RFC 7519,
   May 2015. https://www.rfc-editor.org/rfc/rfc7519
2. M. Jones, J. Bradley, and N. Sakimura, "JSON Web Signature (JWS)," RFC 7515,
   May 2015. https://www.rfc-editor.org/rfc/rfc7515
3. M. Jones, "JSON Web Algorithms (JWA)," RFC 7518, May 2015.
   https://www.rfc-editor.org/rfc/rfc7518
4. K. Moriarty, B. Kaliski, and A. Rusch, "PKCS #1: RSA Cryptography
   Specifications Version 2.2," RFC 8017, November 2016.
   https://www.rfc-editor.org/rfc/rfc8017
5. H. Krawczyk, M. Bellare, and R. Canetti, "HMAC: Keyed-Hashing for Message
   Authentication," RFC 2104, February 1997.
   https://www.rfc-editor.org/rfc/rfc2104
6. National Institute of Standards and Technology, "Secure Hash Standard
   (SHS)," FIPS PUB 180-4, August 2015.
7. OWASP Cheat Sheet Series, "JSON Web Token (JWT) Cheat Sheet."
   https://cheatsheetseries.owasp.org/
