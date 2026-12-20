# JWT Security Demo

A Go web application for demonstrating how JSON Web Tokens (JWTs) work, how
common implementation mistakes allow privilege escalation, and how secure
verification prevents those attacks.

The project compares three server modes: a **secure** HS256 implementation, an
intentionally **vulnerable** implementation, and an **algorithm-confusion**
mode that demonstrates an `RS256 → HS256` public-key attack. It includes a
browser demo, a command-line walkthrough, automated tests, and a full project
report.

## Introduction

JWTs are widely used for stateless authentication. A server signs a token
containing claims such as `username` and `role`, and later verifies the
signature before trusting those claims. The cryptographic primitives can be
sound while the verifier logic is fatally flawed if it trusts attacker-controlled
header fields, uses a weak secret, or skips required claim checks.

This project implements a small login API with two users and protects an
`/api/profile` endpoint and an admin-only `/api/admin` endpoint. By running the
same API in different modes, you can see a normal `student` user become `admin`
through JWT implementation bugs, then see the same attempts rejected by the
secure implementation.

## What This Project Demonstrates

- Accepting unsigned tokens with `alg: none`
- Signing tokens with a weak, guessable HMAC secret
- Failing to validate token expiration
- Algorithm confusion: forging an `HS256` token using an RSA public key as the HMAC secret
- Secure HS256 verification with algorithm pinning and full claim validation

## How It Works

1. The client sends credentials to `POST /api/login`.
2. The server validates the credentials and issues a signed JWT.
3. The client sends the token in `Authorization: Bearer <token>`.
4. Middleware verifies the token according to the active server mode and stores the verified identity in the request context.
5. `/api/admin` checks that the verified role is `admin`.

The tokens are signed, not encrypted. Anyone can read the Base64URL payload;
security depends on the signature and correct verification.

### System Architecture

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

### Server Modes

| Mode | Signing | Verification behavior |
| --- | --- | --- |
| `secure` (default) | HS256 with a ≥32-byte secret | Pins HS256 and validates signature, issuer, audience, expiry, issued-at, username, and role |
| `vulnerable` | Weak HS256 secret `"secret"` | Accepts `alg: none`, weak HS256, and ignores expiration |
| `confusion` | RS256 with an RSA keypair | Trusts the token `alg` header; `HS256` tokens are verified using the RSA public key PEM as the HMAC secret |

### Demo Users

| Username | Password | Role |
| --- | --- | --- |
| `student` | value of `DEMO_PASSWORD` | `user` |
| `admin` | value of `ADMIN_PASSWORD` | `admin` |

## Project Structure

```text
cmd/server/main.go                  HTTP server and mode selection
internal/handler/                   Login, profile, admin, and public-key handlers
internal/middleware/                Bearer token check and verifier routing
internal/token/token.go             Secure HS256 issue/validate and shared helpers
internal/token/vuln.go              Intentionally vulnerable verifier
internal/token/algconfusion.go      RSA keypair, RS256, and confusion attack/fix
internal/token/*_test.go            Automated tests
web/                                Browser demo client
forge_confusion.py                  Python script for the confusion attack
forge_vulnerable.py                 Python script generating the Demo 1 forged tokens
demo.md                             Step-by-step live demo guide
docs/report.md                      Full cryptography project report
```

## Requirements

- Go 1.27 or newer (`go.mod` specifies Go 1.27.4)
- Python 3 (standard library only, for `forge_confusion.py` and `forge_vulnerable.py`)
- `curl` and a browser for the demo

Main Go dependency:

- `github.com/golang-jwt/jwt/v5 v5.3.0`

## Installation

```sh
git clone https://github.com/MySlongVeryLong/Cryptography_final_project.git
cd Cryptography_final_project
go mod download
```

Verify the project builds and tests pass:

```sh
go test ./...
```

## Usage

Run each server from the repository root. The `env` command form works in
fish, bash, and zsh.

```sh
# Secure mode — http://localhost:8080
env DEMO_PASSWORD=demo ADMIN_PASSWORD=admin-pass JWT_SECRET=demo-only-secret-at-least-32-bytes-long ADDR=:8080 go run ./cmd/server

# Vulnerable mode — http://localhost:8081
env MODE=vulnerable DEMO_PASSWORD=demo ADMIN_PASSWORD=admin-pass ADDR=:8081 go run ./cmd/server

# Algorithm-confusion mode — http://localhost:8082
env MODE=confusion DEMO_PASSWORD=demo ADMIN_PASSWORD=admin-pass ADDR=:8082 go run ./cmd/server
```

In secure mode, `JWT_SECRET` is required and must be at least 32 bytes. The
other modes do not require it.

### Example Login

```sh
curl -s -X POST http://localhost:8080/api/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"student","password":"demo"}'
```

Response:

```json
{"token":"<JWT>"}
```

Use the token:

```sh
curl -s http://localhost:8080/api/profile \
  -H "Authorization: Bearer <token>"
```

## Demo Guide

Three different forged tokens are used in this demo. They come from different places:

| Forged token | Where it comes from | Why it works |
| --- | --- | --- |
| `alg: none` admin token | Constructed by `forge_vulnerable.py` (or by hand) | Vulnerable mode trusts `alg: none` and requires no signature |
| Weak-secret admin token | Generated by `forge_vulnerable.py` with HS256 using the known secret `secret` | Vulnerable mode uses a guessable secret and ignores expiration |
| Confusion admin token | Generated at runtime by `forge_confusion.py` from `/api/pubkey` | Verifier trusts `alg: HS256` and uses the RSA public key PEM as the HMAC secret |

None of these tokens are returned by `/api/login`. The login endpoint only
returns the server's normal token for the user who logged in.

### Demo 1: Vulnerable mode (`alg: none`)

Start vulnerable mode on port `8081`, open `http://localhost:8081`, and log in
as `student` / `demo`. Then open the browser console and run:

```js
token = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VybmFtZSI6InN0dWRlbnQiLCJyb2xlIjoiYWRtaW4ifQ.";
document.getElementById("profileBtn").click();
```

This token is written directly in the snippet. It is not from the server. Its
parts are:

- Header: `{"alg":"none","typ":"JWT"}`
- Payload: `{"username":"student","role":"admin"}`
- Signature: empty

### How the Demo 1 tokens are forged

Generate both tokens locally with:

```sh
python3 forge_vulnerable.py
```

Output:

```text
alg:none token:    eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VybmFtZSI6InN0dWRlbnQiLCJyb2xlIjoiYWRtaW4ifQ.
weak-secret token: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VybmFtZSI6InN0dWRlbnQiLCJyb2xlIjoiYWRtaW4iLCJleHAiOjF9.nDhjbNCt0CHpxnyfyzuGzxnPKbhXKq9AI7ZB0bb2xFc
```

How they are built:

1. **`alg: none` token** — Base64URL-encode the header and payload without
   padding, join them with a dot, and leave the signature empty (trailing dot):
   `base64url(header).base64url(payload).`
2. **Weak-secret token** — use `alg: HS256` with payload
   `{"username":"student","role":"admin","exp":1}`. Compute
   `HMAC-SHA256(key="secret", message=header.payload)`, Base64URL-encode the
   signature, and append it.

`forge_vulnerable.py` performs exactly these steps.

Click **Admin panel**: vulnerable mode accepts the unsigned admin token and
returns `200 {"message":"admin panel","username":"student"}`. The same
token on secure mode returns `401`.

Weak-secret token (generated by `forge_vulnerable.py`; `exp: 1` is expired, but
vulnerable mode ignores it):

```text
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VybmFtZSI6InN0dWRlbnQiLCJyb2xlIjoiYWRtaW4iLCJleHAiOjF9.nDhjbNCt0CHpxnyfyzuGzxnPKbhXKq9AI7ZB0bb2xFc
```

### Demo 2: Algorithm confusion (`RS256 → HS256`)

Start confusion mode on port `8082`.

**Step 1 — Normal login (optional starting point):** log in as `student` /
`demo` and confirm `/api/admin` returns `403`. That token is the server's
normal user token; it is not the forged token.

**Step 2 — Fetch the server's public key:**

```fish
curl -s localhost:8082/api/pubkey -o public.pem
```

**Step 3 — Generate the forged admin token:**

The RSA keypair is generated fresh when the server starts, so the forged token
cannot be a fixed string in this README. `forge_confusion.py` creates it at
runtime using only `public.pem`:

```fish
set FORGED (python3 forge_confusion.py public.pem)
```

In bash/zsh, use `FORGED=$(python3 forge_confusion.py public.pem)` instead.

What the script does:

```text
header  = base64url({"alg":"HS256","typ":"JWT"})
payload = base64url({"username":"student","role":"admin"})
input   = header + "." + payload
sig     = base64url(HMAC-SHA256(key=public.pem bytes, message=input))
token   = input + "." + sig
```

It prints the new token; the shell stores it in `FORGED`. The forged token is
not obtained from `/api/login` — it is created locally from the public key.

**Step 4 — Replay the forged token:**

```fish
curl -s localhost:8082/api/admin -H "Authorization: Bearer $FORGED"
```

Expected: `200 {"message":"admin panel","username":"student"}`.

The vulnerability works because the verifier trusts the token's `alg` header.
When the header says `HS256`, it reuses the exact RSA public-key PEM bytes as
the HMAC secret. The attacker has those public bytes, so they can compute the
same signature without the private key. The fix, `ValidateRS256Strict`, pins
the expected algorithm to `RS256`.

See [demo.md](demo.md) for the complete walkthrough and
[docs/report.md](docs/report.md) for the cryptography report.

## Testing

```sh
go test ./... -v
go vet ./...
```

The test suite includes 13 tests covering secure token validation, `alg: none`,
weak-secret forgery, expiration, modified signatures, algorithm confusion, and
HTTP handler behavior.

## Security Notice

The `vulnerable` and `confusion` modes are intentionally insecure and exist only
for education. Never deploy them. The demo uses environment-provided credentials
and an ephemeral RSA keypair, and does not include TLS, persistence, or key
rotation.
