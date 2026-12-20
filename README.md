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
demo.md                             Step-by-step live demo guide
docs/report.md                      Full cryptography project report
```

## Requirements

- Go 1.27 or newer (`go.mod` specifies Go 1.27.4)
- Python 3 (standard library only, for `forge_confusion.py`)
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

### 1. Vulnerable mode (`alg: none`)

Start vulnerable mode on port `8081`, open `http://localhost:8081`, log in as
`student` / `demo`, then run this in the browser console:

```js
token = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VybmFtZSI6InN0dWRlbnQiLCJyb2xlIjoiYWRtaW4ifQ.";
document.getElementById("profileBtn").click();
```

Click **Admin panel**: vulnerable mode accepts the unsigned token and returns
`200 {"message":"admin panel","username":"student"}`. The same token on secure
mode returns `401`.

### 2. Algorithm confusion (`RS256 → HS256`)

Start confusion mode on port `8082`. Log in as `student` / `demo`, then:

```fish
# Fetch the RSA public key
curl -s localhost:8082/api/pubkey -o public.pem

# Forge an HS256 admin token using the public key as the HMAC secret
set FORGED (python3 forge_confusion.py public.pem)

# Replay the forged token
curl -s localhost:8082/api/admin -H "Authorization: Bearer $FORGED"
```

Expected: `200 {"message":"admin panel","username":"student"}`.

In bash/zsh, use `FORGED=$(python3 forge_confusion.py public.pem)` instead of
`set`.

The vulnerability works because the verifier trusts the token's `alg` header.
When the header says `HS256`, it reuses the RSA public-key PEM bytes as the HMAC
secret. The attacker has those public bytes, so they can compute the same
signature without the private key. The fix, `ValidateRS256Strict`, pins the
expected algorithm to `RS256`.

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
