# JWT Security Demo — Project Report

## Goal

Learn how JSON Web Tokens (JWTs) work, demonstrate how a normal user can gain the `admin` role through bad JWT checks, and show how to fix them.

## Background

A JWT is a signed token made of three Base64URL parts: header, payload, and signature. After login the server gives the client a token. The token contains claims such as:

```json
{"username":"student","role":"user"}
```

The client sends the token in the `Authorization: Bearer <token>` header. JWTs are signed, not encrypted: anyone can read the payload, but the signature should stop anyone from changing it.

## Problem

This demo has two users: `student` (`user` role) and `admin` (`admin` role). A normal user should not be able to reach `/api/admin`.

Common JWT implementation mistakes let them escalate to admin:

1. **`alg: none`** — trusting the token header lets an attacker remove the signature and set `role: admin`.
2. **Weak secret keys** — if the HMAC secret is short or guessable (here `secret`), an attacker can sign their own `admin` token.
3. **Missing claim checks** — if expiry is not checked, old tokens keep working.

## Solution

Secure mode:

- Requires an HMAC secret of at least 32 bytes.
- Pins the algorithm to HS256 in both the key lookup and parser options.
- Validates signature, issuer, audience, expiration, and issued-at time.
- Validates that `role` is either `user` or `admin` and requires a username.
- Protects `/api/admin` by checking `role == "admin"`.
- Uses constant-time credential comparison, body-size limits, and strict JSON decoding.

## Vulnerable vs. secure behavior

| Action | Vulnerable mode | Secure mode |
| --- | --- | --- |
| Student logs in and opens `/api/admin` | `403 forbidden` | `403 forbidden` |
| Student sends `alg: none` token with `role: admin` | `200 admin panel` | `401 unauthorized` |
| Forged token signed with weak secret `secret` | `200 admin panel` | `401 unauthorized` |
| Expired forged token | `200 admin panel` | `401 unauthorized` |
| Modified signature | Rejected | Rejected |

Attack tests live in `internal/token/token_test.go` and `internal/handler/handler_test.go`.

## Running

Secure mode (`http://localhost:8080`):

```sh
DEMO_PASSWORD=demo ADMIN_PASSWORD=admin-pass \
JWT_SECRET="$(openssl rand -hex 32)" ADDR=:8080 go run ./cmd/server
```

Vulnerable mode (`http://localhost:8081`):

```sh
MODE=vulnerable DEMO_PASSWORD=demo ADMIN_PASSWORD=admin-pass \
ADDR=:8081 go run ./cmd/server
```

Open both in browser tabs. Log in as `student` / `demo`, then replace the token with the forged admin token from the README and click **Admin panel**.

Edit `internal/token/vuln.go` to see the three vulnerable checks.

## Related cryptographic concepts

- **Hashing** — SHA-256 turns any input into a fixed-size digest.
- **HMAC** — HMAC-SHA256 combines a secret key with SHA-256; HS256 uses this for JWTs.
- **Digital signatures** — asymmetric algorithms such as RS256 or ES256 use a private key to sign and a public key to verify.
- **Symmetric vs. asymmetric keys** — HS256 uses one shared secret; RS256/ES256 use a key pair. The server must pin the expected algorithm to prevent algorithm-confusion attacks.

## Motivation

JWT bugs are common in real applications. Strong cryptography still fails when the server trusts attacker-controlled headers, uses weak keys, or skips role and claim checks.
