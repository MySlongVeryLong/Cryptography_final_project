# JWT session demo

This project currently includes a minimal, signed JWT session flow. It uses one
demo credential pair from environment variables; it does not include user
registration or persistent accounts.

Set the demo credentials and a random secret of at least 32 bytes, then start
the server:

```sh
export DEMO_USERNAME=student
export DEMO_PASSWORD='change-this-demo-password'
export JWT_SECRET="$(openssl rand -hex 32)"
go run ./cmd/server
```

Log in to receive a 15-minute token:

```sh
curl -X POST http://localhost:8080/api/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"student","password":"change-this-demo-password"}'
```

Send the returned token to the protected profile endpoint:

```sh
curl http://localhost:8080/api/profile \
  -H 'Authorization: Bearer <token>'
```

The session token uses HS256 and requires a valid signature, issuer, audience,
issued-at time, and expiration. Keep the demo local; vulnerable-token examples
and registration are not implemented yet.