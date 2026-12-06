# Auth example

A single app with both consumers:

- `/api/*` uses Bearer access tokens plus rotating opaque refresh tokens.
- `/app/*` uses the helm session (cookie) and CSRF on mutations.

The demo registers `ada@example.com` / `correct horse` with the `user` and
`admin` roles on first start. Databases: `auth.db` and `sessions.db`.

## Run

```sh
nimony c -o:bin/auth examples/auth/main.nim
./bin/auth
```

## API

```sh
PAIR=$(curl -s -X POST localhost:18090/api/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","password":"correct horse"}')

ACCESS=$(echo "$PAIR" | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')
REFRESH=$(echo "$PAIR" | sed -n 's/.*"refresh_token":"\([^"]*\)".*/\1/p')

curl -s localhost:18090/api/me -H "Authorization: Bearer $ACCESS"
# {"public_id":"usr_...","scope":"","roles":["admin","user"]}

curl -s -X POST localhost:18090/api/refresh \
  -H 'Content-Type: application/json' \
  -d "{\"refresh_token\":\"$REFRESH\"}"

curl -s -X POST localhost:18090/api/logout \
  -H 'Content-Type: application/json' \
  -d "{\"refresh_token\":\"$REFRESH\"}"

curl -i localhost:18090/api/me
# 401 plus WWW-Authenticate: Bearer
```

## Browser

CSRF is required on the browser subtree, so fetch a token first:

```sh
curl -c /tmp/auth.jar -s localhost:18090/app/csrf >/dev/null
TOKEN=$(curl -b /tmp/auth.jar -c /tmp/auth.jar -s localhost:18090/app/csrf)

curl -i -b /tmp/auth.jar -c /tmp/auth.jar -X POST \
  localhost:18090/app/login \
  -H "X-XSRF-TOKEN: $TOKEN" \
  -H "Origin: http://localhost:18090" \
  --data 'email=ada@example.com&password=correct%20horse'

curl -b /tmp/auth.jar -s localhost:18090/app/me
curl -b /tmp/auth.jar -s localhost:18090/app/admin
curl -i -b /tmp/auth.jar -X POST localhost:18090/app/logout \
  -H "X-XSRF-TOKEN: $TOKEN" -H "Origin: http://localhost:18090"
```

The cookie (`sid` in development, `__Host-sid` in production) is HttpOnly;
the browser never holds a JWT. `loginBrowser` regenerates the session id
before writing the identity.