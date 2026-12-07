# breeze — agent notes

Breeze is the HTTP policy boundary between domain results and Stratus.
It is the only package allowed to know `siphon` and `stratus` together. It is
also the home of the SQLite `helm.SessionStore` adapter.

## Canonical composition

```nim
proc getUser(x: Exchange) {.passive.} =
  let id = Query[int](name: "id").get(x)
  let db = x.resolve(kDb)
  let u = db.query(users).where(users.id == id).findOne(User, db)
  x.respondJson(u)
```

- Data transformations are value-first.
- HTTP effects are Exchange-first.
- Separate the calculation from the effect: `let u = ...`; `x.respondJson(u)`.
- The handler ends in `respond` or `respondJson`.
- No `must`, no `unwrap`, no ad-hoc `case r` in the canonical path.

## Nimony 0.6.5 syntax note

Generic UFCS with brackets does **not** compile:

```nim
q.findOne[User](db)   # error: undeclared field
```

Use the typedesc form:

```nim
q.findOne(User, db)
q.findAll(User, db)
```

## What belongs here

Only glue that needs at least two of `vessel`, `stratus`, `siphon`,
`anchor` and `helm`:

- `DbError`/`DbFailure` -> `Fault` mapping;
- `respondJson(Result[T, DbError/DbFailure])`;
- `dep` (vessel + stratus);
- `session_store` (helm + siphon): `sqliteSessionStore`, `migrateSessions`,
  `openSessionsDb`;
- `auth` (oath + aegis + helm + stratus + vessel): principal binding,
  `requireAuth`/`requireRole`, browser login/logout, API token pairs;
- `auth_store` (oath + aegis + siphon): schema and SQLite adapters;
- `oauth` (stratus + oath/oauth + jot + httpclient): transport, provider
  presets and `OAuthConsumer`; it must not import `breeze/auth`;
- `oauth_routes` (stratus + anchor + oath/oauth): mountable routes; the
  consumer supplies session/token/UI and unlink CSRF/reauth;
- `oauth_store` (oath/oauth + siphon): SQLite state, device flow and external
  identities;
- `oauth/oath_consumer` (opt-in): the only OAuth module that imports
  `breeze/auth`;
- OAuth guide and pending items: `docs/oauth.md`;
- future validation, pagination and fault-observability policy.

## Session store

- `helm` owns the `SessionStore` contract and the payload; this package only
  persists the key + payload + timestamps.
- The payload is binary: bind it as BLOB. A TEXT column truncates at the
  first NUL.
- The MVP uses a dedicated `sessions.db` and one connection protected by a
  `Lock`. The per-lane pool is a documented follow-up.
- Do not add session policy (TTL, rotation, flash) here; that is helm.

## Auth modules

- `breeze/auth` and `breeze/auth_store` are opt-in. `import breeze` must not
  re-export them: a SQL-only app should not compile sigil/helm. OAuth is
  opt-in too; `breeze/oauth` must not import `breeze/auth` or `helm`.
- Call `validateAuthConfig` at boot. A bad TTL, an empty redirect location
  or a JWT key without issuer/audience is a startup error, not a 500 later.
- `authenticate` is permissive: no credential means no principal, not a 401.
  An invalid Bearer is a 401 and never falls back to the session.
- `loginBrowser` fails with `aeInternal` if sessions are not mounted or the
  session id regeneration fails. Do not report a successful login without a
  session.
- Guards are middlewares: mount them with `.around(...)`, not `.before(...)`.
  `before` takes a Handler and will not accept `requireAuth()`.
- Usage and phases: `docs/auth.md` and `docs/auth-roadmap.md`.
- Session reload checks `authVersion`; a mismatch destroys the session.
- `requireAuth`/`requireRole` read the policy bound by `authenticate`; the
  overloads take an explicit policy for a different subtree.
- 401 API responses carry `WWW-Authenticate: Bearer`; browser responses can
  redirect to `/login?next=...`. Never open-redirect: `next` is a path.
- Auth responses never get cached: `reject`, guards and `x.fail(AuthError)`
  set `Cache-Control: no-store`. Token responses must call `noStore(x)`.
- Handlers should end auth errors with `x.fail(e)` (the `AuthError` overload),
  not `x.fail(toFault(e))`, so the header is set once.
- CSRF stays in anchor and is mounted by the app on the browser subtree only.
- `auth_store` owns the schema, not the policy. It maps `DbError` to
  `AuthStoreError`/`GrantSourceError`; HTTP mapping stays in `breeze/auth`.
- The auth DB is separate from the session DB in the MVP. Do not point both
  stores at one connection with two locks.

## What does not belong here

- Generic Result combinators: use `tide`.
- Plain `respondJson` or `respondJson(Result[T, Fault])`: use `stratus`.
- Request extractors such as `get`: use `stratus`.
- `must`/`unwrap`: not part of the canonical API.
- SQL, router, DI, business logic.

## Review checklist

1. Does this helper need two of vessel/stratus/siphon/anchor/helm? If not,
   it is in the wrong package.
2. Is the subject clear? Data value-first; HTTP Exchange-first.
3. Does the handler end in one terminal action?
4. Did you avoid a second way to do the same thing?
5. Run `./run-tests.sh` and keep the composition test green.
