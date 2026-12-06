## Auth demo: browser session + API Bearer on the same app.
##
##   nimony c -o:bin/auth examples/auth/main.nim
##   ./bin/auth
##
## API:
##   curl -s -X POST localhost:18090/api/login \
##     -H 'Content-Type: application/json' \
##     -d '{"email":"ada@example.com","password":"correct horse"}'
##   curl -s localhost:18090/api/me -H "Authorization: Bearer $ACCESS"
##   curl -s -X POST localhost:18090/api/refresh \
##     -H 'Content-Type: application/json' \
##     -d "{\"refresh_token\":\"$REFRESH\"}"
##
## Browser (CSRF is mounted on /app only):
##   curl -c /tmp/auth.jar -s localhost:18090/app/csrf
##   TOKEN=$(curl -b /tmp/auth.jar -c /tmp/auth.jar -s localhost:18090/app/csrf)
##   curl -i -b /tmp/auth.jar -X POST localhost:18090/app/login \
##     -H "X-XSRF-TOKEN: $TOKEN" -H "Origin: http://localhost:18090" \
##     -d 'email=ada@example.com&password=correct%20horse'
##   curl -b /tmp/auth.jar -s localhost:18090/app/me

import std/[assertions, envvars, result, strutils, syncio, times, uri]
import vessel
import stratus
import jot
import jot/[build, dom, parse]
import anchor
import helm
import sigil
import aegis
import oath
import breeze/auth
import breeze/auth_store
import breeze/session_store
import siphon

{.feature: "assumeSync".}

proc devKeys(): CookieKeys =
  let configured = keysFromEnv()
  case validateKeys(configured)
  of Ok(_): result = configured
  of Err(_):
    var raw: seq[byte] = @[]
    var i = 0
    while i < 32:
      raw.add byte(i + 1)
      inc i
    result = CookieKeys(current: raw, previous: @[])

proc mustAuthDb(): AuthDb =
  case openAuthDb("auth.db")
  of Ok(a): result = a
  of Err(e): raiseAssert("open auth.db: " & $e)

proc mustSessions(): Db =
  case openSessionsDb("sessions.db")
  of Ok(db): result = db
  of Err(e): raiseAssert("open sessions.db: " & $e)

proc mustHasher(): PasswordHasher =
  # Production defaults: PBKDF2-HMAC-SHA256, 600k iterations.
  case newPasswordHasher()
  of Ok(h): result = h
  of Err(e): raiseAssert("hasher: " & $e.detail)

let authDb = mustAuthDb()
case migrateAuth(authDb)
of Ok(_): discard
of Err(e): raiseAssert("migrate auth: " & $e)

let sessionDb = mustSessions()
case migrateSessions(sessionDb)
of Ok(_): discard
of Err(e): raiseAssert("migrate sessions: " & $e)

let users = sqliteUserStore(authDb)
let refresh = sqliteRefreshStore(authDb)
let grants = sqliteGrantStore(authDb)
let hasher = mustHasher()
let sessions = sqliteSessionStore(sessionDb)

let secret = getEnv("AUTH_JWT_KEY")
let key = hmacKey(if secret.len >= 32: secret
                  else: "development-only key: set AUTH_JWT_KEY")

let authCfg = authConfig(users, grants, key, "auth-demo", "auth-demo-api")

case validateAuthConfig(authCfg)
of Ok(_): discard
of Err(e): raiseAssert("auth config: " & e)

proc seedDemo() =
  ## One demo account with both roles. Registration is idempotent here.
  case users.byEmail("ada@example.com")
  of Ok(_): discard
  of Err(_):
    case registerUser(authDb, "ada@example.com", "correct horse", hasher)
    of Ok(u):
      discard authDb.db.exec(Statement(
        sql: "INSERT INTO user_roles (user_id, role_id, scope) " &
             "SELECT ?, id, '' FROM roles WHERE name = 'admin'",
        params: @[toDb(u.id)]))
    of Err(e):
      echo "seed failed: ", e.detail

seedDemo()

proc portFromEnv(): uint16 =
  let s = getEnv("STRATUS_PORT")
  if s.len == 0: return 18090'u16
  try: result = uint16(parseInt(s))
  except: result = 18090'u16

let port = portFromEnv()
let csrfCfg = developmentCsrfConfig(devKeys(), "http://localhost:" & $port)

proc jsonField(x: Exchange; name: string): string =
  result = ""
  var tree = parseJsonLimited(x.bodyText(), maxDepth = 16)
  if hasError(tree): return
  let n = tree.root{name}
  if kind(n) == JString: result = getStr(n)

proc formField(body, name: string): string =
  result = ""
  for part in body.split('&'):
    let kv = part.split('=', maxsplit = 1)
    if kv.len == 2 and kv[0] == name:
      try: return decodeUrl(kv[1])
      except: return kv[1]
  result = ""

proc pairJson(pair: TokenPair): string =
  let b = initJsonBuilder()
  b.objectStart()
  b.keyStart("access_token"); b.put(pair.accessToken); b.keyEnd()
  b.keyStart("refresh_token"); b.put(pair.refreshToken); b.keyEnd()
  b.keyStart("token_type"); b.put(pair.tokenType); b.keyEnd()
  b.keyStart("expires_at"); b.put(int(pair.expiresAt)); b.keyEnd()
  b.keyStart("refresh_expires_at"); b.put(int(pair.refreshExpiresAt)); b.keyEnd()
  b.objectEnd()
  result = $b.finish()

proc tokenResponse(x: Exchange; pair: TokenPair) =
  noStore(x)
  x.respond(json(pairJson(pair)))

proc meJson(p: Principal): string =
  let b = initJsonBuilder()
  b.objectStart()
  b.keyStart("public_id"); b.put(p.publicId); b.keyEnd()
  b.keyStart("scope"); b.put(p.scope); b.keyEnd()
  b.keyStart("roles")
  b.arrayStart()
  for role in p.roles:
    b.put(role)
  b.arrayEnd()
  b.keyEnd()
  b.objectEnd()
  result = $b.finish()

proc apiLogin(x: Exchange) {.passive.} =
  let email = jsonField(x, "email")
  let password = jsonField(x, "password")
  case loginApi(authCfg, refresh, email, password, hasher, toUnix(getTime()))
  of Ok(pair): tokenResponse(x, pair)
  of Err(e): x.fail(e)

proc apiRefresh(x: Exchange) {.passive.} =
  let presented = jsonField(x, "refresh_token")
  case refreshApi(authCfg, refresh, presented, toUnix(getTime()))
  of Ok(pair): tokenResponse(x, pair)
  of Err(e): x.fail(e)

proc apiLogout(x: Exchange) {.passive.} =
  discard revokeRefresh(refresh, jsonField(x, "refresh_token"),
                        toUnix(getTime()))
  x.respond(empty(204))

proc apiMe(x: Exchange) {.passive.} =
  let p = x.principal()
  if x.isAnswered: return
  x.respond(json(meJson(p)))

proc browserLogin(x: Exchange) {.passive.} =
  let email = formField(x.bodyText(), "email")
  let password = formField(x.bodyText(), "password")
  case loginBrowser(x, authCfg, email, password, hasher)
  of Ok(p): x.respond(text("hello " & p.publicId))
  of Err(e): x.fail(e)

proc browserLogout(x: Exchange) {.passive.} =
  discard logoutBrowser(x)
  x.respond(text("bye"))

proc browserMe(x: Exchange) {.passive.} =
  let p = x.principal()
  if x.isAnswered: return
  x.respond(text(meJson(p)))

proc browserAdmin(x: Exchange) {.passive.} =
  x.respond(text("admin area"))

proc showCsrf(x: Exchange) {.passive.} =
  x.respond(text(csrfToken(x)))

let app = stratus(newGraph())
  .around(withSessions(sessions, developmentSessionConfig()))
  .around(authenticate(authCfg))
  .mount("/api", routes()
    .post("/login").handle(apiLogin)
    .post("/refresh").handle(apiRefresh)
    .post("/logout").handle(apiLogout)
    .get("/me").around(requireAuth()).handle(apiMe))
  .mount("/app", routes()
    .around(csrfMiddleware(csrfCfg))
    .get("/csrf").handle(showCsrf)
    .post("/login").handle(browserLogin)
    .post("/logout").handle(browserLogout)
    .get("/me").around(requireAuth(uaRedirect("/login"))).handle(browserMe)
    .get("/admin").around(requireRole("admin", uaRedirect("/login")))
      .handle(browserAdmin))

proc main() {.passive, raises.} =
  case validateCsrfConfig(csrfCfg)
  of Ok(_): discard
  of Err(e):
    echo "csrf config: ", e.detail
    quit 1
  echo "auth demo on http://localhost:", port
  run(app, defaultConfig(port))

try:
  main()
except:
  echo "server failed"