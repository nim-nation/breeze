import std/[syncio, assertions, result, strutils, times]
import std/http/httpmsg
import vessel
import stratus
import helm
import anchor
import sigil
import aegis
import oath
import breeze/auth

{.feature: "assumeSync".}

var checks = 0
proc check(cond: bool; what: string) =
  inc checks
  if not cond:
    raiseAssert("FAIL: " & what)

type Fake = ref object
  rows: seq[UserRecord]
  roles: seq[(string, string)]   # subject, role

proc fakeStore(f: Fake): UserStore =
  UserStore(
    byEmail: proc (email: string): Result[UserRecord, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].email == email:
          return ok[UserRecord, AuthStoreError](f.rows[i])
        inc i
      result = err[UserRecord, AuthStoreError](authStoreError(aseNotFound)),
    byPublicId: proc (publicId: string):
        Result[UserRecord, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].publicId == publicId:
          return ok[UserRecord, AuthStoreError](f.rows[i])
        inc i
      result = err[UserRecord, AuthStoreError](authStoreError(aseNotFound)),
    create: proc (publicId, email, passwordHash: string):
        Result[UserRecord, AuthStoreError] {.closure.} =
      result = ok[UserRecord, AuthStoreError](
        UserRecord(publicId: publicId, email: email,
                   passwordHash: passwordHash, status: userStatusActive,
                   authVersion: 1)),
    setPassword: proc (publicId, passwordHash: string):
        Result[bool, AuthStoreError] {.closure.} =
      result = ok[bool, AuthStoreError](true),
    updatePasswordHash: proc (publicId, passwordHash: string):
        Result[bool, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].publicId == publicId:
          f.rows[i].passwordHash = passwordHash
          return ok[bool, AuthStoreError](true)
        inc i
      result = ok[bool, AuthStoreError](false),
    setStatus: proc (publicId, status: string):
        Result[bool, AuthStoreError] {.closure.} =
      result = ok[bool, AuthStoreError](true),
    bumpAuthVersion: proc (publicId: string):
        Result[int64, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].publicId == publicId:
          inc f.rows[i].authVersion
          return ok[int64, AuthStoreError](f.rows[i].authVersion)
        inc i
      result = err[int64, AuthStoreError](authStoreError(aseNotFound)))

proc fakeGrants(f: Fake): GrantSource =
  GrantSource(
    rolesFor: proc (subject, scope: string):
        Result[seq[string], GrantSourceError] {.closure.} =
      var roles: seq[string] = @[]
      var i = 0
      while i < f.roles.len:
        if f.roles[i][0] == subject:
          roles.add f.roles[i][1]
        inc i
      result = ok[seq[string], GrantSourceError](roles))

proc req(meth, path: string; headers: seq[Header] = @[]): Request =
  Request(meth: meth, methodTag: TagId(0'u32), path: path, query: "",
          headers: headers, body: "", peer: "127.0.0.1")

proc newX(r: Request): Exchange =
  newExchange(r, resolver(newGraph()), newHttpTags())

let cfgPassword = PasswordConfig(iterations: 1000, saltLen: 16, keyLen: 32)
var hasher = PasswordHasher()
case newPasswordHasher(cfgPassword)
of Ok(h): hasher = h
of Err(e): raiseAssert("hasher")

var encoded = ""
case hasher.hash("correct horse")
of Ok(h): encoded = h
of Err(e): raiseAssert("hash")

let fake = Fake(rows: @[UserRecord(id: 1, publicId: "usr_ada",
  email: "ada@example.com", passwordHash: encoded,
  status: userStatusActive, emailVerified: true, authVersion: 1)],
  roles: @[("usr_ada", "user")])
let users = fakeStore(fake)
let grants = fakeGrants(fake)
let key = hmacKey("a secret of at least 32 bytes long!!")
let cfg = authConfig(users, grants, key, "app", "api",
                     policy = uaFault())

case validateAuthConfig(cfg)
of Ok(_): check(true, "valid config")
of Err(e): raiseAssert("valid config rejected: " & e)

case validateAuthConfig(authConfig(users, grants, key, "app", "api",
                                   accessTtlSeconds = 0))
of Ok(_): check(false, "zero TTL config accepted")
of Err(_): check(true, "zero TTL config rejected")

case validateAuthConfig(authConfig(users, grants, key, "app", "api",
                                   policy = uaRedirect("")))
of Ok(_): check(false, "empty redirect accepted")
of Err(_): check(true, "empty redirect rejected")

case validateAuthConfig(authConfig(users, grants, key, "app", "api",
                                   policy = uaRedirect("https://evil.test")))
of Ok(_): check(false, "absolute redirect accepted")
of Err(_): check(true, "absolute redirect rejected")

case validateAuthConfig(authConfig(users, grants, hmacKey("short"),
                                   "", ""))
of Ok(_): check(false, "short key with empty issuer accepted")
of Err(_): check(true, "JWT config validated")

case validateAuthConfig(authConfig(users, grants, hmacKey("short"),
                                   "app", "api"))
of Ok(_): check(false, "short JWT key accepted")
of Err(_): check(true, "short JWT key rejected")


# --- Bearer path -----------------------------------------------------------

var admin = newPrincipal("usr_ada").withRoles(@["admin"])
admin.scope = "org:1"
admin.authVersion = 1
let now = toUnix(getTime())
var accessToken = ""
case signAccess(admin, key, accessConfig("app", "api"), now)
of Ok(t): accessToken = t.token
of Err(e): raiseAssert("signAccess")

var seen = ""
proc meHandler(x: Exchange) {.passive.} =
  let p = x.principal()
  if x.isAnswered: return
  seen = p.publicId & "|" & p.scope
  x.respond("ok")

let chainAuth = chain(meHandler, @[authenticate(cfg)])

let x1 = newX(req("GET", "/me",
  @[Header(name: "Authorization", value: "Bearer " & accessToken)]))
chainAuth(x1)
check(x1.pending.status == 200, "bearer responds")
check(seen == "usr_ada|org:1", "bearer binds principal")

let x2 = newX(req("GET", "/me",
  @[Header(name: "Authorization", value: "Bearer nope")]))
chainAuth(x2)
check(x2.pending.status == 401, "invalid bearer is 401")
check(x2.pending.headers.get("WWW-Authenticate") == "Bearer",
      "bearer challenge header")
check(x2.pending.headers.get("Cache-Control") == "no-store",
      "auth responses are not cached")

proc publicHandler(x: Exchange) {.passive.} =
  x.respond("public")

let publicChain = chain(publicHandler, @[authenticate(cfg)])
let x3 = newX(req("GET", "/me"))
publicChain(x3)
check(x3.pending.status == 200, "anonymous public route passes")
check(seen == "usr_ada|org:1", "public route does not rebind")

# --- Guards ----------------------------------------------------------------

let guards = chain(meHandler, @[authenticate(cfg), requireAuth(),
                                requireRole("admin")])
let x4 = newX(req("GET", "/me"))
guards(x4)
check(x4.pending.status == 401, "requireAuth cuts anonymous")

let x5 = newX(req("GET", "/me",
  @[Header(name: "Authorization", value: "Bearer " & accessToken)]))
guards(x5)
check(x5.pending.status == 200, "admin role passes")

let userCfg = authConfig(users, grants, key, "app", "api",
                         policy = uaFault())
var userToken = ""
case signAccess(newPrincipal("usr_ada").withRoles(@["user"]), key,
                accessConfig("app", "api"), now)
of Ok(t): userToken = t.token
of Err(e): raiseAssert("signAccess user")
let userGuards = chain(meHandler, @[authenticate(userCfg),
                                    requireRole("admin")])
let x6 = newX(req("GET", "/me",
  @[Header(name: "Authorization", value: "Bearer " & userToken)]))
userGuards(x6)
check(x6.pending.status == 403, "missing role is 403")
check(x6.pending.headers.get("Cache-Control") == "no-store",
      "403 is not cached")

# --- Browser session path --------------------------------------------------

# loginBrowser without the session middleware is a wiring error.
let detached = newX(req("POST", "/login"))
case loginBrowser(detached, cfg, "ada@example.com", "correct horse", hasher)
of Ok(_): check(false, "login without sessions accepted")
of Err(e): check(e.kind == aeInternal, "login without sessions rejected")

let sessions = newMemoryStore()
let sessionCfg = developmentSessionConfig()
let browser = chain(meHandler, @[withSessions(sessions, sessionCfg),
                                 authenticate(cfg)])

var loginBound = false
proc loginHandler(x: Exchange) {.passive.} =
  case loginBrowser(x, cfg, "ada@example.com", "correct horse", hasher)
  of Ok(p):
    loginBound = x.hasPrincipal()
    x.respond("hi " & p.publicId)
  of Err(e): x.fail(e)

let loginChain = chain(loginHandler, @[withSessions(sessions, sessionCfg),
                                        authenticate(cfg)])
let x7 = newX(req("POST", "/login"))
loginChain(x7)
check(x7.pending.status == 200, "browser login responds")
check(loginBound, "login binds the principal for the same request")
let setCookie = x7.pending.headers.get("Set-Cookie")
check(setCookie.len > 0, "login sets a cookie")
var cookie = setCookie
let semi = cookie.find(';')
if semi >= 0:
  cookie = cookie[0 ..< semi]

let x8 = newX(req("GET", "/me", @[Header(name: "Cookie", value: cookie)]))
browser(x8)
check(x8.pending.status == 200, "session authenticates")
check(seen == "usr_ada|", "session binds principal")

let x9 = newX(req("GET", "/me"))
publicChain(x9)
check(x9.pending.status == 200, "no session is still public")

# Logout destroys the session; the next request is anonymous.
var logoutCleared = false
proc logoutHandler(x: Exchange) {.passive.} =
  discard logoutBrowser(x)
  logoutCleared = not x.hasPrincipal()
  x.respond("bye")

let logoutChain = chain(logoutHandler, @[withSessions(sessions, sessionCfg),
                                          authenticate(cfg)])
let x10 = newX(req("POST", "/logout",
  @[Header(name: "Cookie", value: cookie)]))
logoutChain(x10)
check(x10.pending.status == 200, "logout responds")
check(logoutCleared, "logout clears the request principal")
let x11 = newX(req("GET", "/me", @[Header(name: "Cookie", value: cookie)]))
browser(x11)
check(x11.pending.status == 401, "old cookie no longer binds")
check(seen == "usr_ada|", "seen unchanged after logout")

# A new login without scope must not inherit the previous scope key.
proc scopedLoginHandler(x: Exchange) {.passive.} =
  case loginBrowser(x, cfg, "ada@example.com", "correct horse", hasher,
                    scope = "org:1")
  of Ok(_): x.respond("scoped")
  of Err(e): x.fail(toFault(e))

let scopedChain = chain(scopedLoginHandler,
  @[withSessions(sessions, sessionCfg), authenticate(cfg)])
let xs1 = newX(req("POST", "/login"))
scopedChain(xs1)
var scopedCookie = xs1.pending.headers.get("Set-Cookie")
let semiScoped = scopedCookie.find(';')
if semiScoped >= 0:
  scopedCookie = scopedCookie[0 ..< semiScoped]
let xs2 = newX(req("GET", "/me", @[Header(name: "Cookie", value: scopedCookie)]))
browser(xs2)
check(seen == "usr_ada|org:1", "scoped login sets scope")

# Same session cookie, login again without a scope.
let xs3 = newX(req("POST", "/login",
  @[Header(name: "Cookie", value: scopedCookie)]))
loginChain(xs3)
var clearedCookie = xs3.pending.headers.get("Set-Cookie")
let semiCleared = clearedCookie.find(';')
if semiCleared >= 0:
  clearedCookie = clearedCookie[0 ..< semiCleared]
let xs4 = newX(req("GET", "/me", @[Header(name: "Cookie", value: clearedCookie)]))
browser(xs4)
check(seen == "usr_ada|", "global login clears previous scope")

# A password/version bump invalidates the browser session on the next request.
let xv1 = newX(req("POST", "/login"))
loginChain(xv1)
var cookie2 = xv1.pending.headers.get("Set-Cookie")
let semi2 = cookie2.find(';')
if semi2 >= 0:
  cookie2 = cookie2[0 ..< semi2]
let xv2 = newX(req("GET", "/me", @[Header(name: "Cookie", value: cookie2)]))
browser(xv2)
check(xv2.pending.status == 200, "fresh session authenticates")
fake.rows[0].authVersion = 2
let xv3 = newX(req("GET", "/me", @[Header(name: "Cookie", value: cookie2)]))
browser(xv3)
check(xv3.pending.status == 401, "stale session version is destroyed")

# --- Redirect policy -------------------------------------------------------

let redirectCfg = authConfig(users, grants, key, "app", "api",
                             policy = uaRedirect("/login"))
let redirectChain = chain(meHandler, @[authenticate(redirectCfg),
                                       requireAuth()])
let x12 = newX(req("GET", "/app"))
redirectChain(x12)
check(x12.pending.status == 303, "redirect policy status")
check(x12.pending.headers.get("Location") == "/login?next=%2Fapp",
      "redirect keeps next")

# --- Token pair ------------------------------------------------------------

var pairs = 0
let x13 = newX(req("GET", "/pair"))
discard x13
echo "ok: " & $checks & " checks"