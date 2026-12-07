import std/[syncio, assertions, result, strutils, json]
import std/http/httpmsg
import jot/parse
import jot/dom
import vessel
import stratus/http
import siphon
import oath
import oath/oauth
import breeze/auth_store
import breeze/oauth
import breeze/oauth_store
import breeze/oauth_routes

{.feature: "assumeSync".}

var checks = 0
proc check(cond: bool; what: string) =
  inc checks
  if not cond:
    raiseAssert("FAIL: " & what)

proc mustAuth(): AuthDb =
  case openAuthDb(":memory:")
  of Ok(a): result = a
  of Err(e): raiseAssert("auth db: " & $e)

proc mustBox(): SecretBox =
  var key = newSeq[byte](32)
  case newSecretBox(key)
  of Ok(b): result = b
  of Err(e): raiseAssert("box: " & $e.kind)

type
  FakeTransport = ref object
    profile: OAuthProfile
    deviceStartResult: ProviderDeviceStart
    polls: seq[DevicePoll]
    pollAt: int
    exchangeCalls: int

proc transport(t: FakeTransport): OAuthTransport =
  OAuthTransport(
    exchangeCode: proc (code, verifier: string):
        Result[TokenSet, OAuthError] {.closure.} =
      inc t.exchangeCalls
      result = ok[TokenSet, OAuthError](TokenSet(accessToken: "provider")),
    fetchProfile: proc (token: string): Result[OAuthProfile, OAuthError] {.closure.} =
      result = ok[OAuthProfile, OAuthError](t.profile),
    deviceStart: proc (): Result[ProviderDeviceStart, OAuthError] {.closure.} =
      result = ok[ProviderDeviceStart, OAuthError](t.deviceStartResult),
    devicePoll: proc (deviceCode: string): Result[DevicePoll, OAuthError] {.closure.} =
      if t.pollAt < t.polls.len:
        result = ok[DevicePoll, OAuthError](t.polls[t.pollAt])
        inc t.pollAt
      else:
        result = ok[DevicePoll, OAuthError](DevicePoll(kind: dpPending)))

type
  Recorder = ref object
    authenticated: int
    linkRequired: int
    deviceAuthorized: int
    kind: ResolutionKind
    subject: string
    current: string

proc consumer(r: Recorder): OAuthConsumer =
  OAuthConsumer(
    currentUser: proc (x: Exchange): Result[string, OAuthError] {.closure.} =
      result = ok[string, OAuthError](r.current),
    onAuthenticated: proc (x: Exchange; res: OAuthResult):
        Result[bool, OAuthError] {.closure.} =
      inc r.authenticated
      r.kind = res.resolution.kind
      r.subject = res.profile.subject
      x.respond(text("authenticated"))
      result = ok[bool, OAuthError](true),
    onLinkRequired: proc (x: Exchange; profile: OAuthProfile;
                          redirectAfter: string):
        Result[bool, OAuthError] {.closure.} =
      inc r.linkRequired
      r.subject = profile.subject
      x.respond(text("link required"))
      result = ok[bool, OAuthError](true),
    onDeviceAuthorized: proc (x: Exchange; res: OAuthResult):
        Result[bool, OAuthError] {.closure.} =
      inc r.deviceAuthorized
      r.kind = res.resolution.kind
      r.subject = res.profile.subject
      x.respond(text("device tokens"))
      result = ok[bool, OAuthError](true))

# A device store without the interval wait, so the route test is fast.
type FakeDevices = ref object
  rows: seq[DeviceFlow]

proc fakeDevices(): DeviceFlowStore =
  let f = FakeDevices(rows: @[])
  result = DeviceFlowStore(
    create: proc (d: DeviceFlow): Result[bool, OAuthStoreError] {.closure.} =
      f.rows.add d
      result = ok[bool, OAuthStoreError](true),
    byDeviceHash: proc (h: string): Result[DeviceFlow, OAuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].deviceHash == h:
          return ok[DeviceFlow, OAuthStoreError](f.rows[i])
        inc i
      result = err[DeviceFlow, OAuthStoreError](oauthStoreError(oseNotFound)),
    beginPoll: proc (h: string; now: int64): Result[DeviceFlow, OAuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].deviceHash == h:
          if f.rows[i].consumedAt != 0:
            return err[DeviceFlow, OAuthStoreError](oauthStoreError(oseReused))
          f.rows[i].lastPollAt = now
          return ok[DeviceFlow, OAuthStoreError](f.rows[i])
        inc i
      result = err[DeviceFlow, OAuthStoreError](oauthStoreError(oseNotFound)),
    updateInterval: proc (h: string; interval: int64; now: int64):
        Result[bool, OAuthStoreError] {.closure.} =
      result = ok[bool, OAuthStoreError](true),
    complete: proc (h: string; status: string; now: int64):
        Result[bool, OAuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].deviceHash == h:
          f.rows[i].status = status
          f.rows[i].consumedAt = now
          return ok[bool, OAuthStoreError](true)
        inc i
      result = ok[bool, OAuthStoreError](false),
    purge: proc (now: int64): Result[int, OAuthStoreError] {.closure.} =
      result = ok[int, OAuthStoreError](0))

let a = mustAuth()
case migrateAuth(a)
of Ok(_): discard
of Err(e): raiseAssert("migrate auth: " & $e)
let odb = wrapOAuthDb(a.db)
case migrateOAuth(odb)
of Ok(_): discard
of Err(e): raiseAssert("migrate oauth: " & $e)

let users: UserStore = sqliteUserStore(a)
let identities: ExternalIdentityStore = sqliteExternalIdentityStore(odb)
let states: OAuthStateStore = sqliteOAuthStateStore(odb)
let devices: DeviceFlowStore = fakeDevices()
let box: SecretBox = mustBox()

let gh = githubProvider("client", "secret", "https://app.example/oauth/github/callback")
let gl = gitlabProvider("client2", "secret2", "https://app.example/oauth/gitlab/callback")
let cfg = OAuthConfig(providers: @[gh, gl], stateTtlSeconds: 600,
                      deviceTtlSeconds: 900, defaultRole: "user",
                      redirectAllowlist: @["/settings", "/settings/connections"],
                      secureCookies: false)
let fake = FakeTransport(
  profile: OAuthProfile(provider: "github", subject: "42",
                        email: "ada@example.com", emailVerified: true,
                        login: "ada"),
  deviceStartResult: ProviderDeviceStart(
    deviceCode: "provider-device", userCode: "ABCD-EFGH",
    verificationUri: "https://example/device", expiresIn: 900, interval: 5),
  polls: @[], pollAt: 0, exchangeCalls: 0)
let rec = Recorder(current: "")
let rt = OAuthRuntime(
  config: cfg,
  providers: @[
    OAuthProviderRuntime(config: gh, transport: transport(fake)),
    OAuthProviderRuntime(config: gl, transport: transport(fake))],
  users: users, identities: identities, states: states, devices: devices,
  box: box, audit: noopAudit(), limiter: noopLimiter(),
  consumer: consumer(rec))

let g = newGraph()
let tags = newHttpTags()
let app = stratus(g).mount("/oauth", oauthRoutes(rt))

proc sealOrDie(app: App): Sealed =
  case app.seal()
  of Ok(s): result = s
  of Err(e): raiseAssert("seal: " & $e)

let sealed = sealOrDie(app)

proc drive(meth, path, query: string; body = ""; cookie = ""): Exchange =
  var headers: Headers = @[]
  if cookie.len > 0:
    headers.add("Cookie", cookie)
  let req = Request(meth: meth, methodTag: TagId(0'u32), path: path,
                    query: query, headers: headers, body: body,
                    peer: "127.0.0.1")
  let x: Exchange = newExchange(req, resolver(g), tags)
  sealed.dispatch(x)
  return x

proc setCookieState(x: Exchange): string =
  result = ""
  let header = x.pending.headers.get("Set-Cookie")
  let prefix = "oauth-state="
  if header.startsWith(prefix):
    let rest = header[prefix.len ..< header.len]
    let semi = rest.find(';')
    result = if semi >= 0: rest[0 ..< semi] else: rest

# Web start.
let start = drive("GET", "/oauth/github/start", "next=/settings")
check(start.pending.status == 302, "start redirect")
let state = setCookieState(start)
check(state.len == 43, "state cookie")
let location = start.pending.headers.get("Location")
check(location.startsWith("https://github.com/login/oauth/authorize?"),
      "authorize url")
check(location.contains("code_challenge="), "pkce challenge")

# Callback creates a passwordless account and calls the consumer.
let callback = drive("GET", "/oauth/github/callback",
                     "code=abc&state=" & state, cookie = "oauth-state=" & state)
check(callback.pending.status == 200, "callback ok")
check(callback.pending.data == "authenticated", "consumer answer")
check(rec.authenticated == 1, "consumer called")
check(rec.kind == rkCreated, "account created")
check(rec.subject == "42", "profile subject")
case users.byEmail("ada@example.com")
of Ok(u):
  check(u.passwordHash.len == 0, "passwordless")
  check(u.emailVerified, "verified")
of Err(e): raiseAssert("user: " & $e.detail)
case identities.byUser(rec.current)
of Ok(_): discard
of Err(_): discard

# Missing cookie is login CSRF and must fail before consuming.
let start2 = drive("GET", "/oauth/github/start", "next=/settings")
let state2 = setCookieState(start2)
let bad = drive("GET", "/oauth/github/callback", "code=abc&state=" & state2)
check(bad.pending.status == 401, "missing state cookie rejected")

# External next is rejected.
let ext = drive("GET", "/oauth/github/start", "next=//evil.com")
check(ext.pending.status == 422, "external next rejected")

# Existing local email requires an explicit link.
discard users.create("usr_local", "local@example.com", "hash")
fake.profile = OAuthProfile(provider: "github", subject: "99",
                            email: "local@example.com", emailVerified: true,
                            login: "local")
let start3 = drive("GET", "/oauth/github/start", "next=/settings")
let state3 = setCookieState(start3)
let linked = drive("GET", "/oauth/github/callback",
                   "code=abc&state=" & state3, cookie = "oauth-state=" & state3)
check(linked.pending.status == 200, "link required answer")
check(linked.pending.data == "link required", "link required text")
check(rec.linkRequired == 1, "link required called")
check(rec.authenticated == 1, "no auto-link")

# Explicit link from an authenticated session.
rec.current = "usr_local"
fake.profile = OAuthProfile(provider: "gitlab", subject: "g1",
                            email: "local@example.com", emailVerified: true,
                            login: "local")
let linkStart = drive("GET", "/oauth/gitlab/link/start",
                      "next=/settings/connections")
check(linkStart.pending.status == 302, "link start redirect")
let linkState = setCookieState(linkStart)
let linkDone = drive("GET", "/oauth/gitlab/callback",
                     "code=abc&state=" & linkState,
                     cookie = "oauth-state=" & linkState)
check(linkDone.pending.status == 200, "link callback")
check(rec.kind == rkLinked, "linked resolution")
check(rec.authenticated == 2, "link consumer called")

# Device flow: start and poll.
fake.deviceStartResult = ProviderDeviceStart(
  deviceCode: "provider-device", userCode: "ABCD-EFGH",
  verificationUri: "https://example/device", expiresIn: 900, interval: 5)
let devStart = drive("POST", "/oauth/device/start", "provider=github")
check(devStart.pending.status == 200, "device start")
var tree = parseJsonLimited(devStart.pending.data, maxDepth = 16)
check(not hasError(tree), "device start json")
let deviceCode = tree.root{"device_code"}.getStr
check(deviceCode.len == 43, "device handle")

fake.polls = @[DevicePoll(kind: dpPending)]
let pending = drive("POST", "/oauth/device/poll", "",
                    body = "{\"device_code\":\"" & deviceCode & "\"}")
check(pending.pending.status == 200, "device pending")
check(pending.pending.data.contains("pending"), "pending body")

fake.profile = OAuthProfile(provider: "github", subject: "dev-1",
                            email: "dev@example.com", emailVerified: true,
                            login: "dev")
fake.polls = @[DevicePoll(kind: dpAuthorized,
                          token: TokenSet(accessToken: "provider"))]
fake.pollAt = 0
let authorized = drive("POST", "/oauth/device/poll", "",
                       body = "{\"device_code\":\"" & deviceCode & "\"}")
check(authorized.pending.status == 200, "device authorized")
check(authorized.pending.data == "device tokens", "device consumer answer")
check(rec.deviceAuthorized == 1, "device consumer called")
check(rec.kind == rkCreated, "device created account")
let invalidPoll = drive("POST", "/oauth/device/poll", "", body = "{}")
check(invalidPoll.pending.status == 422, "missing device code rejected")
let unknownPoll = drive("POST", "/oauth/device/poll", "",
                        body = "{\"device_code\":\"unknown\"}")
check(unknownPoll.pending.status == 401, "unknown device code rejected")

# Device denied and expired are terminal statuses, not store errors.
fake.polls = @[DevicePoll(kind: dpDenied)]
fake.pollAt = 0
let devDeniedStart = drive("POST", "/oauth/device/start", "provider=github")
var deniedTree = parseJsonLimited(devDeniedStart.pending.data, maxDepth = 16)
let deniedCode = deniedTree.root{"device_code"}.getStr
let deniedPoll = drive("POST", "/oauth/device/poll", "",
                       body = "{\"device_code\":\"" & deniedCode & "\"}")
check(deniedPoll.pending.status == 200, "device denied status")
check(deniedPoll.pending.data.contains("denied"), "device denied body")
fake.polls = @[DevicePoll(kind: dpExpired)]
fake.pollAt = 0
let devExpiredStart = drive("POST", "/oauth/device/start", "provider=github")
var expiredTree = parseJsonLimited(devExpiredStart.pending.data, maxDepth = 16)
let expiredCode = expiredTree.root{"device_code"}.getStr
let expiredPoll = drive("POST", "/oauth/device/poll", "",
                        body = "{\"device_code\":\"" & expiredCode & "\"}")
check(expiredPoll.pending.status == 200, "device expired status")
check(expiredPoll.pending.data.contains("expired"), "device expired body")

# Callback provider error is generic and does not consume the state.
let start4 = drive("GET", "/oauth/github/start", "next=/settings")
let state4 = setCookieState(start4)
let providerError = drive("GET", "/oauth/github/callback",
                          "error=access_denied&state=" & state4,
                          cookie = "oauth-state=" & state4)
check(providerError.pending.status == 401, "provider error rejected")

# Link start requires an authenticated session.
rec.current = ""
let anonymousLink = drive("GET", "/oauth/github/link/start", "next=/settings")
check(anonymousLink.pending.status == 401, "anonymous link rejected")

# Unlink is allowed when the account still has a password; a foreign
# identity is rejected.
rec.current = "usr_local"
let unlink = drive("POST", "/oauth/gitlab/unlink", "subject=g1")
check(unlink.pending.status == 200, "unlink ok: " & $unlink.pending.status & " " & unlink.pending.data)
check(unlink.pending.data.contains("true"), "unlink body")
discard users.create("usr_other", "other2@example.com", "hash")
let foreignIdentity = ExternalIdentity(
  provider: "gitlab", subject: "g2", userPublicId: "usr_other",
  email: "other2@example.com", emailVerified: true, login: "other",
  avatarUrl: "", createdAt: 0, lastLoginAt: 0)
case identities.link(foreignIdentity)
of Ok(_): discard
of Err(e): raiseAssert("foreign link: " & e.detail)
let foreign = drive("POST", "/oauth/gitlab/unlink", "subject=g2")
check(foreign.pending.status == 409, "foreign unlink rejected")

# A denying limiter turns start into 429.
let denyLimiter = RateLimiter(hit: proc (key: string; windowSeconds, limit: int;
    now: int64): Result[bool, OAuthError] {.closure.} =
  result = ok[bool, OAuthError](false))
rt.limiter = denyLimiter
let limited = drive("GET", "/oauth/github/start", "next=/settings")
check(limited.pending.status == 429, "rate limit status")
rt.limiter = noopLimiter()

echo "ok: " & $checks & " checks"