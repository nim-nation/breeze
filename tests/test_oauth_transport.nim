import std/[syncio, assertions, result, strutils, atomics, threadpool,
            ioring, httpserver, os]
import std/http/httpheaders
import vessel
import stratus/http
import stratus/serve
import oath/oauth
import breeze/oauth

{.feature: "assumeSync".}

var checks = 0
proc check(cond: bool; what: string) =
  inc checks
  if not cond:
    raiseAssert("FAIL: " & what)

var gPort = 0
var listening = 0
var clientDone = 0
var devicePolls = 0

proc awaitFlag(flag: var int; name: string) =
  let start = monoNow()
  while atomicLoad(flag, moAcquire) == 0:
    if millisUntil(monoNow(), start) > 10_000:
      break
  check(atomicLoad(flag, moAcquire) == 1, name & " finished")
  atomicStore(flag, 0, moRelease)

proc tokenHandler(x: Exchange) {.passive.} =
  if x.bodyText().contains("device_code"):
    inc devicePolls
    if devicePolls == 1:
      x.respond(json("{\"error\":\"authorization_pending\"}"))
    else:
      x.respond(json("{\"access_token\":\"device-token\"," &
                     "\"token_type\":\"bearer\"}"))
  else:
    check(x.bodyText().contains("code=abc"), "token exchange code")
    check(x.bodyText().contains("code_verifier=verifier"), "PKCE verifier")
    x.respond(json("{\"access_token\":\"provider-token\"," &
                   "\"token_type\":\"bearer\",\"scope\":\"read:user\"}"))

proc deviceHandler(x: Exchange) {.passive.} =
  x.respond(json("{\"device_code\":\"provider-device\"," &
                 "\"user_code\":\"ABCD-EFGH\"," &
                 "\"verification_uri\":\"https://example/device\"," &
                 "\"expires_in\":900,\"interval\":5}"))

proc userHandler(x: Exchange) {.passive.} =
  x.respond(json("{\"id\":42,\"login\":\"ada\"," &
                 "\"email\":null,\"avatar_url\":\"https://example/a\"}"))

proc emailsHandler(x: Exchange) {.passive.} =
  x.respond(json("[{\"email\":\"ada@example.com\"," &
                 "\"primary\":true,\"verified\":true}]"))

proc tokenErrorHandler(x: Exchange) {.passive.} =
  x.respond(json("{\"error\":\"invalid_grant\"}", 400))

proc token500Handler(x: Exchange) {.passive.} =
  x.respond(text("boom", 500))

proc redirectHandler(x: Exchange) {.passive.} =
  x.respond(redirect("http://127.0.0.1:" & $gPort & "/token", 302))

proc hugeHandler(x: Exchange) {.passive.} =
  var body = ""
  var i = 0
  while i < 300_000:
    body.add 'x'
    inc i
  x.respond(text(body))

proc userErrorHandler(x: Exchange) {.passive.} =
  x.respond(text("no", 401))

proc serverChain() {.passive.} =
  let app = stratus(newGraph()).mount("/", routes()
    .post("/token", tokenHandler)
    .post("/token-error", tokenErrorHandler)
    .post("/token-500", token500Handler)
    .post("/redirect", redirectHandler)
    .post("/huge", hugeHandler)
    .post("/device", deviceHandler)
    .get("/user", userHandler)
    .get("/user-error", userErrorHandler)
    .get("/emails", emailsHandler))
  var sealed: Sealed
  try:
    sealed = app.seal().need()
  except:
    quit "seal failed"
  var s = try: listenHttp(0'u16, sealed.tags) except ErrorCode: quit "listen"
  gPort = int(boundPort(s.fd))
  atomicStore(listening, 1, moRelease)
  var i = 0
  while i < 12:
    let c = s.accept()
    if c.isClosed:
      break
    submit(delay(serveConn(sealed, c, defaultConfig(0'u16))), -1)
    inc i
  s.close()

proc clientChain() {.passive.} =
  let base = "http://127.0.0.1:" & $gPort
  let p = OAuthProviderConfig(
    name: "github", clientId: "client", clientSecret: "secret",
    redirectUri: "https://app.example/oauth/github/callback",
    scopes: @["read:user", "user:email"],
    authorizeUrl: "https://github.com/login/oauth/authorize",
    tokenUrl: base & "/token", userinfoUrl: base & "/user",
    emailsUrl: base & "/emails", deviceCodeUrl: base & "/device",
    pkce: true, tokenAuthMethod: tamClientSecretPost,
    requireVerifiedEmail: true)
  let t = httpTransport(p)

  case t.exchangeCode("abc", "verifier")
  of Ok(tokens):
    check(tokens.accessToken == "provider-token", "token exchange")
    case t.fetchProfile(tokens.accessToken)
    of Ok(profile):
      check(profile.subject == "42", "profile subject")
      check(profile.email == "ada@example.com", "profile email")
      check(profile.emailVerified, "profile verified")
      check(profile.login == "ada", "profile login")
    of Err(e): check(false, "profile failed: " & $e.kind)
  of Err(e): check(false, "exchange failed: " & $e.kind)

  case t.deviceStart()
  of Ok(start):
    check(start.deviceCode == "provider-device", "device code")
    check(start.userCode == "ABCD-EFGH", "user code")
    check(start.interval == 5, "device interval")
  of Err(e): check(false, "device start: " & $e.kind)

  case t.devicePoll("provider-device")
  of Ok(poll): check(poll.kind == dpPending, "device pending")
  of Err(e): check(false, "device pending: " & $e.kind)
  case t.devicePoll("provider-device")
  of Ok(poll):
    check(poll.kind == dpAuthorized, "device authorized")
    check(poll.token.accessToken == "device-token", "device token")
  of Err(e): check(false, "device authorized: " & $e.kind)

  var errProv = p
  errProv.tokenUrl = base & "/token-error"
  case httpTransport(errProv).exchangeCode("abc", "verifier")
  of Ok(_): check(false, "OAuth error accepted")
  of Err(e): check(e.kind == oeProviderRejected, "OAuth error mapped")
  var err500 = p
  err500.tokenUrl = base & "/token-500"
  case httpTransport(err500).exchangeCode("abc", "verifier")
  of Ok(_): check(false, "HTTP 500 accepted")
  of Err(_): check(true, "HTTP 500 rejected")
  var redirectProv = p
  redirectProv.tokenUrl = base & "/redirect"
  case httpTransport(redirectProv).exchangeCode("abc", "verifier")
  of Ok(_): check(false, "redirect accepted")
  of Err(_): check(true, "redirect rejected")
  var hugeProv = p
  hugeProv.tokenUrl = base & "/huge"
  case httpTransport(hugeProv).exchangeCode("abc", "verifier")
  of Ok(_): check(false, "oversized body accepted")
  of Err(e): check(e.kind == oeProviderRejected, "oversized body rejected")
  var userErr = p
  userErr.userinfoUrl = base & "/user-error"
  case httpTransport(userErr).fetchProfile("token")
  of Ok(_): check(false, "userinfo 401 accepted")
  of Err(_): check(true, "userinfo 401 rejected")

  let badCfg = OAuthConfig(providers: @[p], stateTtlSeconds: 600,
                            deviceTtlSeconds: 900, defaultRole: "user",
                            redirectAllowlist: @["/"], secureCookies: true)
  case validateOAuthConfig(badCfg)
  of Ok(_): check(false, "http URLs accepted in production config")
  of Err(_): check(true, "http URLs rejected in production config")

  let noSecret = githubProvider("id", "",
    "https://app.example/oauth/github/callback")
  let noSecretCfg = OAuthConfig(providers: @[noSecret], stateTtlSeconds: 600,
                                deviceTtlSeconds: 900, defaultRole: "user",
                                redirectAllowlist: @["/"], secureCookies: true)
  case validateOAuthConfig(noSecretCfg)
  of Ok(_): check(false, "missing client secret accepted")
  of Err(_): check(true, "missing client secret rejected")

  let duplicateCfg = OAuthConfig(providers: @[p, p], stateTtlSeconds: 600,
                                 deviceTtlSeconds: 900, defaultRole: "user",
                                 redirectAllowlist: @["/"], secureCookies: true)
  case validateOAuthConfig(duplicateCfg)
  of Ok(_): check(false, "duplicate provider accepted")
  of Err(_): check(true, "duplicate provider rejected")
  let badAllow = OAuthConfig(providers: @[p], stateTtlSeconds: 600,
                             deviceTtlSeconds: 900, defaultRole: "user",
                             redirectAllowlist: @["//evil.com"],
                             secureCookies: true)
  case validateOAuthConfig(badAllow)
  of Ok(_): check(false, "external allowlist accepted")
  of Err(_): check(true, "external allowlist rejected")

  let gl = gitlabProvider("id", "secret",
    "https://app.example/oauth/gitlab/callback")
  check(gl.deviceCodeUrl == "https://gitlab.com/oauth/authorize_device",
        "GitLab device endpoint")
  check(gl.scopes.len == 1 and gl.scopes[0] == "read_user",
        "GitLab scope")
  let gt = giteaProvider("https://gitea.example/", "id", "secret",
    "https://app.example/oauth/gitea/callback")
  check(gt.tokenUrl == "https://gitea.example/login/oauth/access_token",
        "Gitea token URL")
  check(gt.deviceCodeUrl.len == 0, "Gitea has no device flow")

  atomicStore(clientDone, 1, moRelease)

proc main() =
  initIoRing()
  submit(delay(serverChain()), 0)
  let start = monoNow()
  while atomicLoad(listening, moAcquire) == 0:
    if millisUntil(monoNow(), start) > 5000:
      break
  check(atomicLoad(listening, moAcquire) == 1, "listener started")
  submit(delay(clientChain()), 1)
  awaitFlag(clientDone, "client")

  # SecretBox roundtrip and config validation are value-level too.
  var key = newSeq[byte](32)
  case newSecretBox(key)
  of Ok(box):
    case box.seal("secret", "aad")
    of Ok(sealed):
      case box.open(sealed, "aad")
      of Ok(plain): check(plain == "secret", "secret box roundtrip")
      of Err(e): check(false, "secret box open: " & $e.kind)
    of Err(e): check(false, "secret box seal: " & $e.kind)
  of Err(e): check(false, "secret box: " & $e.kind)

  let limiter = inMemoryRateLimiter()
  case limiter.hit("key", 60, 1, 100)
  of Ok(v): check(v, "limiter allows first hit")
  of Err(e): check(false, "limiter: " & $e.kind)
  case limiter.hit("key", 60, 1, 101)
  of Ok(v): check(not v, "limiter blocks second hit")
  of Err(e): check(false, "limiter block: " & $e.kind)

  echo "ok: " & $checks & " checks"

main()