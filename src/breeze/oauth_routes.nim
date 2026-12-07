## breeze/oauth_routes — the HTTP surface of OAuth2.
##
## The routes are mountable: mount them under `/oauth` or `/auth/oauth`.
## They validate state/PKCE, call the core and hand the result to
## `OAuthConsumer`. They never create a session or issue an app token.

import std/[result, strutils, json, times, uri]
import std/crypto/hmac
import jot/parse
import jot/dom
import stratus/http
import anchor/cookies
import anchor/http
import oath
import oath/oauth
import ./oauth

type
  OAuthRouteConfig* = object
    stateCookie*: string
    stateMaxAge*: int
    stateLimitPerMinute*: int
    deviceLimitPerMinute*: int

func defaultOAuthRouteConfig*(secure: bool): OAuthRouteConfig =
  OAuthRouteConfig(
    stateCookie: if secure: "__Host-oauth-state" else: "oauth-state",
    stateMaxAge: 600, stateLimitPerMinute: 20, deviceLimitPerMinute: 5)

proc nowUnix(): int64 =
  toUnix(getTime())

proc sameSecret(a, b: string): bool =
  if a.len != b.len:
    return false
  var x = newSeq[byte](a.len)
  var y = newSeq[byte](b.len)
  var i = 0
  while i < a.len:
    x[i] = byte(ord(a[i]))
    y[i] = byte(ord(b[i]))
    inc i
  result = constantTimeEquals(x, y)

proc jsonQuote(s: string): string =
  result = "\""
  var i = 0
  while i < s.len:
    case s[i]
    of '"': result.add "\\\""
    of '\\': result.add "\\\\"
    of '\n': result.add "\\n"
    of '\r': result.add "\\r"
    of '\t': result.add "\\t"
    else: result.add s[i]
    inc i
  result.add "\""

proc noStore*(x: Exchange) =
  x.pending.headers.setHeader("Cache-Control", "no-store")

proc toFault*(e: OAuthError): Fault =
  ## Generic outcomes only: no token, code, provider detail or email in the
  ## response.
  case e.kind
  of oeStateInvalid, oeStateExpired, oeStateReused, oeStateMismatch,
     oePkceInvalid, oeProviderRejected, oeProfileIncomplete,
     oeEmailMissing, oeEmailUnverified:
    unauthenticated("oauth")
  of oeEmailConflict, oeIdentityConflict, oeLinkRequired:
    conflict("oauth account")
  of oeLastCredential:
    invalid("oauth", "last credential")
  of oeRateLimited:
    tooMany(1000)
  of oeProviderUnavailable, oeInternal:
    internal("oauth")

proc failOAuth*(x: Exchange; e: OAuthError) =
  noStore(x)
  x.fail(toFault(e))

proc finishConsumer(x: Exchange; r: Result[bool, OAuthError]) =
  case r
  of Ok(ok):
    if not ok:
      x.fail(internal("oauth consumer"))
    elif not x.isAnswered:
      x.fail(internal("consumer did not answer"))
  of Err(e):
    failOAuth(x, e)

proc stateCookieConfig(rt: OAuthRuntime; cfg: OAuthRouteConfig): CookieConfig =
  CookieConfig(name: cfg.stateCookie, path: "/", domain: "",
               secure: rt.config.secureCookies, httpOnly: true,
               sameSite: ssLax, maxAge: cfg.stateMaxAge)

proc setStateCookie(x: Exchange; rt: OAuthRuntime; cfg: OAuthRouteConfig;
                    value: string) =
  x.setCookie(stateCookieConfig(rt, cfg), value)

proc clearStateCookie(x: Exchange; rt: OAuthRuntime; cfg: OAuthRouteConfig) =
  x.deleteCookie(stateCookieConfig(rt, cfg))

proc stateCookie(x: Exchange; cfg: OAuthRouteConfig): string =
  result = cookies(x).get(cfg.stateCookie)

proc audit(rt: OAuthRuntime; x: Exchange; provider, subject, user,
           kind: string) =
  if rt.audit != nil:
    discard rt.audit.record(OAuthEvent(
      at: nowUnix(), provider: provider,
      subjectHash: (if subject.len > 0: hashToken(subject) else: ""),
      userPublicId: user, kind: kind,
      ipHash: (if x.req.peer.len > 0: hashToken(x.req.peer) else: ""),
      detail: ""))

proc allow(rt: OAuthRuntime; key: string; limit: int; x: Exchange): bool =
  if rt.limiter == nil:
    return true
  case rt.limiter.hit(key, 60, limit, nowUnix())
  of Ok(v):
    if not v:
      x.fail(tooMany(1000))
    result = v
  of Err(e):
    failOAuth(x, e)
    result = false

proc currentUser(rt: OAuthRuntime; x: Exchange): Result[string, OAuthError] =
  if rt.consumer == nil or rt.consumer.currentUser == nil:
    return err[string, OAuthError](
      oauthError(oeInternal, "consumer has no currentUser"))
  result = rt.consumer.currentUser(x)

proc providerAt(rt: OAuthRuntime; name: string): int =
  result = providerIndex(rt, name)

proc safeNext(rt: OAuthRuntime; x: Exchange; fallback = "/"): string =
  var next = x.queryParam("next")
  if next.len == 0:
    next = fallback
  if not safeLocalPath(next, rt.config.redirectAllowlist):
    x.fail(invalid("next", "must be a local path"))
    return ""
  result = next

proc authorizeUrl(p: OAuthProviderConfig; state, challenge: string): string =
  var params: seq[(string, string)] = @[
    ("client_id", p.clientId), ("redirect_uri", p.redirectUri),
    ("response_type", "code"), ("scope", p.scopes.join(" ")),
    ("state", state)]
  if p.pkce:
    params.add ("code_challenge", challenge)
    params.add ("code_challenge_method", "S256")
  result = p.authorizeUrl & "?" & encodeQuery(params)

# --------------------------------------------------------------- handlers --

proc startHandler(rt: OAuthRuntime; cfg: OAuthRouteConfig): Handler =
  result = proc (x: Exchange) {.passive, closure.} =
    noStore(x)
    let name = x.pathParam("provider")
    let idx = providerAt(rt, name)
    if idx < 0:
      x.fail(notFound("oauth provider"))
      return
    if not allow(rt, "oauth:start:" & x.req.peer & ":" & name,
                 cfg.stateLimitPerMinute, x):
      return
    let next = safeNext(rt, x)
    if next.len == 0:
      return
    case beginLogin(name, next, rt.states, nowUnix(),
                    rt.config.stateTtlSeconds)
    of Err(e): failOAuth(x, e)
    of Ok(s):
      setStateCookie(x, rt, cfg, s.state)
      audit(rt, x, name, "", "", "start")
      x.respond(redirect(authorizeUrl(rt.providers[idx].config, s.state,
                                      s.codeChallenge), 302))

proc callbackHandler(rt: OAuthRuntime; cfg: OAuthRouteConfig): Handler =
  result = proc (x: Exchange) {.passive, closure.} =
    noStore(x)
    let name = x.pathParam("provider")
    let idx = providerAt(rt, name)
    if idx < 0:
      x.fail(notFound("oauth provider"))
      return
    if not allow(rt, "oauth:callback:" & x.req.peer & ":" & name,
                 cfg.stateLimitPerMinute, x):
      return
    let presented = x.queryParam("state")
    let stored = stateCookie(x, cfg)
    if presented.len == 0 or stored.len == 0 or not sameSecret(presented, stored):
      clearStateCookie(x, rt, cfg)
      audit(rt, x, name, "", "", "state_mismatch")
      failOAuth(x, oauthError(oeStateMismatch))
      return
    if x.queryParam("error").len > 0:
      clearStateCookie(x, rt, cfg)
      audit(rt, x, name, "", "", "provider_error")
      failOAuth(x, oauthError(oeProviderRejected, "provider error"))
      return
    case consumeState(rt.states, presented, name, nowUnix())
    of Err(e):
      clearStateCookie(x, rt, cfg)
      failOAuth(x, e)
    of Ok(state):
      clearStateCookie(x, rt, cfg)
      case finishLogin(state, x.queryParam("code"),
                       rt.providers[idx].transport)
      of Err(e): failOAuth(x, e)
      of Ok(profile):
        if state.mode == "link":
          case currentUser(rt, x)
          of Err(e): failOAuth(x, e)
          of Ok(uid):
            if uid.len == 0 or uid != state.userPublicId:
              failOAuth(x, oauthError(oeIdentityConflict, "wrong user"))
              return
            case linkIdentity(profile, uid, rt.users, rt.identities,
                              nowUnix())
            of Err(e): failOAuth(x, e)
            of Ok(identity):
              audit(rt, x, name, profile.subject, uid, "linked")
              var user = UserRecord()
              case rt.users.byPublicId(uid)
              of Ok(u): user = u
              of Err(_): discard
              let outcome = OAuthResult(profile: profile,
                resolution: AccountResolution(kind: rkLinked, user: user,
                                              identity: identity),
                redirectAfter: state.redirectAfter)
              finishConsumer(x, rt.consumer.onAuthenticated(x, outcome))
        else:
          case resolveAccount(profile, rt.users, rt.identities,
                              rt.config.defaultRole, nowUnix())
          of Err(e): failOAuth(x, e)
          of Ok(res):
            let outcome = OAuthResult(profile: profile, resolution: res,
                                  redirectAfter: state.redirectAfter)
            if res.kind == rkLinkRequired:
              audit(rt, x, name, profile.subject, "", "link_required")
              finishConsumer(x, rt.consumer.onLinkRequired(
                x, profile, state.redirectAfter))
            else:
              audit(rt, x, name, profile.subject, res.user.publicId,
                    (if res.kind == rkCreated: "created" else: "login"))
              finishConsumer(x, rt.consumer.onAuthenticated(x, outcome))

proc linkStartHandler(rt: OAuthRuntime; cfg: OAuthRouteConfig): Handler =
  result = proc (x: Exchange) {.passive, closure.} =
    noStore(x)
    let name = x.pathParam("provider")
    let idx = providerAt(rt, name)
    if idx < 0:
      x.fail(notFound("oauth provider"))
      return
    if not allow(rt, "oauth:link:" & x.req.peer & ":" & name,
                 cfg.stateLimitPerMinute, x):
      return
    case currentUser(rt, x)
    of Err(e): failOAuth(x, e)
    of Ok(uid):
      if uid.len == 0:
        x.fail(unauthenticated("oauth link"))
        return
      let next = safeNext(rt, x, "/settings/connections")
      if next.len == 0:
        return
      case beginLogin(name, next, rt.states, nowUnix(),
                      rt.config.stateTtlSeconds, mode = "link",
                      userPublicId = uid)
      of Err(e): failOAuth(x, e)
      of Ok(s):
        setStateCookie(x, rt, cfg, s.state)
        audit(rt, x, name, "", uid, "link_start")
        x.respond(redirect(authorizeUrl(rt.providers[idx].config, s.state,
                                        s.codeChallenge), 302))

proc unlinkHandler(rt: OAuthRuntime; cfg: OAuthRouteConfig): Handler =
  ## CSRF and reauthentication are the consumer's middleware; this handler
  ## enforces the last-credential rule and performs the delete.
  result = proc (x: Exchange) {.passive, closure.} =
    noStore(x)
    let name = x.pathParam("provider")
    let subject = x.queryParam("subject")
    case currentUser(rt, x)
    of Err(e): failOAuth(x, e)
    of Ok(uid):
      if uid.len == 0:
        x.fail(unauthenticated("oauth unlink"))
        return
      case unlinkIdentity(name, subject, uid, rt.users, rt.identities)
      of Err(e): failOAuth(x, e)
      of Ok(found):
        audit(rt, x, name, subject, uid, "unlink")
        x.respond(json("{\"ok\":" & (if found: "true" else: "false") & "}"))

proc deviceStartHandler(rt: OAuthRuntime; cfg: OAuthRouteConfig): Handler =
  result = proc (x: Exchange) {.passive, closure.} =
    noStore(x)
    var name = x.queryParam("provider")
    if name.len == 0:
      name = "github"
    if not allow(rt, "oauth:device:" & x.req.peer & ":" & name,
                 cfg.deviceLimitPerMinute, x):
      return
    let idx = providerAt(rt, name)
    if idx < 0:
      x.fail(notFound("oauth provider"))
      return
    case beginDevice(name, rt.providers[idx].transport, rt.devices, rt.box,
                     nowUnix(), rt.config.deviceTtlSeconds)
    of Err(e): failOAuth(x, e)
    of Ok(d):
      audit(rt, x, name, "", "", "device_start")
      var body = "{\"device_code\":" & jsonQuote(d.deviceCode)
      body.add ",\"user_code\":" & jsonQuote(d.userCode)
      body.add ",\"verification_uri\":" & jsonQuote(d.verificationUri)
      body.add ",\"expires_in\":" & $int(d.expiresIn)
      body.add ",\"interval\":" & $int(d.interval) & "}"
      x.respond(json(body))

proc devicePollHandler(rt: OAuthRuntime; cfg: OAuthRouteConfig): Handler =
  result = proc (x: Exchange) {.passive, closure.} =
    noStore(x)
    var deviceCode = x.queryParam("device_code")
    let body = x.bodyText()
    if body.len > 0:
      var tree = parseJsonLimited(body, maxDepth = 16)
      if not hasError(tree):
        let node = tree.root
        if kind(node) == JObject and kind(node{"device_code"}) == JString:
          deviceCode = getStr(node{"device_code"})
    if deviceCode.len == 0:
      x.fail(invalid("device_code", "required"))
      return
    if not allow(rt, "oauth:device:poll:" & hashToken(deviceCode),
                 cfg.deviceLimitPerMinute * 12, x):
      return
    var provider = ""
    case providerForDevice(rt, deviceCode)
    of Ok(p): provider = p
    of Err(e):
      failOAuth(x, e)
      return
    if provider.len == 0:
      provider = x.queryParam("provider")
    if provider.len == 0 and rt.providers.len > 0:
      provider = rt.providers[0].config.name
    let idx = providerAt(rt, provider)
    if idx < 0:
      x.fail(notFound("oauth provider"))
      return
    case pollDevice(deviceCode, rt.devices, rt.providers[idx].transport,
                    rt.box, rt.users, rt.identities, rt.config.defaultRole,
                    nowUnix())
    of Err(e): failOAuth(x, e)
    of Ok(r):
      case r.kind
      of dpPending:
        x.respond(json("{\"status\":\"pending\"}"))
      of dpSlowDown:
        x.respond(json("{\"status\":\"slow_down\",\"interval\":" &
          $int(r.interval) & "}"))
      of dpDenied:
        audit(rt, x, provider, "", "", "device_denied")
        x.respond(json("{\"status\":\"denied\"}"))
      of dpExpired:
        audit(rt, x, provider, "", "", "device_expired")
        x.respond(json("{\"status\":\"expired\"}"))
      of dpAuthorized:
        audit(rt, x, provider, r.profile.subject, r.resolution.user.publicId,
              "device_authorized")
        let outcome = OAuthResult(profile: r.profile, resolution: r.resolution,
                              redirectAfter: "")
        finishConsumer(x, rt.consumer.onDeviceAuthorized(x, outcome))

proc oauthRoutes*(rt: OAuthRuntime; cfg: OAuthRouteConfig): Router =
  ## Mount under the app's prefix. The consumer supplies session/token/UI and
  ## the CSRF/reauth middleware for unlink.
  result = routes()
    .get("/:provider/start", startHandler(rt, cfg))
    .get("/:provider/callback", callbackHandler(rt, cfg))
    .get("/:provider/link/start", linkStartHandler(rt, cfg))
    .post("/:provider/unlink", unlinkHandler(rt, cfg))
    .post("/device/start", deviceStartHandler(rt, cfg))
    .post("/device/poll", devicePollHandler(rt, cfg))

proc oauthRoutes*(rt: OAuthRuntime): Router =
  result = oauthRoutes(rt, defaultOAuthRouteConfig(rt.config.secureCookies))