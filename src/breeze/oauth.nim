## breeze/oauth — OAuth2 transport and consumer seam.
##
## Token exchange, userinfo, device polling, provider presets and the
## `OAuthConsumer` hook. This module does not create sessions or issue app
## tokens: the consumer does that. The SQLite stores live in
## `breeze/oauth_store`; the HTTP routes in `breeze/oauth_routes`.

import std/[result, strutils, json, httpclient, streamio, uri, tables,
            locks]
import std/http/httpheaders
import std/base64
import std/crypto/chacha20poly1305
import std/crypto/sysrand
import jot/parse
import jot/dom
import stratus/http
import oath
import oath/oauth

{.feature: "lenientnils".}

type
  TokenAuthMethod* = enum
    tamClientSecretPost, tamClientSecretBasic

  OAuthProviderConfig* = object
    name*: string
    clientId*: string
    clientSecret*: string       # servidor; validateOAuthConfig lo exige
    redirectUri*: string
    scopes*: seq[string]
    authorizeUrl*: string
    tokenUrl*: string
    userinfoUrl*: string
    emailsUrl*: string
    deviceCodeUrl*: string
    pkce*: bool
    tokenAuthMethod*: TokenAuthMethod
    requireVerifiedEmail*: bool

  OAuthConfig* = object
    providers*: seq[OAuthProviderConfig]
    stateTtlSeconds*: int64
    deviceTtlSeconds*: int64
    defaultRole*: string
    redirectAllowlist*: seq[string]
    secureCookies*: bool

  OAuthProviderRuntime* = object
    config*: OAuthProviderConfig
    transport*: OAuthTransport

  OAuthConsumer* = ref object
    currentUser*: proc (x: Exchange): Result[string, OAuthError] {.closure.}
    onAuthenticated*: proc (x: Exchange; r: OAuthResult):
      Result[bool, OAuthError] {.closure.}
    onLinkRequired*: proc (x: Exchange; profile: OAuthProfile;
                           redirectAfter: string):
      Result[bool, OAuthError] {.closure.}
    onDeviceAuthorized*: proc (x: Exchange; r: OAuthResult):
      Result[bool, OAuthError] {.closure.}

  OAuthRuntime* = ref object
    config*: OAuthConfig
    providers*: seq[OAuthProviderRuntime]
    users*: UserStore
    identities*: ExternalIdentityStore
    states*: OAuthStateStore
    devices*: DeviceFlowStore
    box*: SecretBox
    audit*: OAuthAudit
    limiter*: RateLimiter
    consumer*: OAuthConsumer

# ------------------------------------------------------------ providers ----

func githubProvider*(clientId, clientSecret, redirectUri: string):
    OAuthProviderConfig =
  OAuthProviderConfig(
    name: "github", clientId: clientId, clientSecret: clientSecret,
    redirectUri: redirectUri, scopes: @["read:user", "user:email"],
    authorizeUrl: "https://github.com/login/oauth/authorize",
    tokenUrl: "https://github.com/login/oauth/access_token",
    userinfoUrl: "https://api.github.com/user",
    emailsUrl: "https://api.github.com/user/emails",
    deviceCodeUrl: "https://github.com/login/device/code",
    pkce: true, tokenAuthMethod: tamClientSecretPost,
    requireVerifiedEmail: true)

func gitlabProvider*(clientId, clientSecret, redirectUri: string):
    OAuthProviderConfig =
  OAuthProviderConfig(
    name: "gitlab", clientId: clientId, clientSecret: clientSecret,
    redirectUri: redirectUri, scopes: @["read_user"],
    authorizeUrl: "https://gitlab.com/oauth/authorize",
    tokenUrl: "https://gitlab.com/oauth/token",
    userinfoUrl: "https://gitlab.com/api/v4/user",
    emailsUrl: "https://gitlab.com/api/v4/user/emails",
    deviceCodeUrl: "https://gitlab.com/oauth/authorize_device",
    pkce: true, tokenAuthMethod: tamClientSecretPost,
    requireVerifiedEmail: true)

func giteaProvider*(base, clientId, clientSecret, redirectUri: string):
    OAuthProviderConfig =
  var root = base
  if root.endsWith("/"):
    root.setLen(root.len - 1)
  OAuthProviderConfig(
    name: "gitea", clientId: clientId, clientSecret: clientSecret,
    redirectUri: redirectUri, scopes: @["read:user"],
    authorizeUrl: root & "/login/oauth/authorize",
    tokenUrl: root & "/login/oauth/access_token",
    userinfoUrl: root & "/api/v1/user",
    emailsUrl: "", deviceCodeUrl: "", pkce: true,
    tokenAuthMethod: tamClientSecretPost, requireVerifiedEmail: false)

proc validateOAuthConfig*(cfg: OAuthConfig): Result[bool, string] =
  if cfg.stateTtlSeconds <= 0:
    return err[bool, string]("state TTL must be positive")
  if cfg.deviceTtlSeconds <= 0:
    return err[bool, string]("device TTL must be positive")
  if cfg.defaultRole.len == 0:
    return err[bool, string]("defaultRole is required")
  var a = 0
  while a < cfg.redirectAllowlist.len:
    if not safeLocalPath(cfg.redirectAllowlist[a]):
      return err[bool, string]("redirectAllowlist entries must be local")
    inc a
  var seen: seq[string] = @[]
  var i = 0
  while i < cfg.providers.len:
    let p = cfg.providers[i]
    if p.name.len == 0 or p.clientId.len == 0 or p.redirectUri.len == 0:
      return err[bool, string]("provider is missing name/clientId/redirectUri")
    var j = 0
    while j < seen.len:
      if seen[j] == p.name:
        return err[bool, string]("duplicate provider " & p.name)
      inc j
    seen.add p.name
    if p.scopes.len == 0:
      return err[bool, string]("provider " & p.name & " has no scopes")
    if p.authorizeUrl.len == 0 or p.tokenUrl.len == 0 or
        p.userinfoUrl.len == 0:
      return err[bool, string]("provider " & p.name & " is missing URLs")
    if not p.redirectUri.startsWith("https://"):
      return err[bool, string]("provider " & p.name & ": redirect must be https")
    if not p.authorizeUrl.startsWith("https://"):
      return err[bool, string]("provider " & p.name & ": authorize must be https")
    if not p.tokenUrl.startsWith("https://"):
      return err[bool, string]("provider " & p.name & ": token must be https")
    if not p.userinfoUrl.startsWith("https://"):
      return err[bool, string]("provider " & p.name & ": userinfo must be https")
    if p.emailsUrl.len > 0 and not p.emailsUrl.startsWith("https://"):
      return err[bool, string]("provider " & p.name & ": emails must be https")
    if p.emailsUrl.len > 0 and not p.emailsUrl.startsWith("https://"):
      return err[bool, string]("provider " & p.name & ": emails must be https")
    if p.deviceCodeUrl.len > 0 and not p.deviceCodeUrl.startsWith("https://"):
      return err[bool, string]("provider " & p.name & ": device must be https")
    if p.clientSecret.len == 0:
      return err[bool, string]("provider " & p.name & ": clientSecret is required")
    inc i
  result = ok[bool, string](true)

# ----------------------------------------------------------- HTTP helpers --

const
  oauthUserAgent = "nimony-oauth/0.1"
  oauthBodyLimit = 256 * 1024
  oauthTimeoutMs = 10_000

proc toBytes(s: string): seq[byte] =
  result = newSeq[byte](s.len)
  var i = 0
  while i < s.len:
    result[i] = byte(ord(s[i]))
    inc i

proc fromBytes(b: openArray[byte]): string =
  result = newString(b.len)
  var i = 0
  while i < b.len:
    result[i] = char(b[i])
    inc i

proc readLimited(r: var Reader): Result[string, OAuthError] =
  var body = ""
  var buf = newSeq[char](4096)
  try:
    r.renew(afterMs(oauthTimeoutMs))
    while true:
      let n = r.read(buf)
      if n == 0:
        break
      if body.len + n > oauthBodyLimit:
        return err[string, OAuthError](
          oauthError(oeProviderRejected, "response too large"))
      body.add buf[0 ..< n]
  except:
    return err[string, OAuthError](
      oauthError(oeProviderUnavailable, "response read"))
  result = ok[string, OAuthError](body)

proc parseDocument(body: string): Result[JsonNode, OAuthError] =
  var tree = parseJsonLimited(body, maxDepth = 32)
  if hasError(tree):
    return err[JsonNode, OAuthError](
      oauthError(oeProviderRejected, errorMsg(tree)))
  result = ok[JsonNode, OAuthError](tree.root)

proc jsonString(n: JsonNode): string =
  case kind(n)
  of JString: result = getStr(n)
  of JInt: result = $getInt(n)
  of JFloat: result = $getFloat(n)
  of JBool: result = (if getBool(n): "true" else: "false")
  else: result = ""

proc jsonBool(n: JsonNode; default = false): bool =
  if kind(n) == JBool: result = getBool(n)
  else: result = default

proc jsonInt(n: JsonNode; default = 0'i64): int64 =
  if kind(n) == JInt: result = int64(getInt(n))
  else: result = default

proc errorFrom(root: JsonNode): OAuthError =
  let code = jsonString(root{"error"})
  let detail = jsonString(root{"error_description"})
  case code
  of "access_denied": oauthError(oeProviderRejected, "access denied")
  of "invalid_grant": oauthError(oeProviderRejected, "invalid grant")
  of "expired_token": oauthError(oeStateExpired, "expired token")
  of "authorization_pending": oauthError(oeProviderRejected, "pending")
  of "slow_down": oauthError(oeProviderRejected, "slow down")
  of "":
    oauthError(oeProviderRejected, "provider rejected the request")
  else:
    oauthError(oeProviderRejected, if detail.len > 0: detail else: code)

proc requestJson(meth, url, body: string; headers: HttpHeaders):
    Result[JsonNode, OAuthError] =
  var resp: HttpResponse
  try:
    resp = httpRequest(meth, url, body = body, headers = headers,
                       maxRedirects = 0, dl = afterMs(oauthTimeoutMs))
  except:
    return err[JsonNode, OAuthError](
      oauthError(oeProviderUnavailable, "request failed"))
  var reader = resp.body
  var text = ""
  case readLimited(reader)
  of Ok(v): text = v
  of Err(e): return err[JsonNode, OAuthError](e)
  var root: JsonNode = default(JsonNode)
  case parseDocument(text)
  of Ok(v): root = v
  of Err(e):
    if resp.code < 200 or resp.code > 299:
      return err[JsonNode, OAuthError](oauthError(
        oeProviderRejected, "HTTP " & $resp.code))
    return err[JsonNode, OAuthError](e)
  if resp.code < 200 or resp.code > 299:
    let oauthErr = errorFrom(root)
    if oauthErr.detail.len > 0:
      return err[JsonNode, OAuthError](oauthErr)
    return err[JsonNode, OAuthError](oauthError(
      oeProviderRejected, "HTTP " & $resp.code))
  result = ok[JsonNode, OAuthError](root)

proc formHeaders(useBasic: bool; clientId, clientSecret: string): HttpHeaders =
  result = HttpHeaders("")
  try:
    result.add("Accept", "application/json")
    result.add("Content-Type", "application/x-www-form-urlencoded")
    result.add("User-Agent", oauthUserAgent)
    if useBasic:
      result.add("Authorization", "Basic " & encode(clientId & ":" & clientSecret))
  except:
    discard

proc postForm(url: string; pairs: seq[(string, string)]; useBasic: bool;
              clientId, clientSecret: string): Result[JsonNode, OAuthError] =
  let body = encodeQuery(pairs)
  result = requestJson("POST", url, body,
                       formHeaders(useBasic, clientId, clientSecret))

proc getJson(url, token: string): Result[JsonNode, OAuthError] =
  var headers = HttpHeaders("")
  try:
    headers.add("Accept", "application/json")
    headers.add("User-Agent", oauthUserAgent)
    headers.add("Authorization", "Bearer " & token)
  except:
    return err[JsonNode, OAuthError](
      oauthError(oeInternal, "request headers"))
  result = requestJson("GET", url, "", headers)

# ---------------------------------------------------------- transport -----

proc pickFromEmails(emails: JsonNode; provider: string):
    tuple[email: string, verified: bool] =
  result = ("", false)
  if kind(emails) != JArray:
    return
  var fallback = ""
  var fallbackOk = false
  for el in items(emails):
    if kind(el) != JObject:
      continue
    let email = jsonString(el{"email"})
    if email.len == 0:
      continue
    var ok = false
    if provider == "github":
      ok = jsonBool(el{"verified"})
      if ok and jsonBool(el{"primary"}):
        return (email, true)
    else:
      ok = jsonString(el{"confirmed_at"}).len > 0
    if ok and fallback.len == 0:
      fallback = email
      fallbackOk = true
  if fallbackOk:
    result = (fallback, true)

proc fetchProfile(p: OAuthProviderConfig, token: string):
    Result[OAuthProfile, OAuthError] =
  var root: JsonNode = default(JsonNode)
  case getJson(p.userinfoUrl, token)
  of Ok(v): root = v
  of Err(e): return err[OAuthProfile, OAuthError](e)
  let subject = jsonString(root{"id"})
  if subject.len == 0:
    return err[OAuthProfile, OAuthError](
      oauthError(oeProfileIncomplete, "missing id"))
  var login = jsonString(root{"login"})
  if login.len == 0:
    login = jsonString(root{"username"})
  var email = jsonString(root{"email"})
  var verified = false
  if p.emailsUrl.len > 0:
    case getJson(p.emailsUrl, token)
    of Ok(emails):
      let picked = pickFromEmails(emails, p.name)
      if picked.email.len > 0:
        email = picked.email
        verified = picked.verified
    of Err(_):
      discard
  if p.requireVerifiedEmail and not verified:
    return err[OAuthProfile, OAuthError](
      oauthError(oeEmailUnverified, "email is not verified"))
  result = ok[OAuthProfile, OAuthError](OAuthProfile(
    provider: p.name, subject: subject, email: email,
    emailVerified: verified, login: login,
    avatarUrl: jsonString(root{"avatar_url"})))

proc tokenFrom(root: JsonNode): Result[TokenSet, OAuthError] =
  let access = jsonString(root{"access_token"})
  if access.len == 0:
    return err[TokenSet, OAuthError](errorFrom(root))
  result = ok[TokenSet, OAuthError](TokenSet(
    accessToken: access, tokenType: jsonString(root{"token_type"}),
    scope: jsonString(root{"scope"}),
    expiresIn: jsonInt(root{"expires_in"})))

proc httpTransport*(p: OAuthProviderConfig): OAuthTransport =
  let useBasic = p.tokenAuthMethod == tamClientSecretBasic
  result = OAuthTransport(
    exchangeCode: proc (code, verifier: string):
        Result[TokenSet, OAuthError] {.closure.} =
      var pairs: seq[(string, string)] = @[
        ("client_id", p.clientId), ("code", code),
        ("redirect_uri", p.redirectUri), ("grant_type", "authorization_code")]
      if not useBasic and p.clientSecret.len > 0:
        pairs.add ("client_secret", p.clientSecret)
      if p.pkce:
        pairs.add ("code_verifier", verifier)
      case postForm(p.tokenUrl, pairs, useBasic, p.clientId, p.clientSecret)
      of Ok(root): result = tokenFrom(root)
      of Err(e): result = err[TokenSet, OAuthError](e),
    fetchProfile: proc (token: string):
        Result[OAuthProfile, OAuthError] {.closure.} =
      result = fetchProfile(p, token),
    deviceStart: proc (): Result[ProviderDeviceStart, OAuthError] {.closure.} =
      if p.deviceCodeUrl.len == 0:
        return err[ProviderDeviceStart, OAuthError](
          oauthError(oeProviderUnavailable, "device flow not supported"))
      let pairs: seq[(string, string)] = @[
        ("client_id", p.clientId), ("scope", p.scopes.join(" "))]
      case postForm(p.deviceCodeUrl, pairs, false, p.clientId, "")
      of Ok(root):
        result = ok[ProviderDeviceStart, OAuthError](ProviderDeviceStart(
          deviceCode: jsonString(root{"device_code"}),
          userCode: jsonString(root{"user_code"}),
          verificationUri: jsonString(root{"verification_uri"}),
          expiresIn: jsonInt(root{"expires_in"}, 900),
          interval: jsonInt(root{"interval"}, 5)))
      of Err(e): result = err[ProviderDeviceStart, OAuthError](e),
    devicePoll: proc (deviceCode: string):
        Result[DevicePoll, OAuthError] {.closure.} =
      let pairs: seq[(string, string)] = @[
        ("client_id", p.clientId), ("device_code", deviceCode),
        ("grant_type", "urn:ietf:params:oauth:grant-type:device_code")]
      case postForm(p.tokenUrl, pairs, false, p.clientId, "")
      of Ok(root):
        let error = jsonString(root{"error"})
        if error.len > 0:
          case error
          of "authorization_pending":
            result = ok[DevicePoll, OAuthError](DevicePoll(kind: dpPending))
          of "slow_down":
            result = ok[DevicePoll, OAuthError](DevicePoll(
              kind: dpSlowDown, interval: jsonInt(root{"interval"}, 10)))
          of "access_denied":
            result = ok[DevicePoll, OAuthError](DevicePoll(kind: dpDenied))
          of "expired_token":
            result = ok[DevicePoll, OAuthError](DevicePoll(kind: dpExpired))
          else:
            result = err[DevicePoll, OAuthError](errorFrom(root))
        else:
          case tokenFrom(root)
          of Ok(token):
            result = ok[DevicePoll, OAuthError](DevicePoll(
              kind: dpAuthorized, token: token))
          of Err(e): result = err[DevicePoll, OAuthError](e)
      of Err(e): result = err[DevicePoll, OAuthError](e))

# ------------------------------------------------------------ secret box ---

proc newSecretBox*(key: openArray[byte]): Result[SecretBox, OAuthError] =
  if key.len != 32:
    return err[SecretBox, OAuthError](
      oauthError(oeInternal, "secret box key must be 32 bytes"))
  var k: ChaChaKey = default(ChaChaKey)
  var i = 0
  while i < 32:
    k[i] = key[i]
    inc i
  result = ok[SecretBox, OAuthError](SecretBox(
    seal: proc (plaintext, aad: string):
        Result[string, OAuthError] {.closure.} =
      var nonce: ChaChaNonce = default(ChaChaNonce)
      if not urandom(nonce):
        return err[string, OAuthError](
          oauthError(oeInternal, "CSPRNG failed"))
      var data = toBytes(plaintext)
      let tag = chacha20Poly1305Seal(k, nonce, toBytes(aad), data)
      var framed: seq[byte] = @[]
      for b in nonce: framed.add b
      for b in data: framed.add b
      for b in tag: framed.add b
      result = ok[string, OAuthError](encodeUrlSafe(framed)),
    open: proc (sealed, aad: string):
        Result[string, OAuthError] {.closure.} =
      var decoded = ""
      if not decodeUrlSafe(sealed, decoded):
        return err[string, OAuthError](
          oauthError(oeInternal, "sealed value is invalid"))
      if decoded.len < 28:
        return err[string, OAuthError](
          oauthError(oeInternal, "sealed value is too short"))
      let raw = toBytes(decoded)
      var nonce: ChaChaNonce = default(ChaChaNonce)
      var i = 0
      while i < 12:
        nonce[i] = raw[i]
        inc i
      var data = newSeq[byte](raw.len - 28)
      i = 0
      while i < data.len:
        data[i] = raw[12 + i]
        inc i
      var tag: array[16, byte] = default(array[16, byte])
      i = 0
      while i < 16:
        tag[i] = raw[raw.len - 16 + i]
        inc i
      if not chacha20Poly1305Open(k, nonce, toBytes(aad), data, tag):
        return err[string, OAuthError](
          oauthError(oeInternal, "sealed value failed authentication"))
      result = ok[string, OAuthError](fromBytes(data))))

proc newSecretBoxBase64*(key: string): Result[SecretBox, OAuthError] =
  var raw = ""
  try:
    raw = decode(key)
  except:
    return err[SecretBox, OAuthError](
      oauthError(oeInternal, "secret key is not base64"))
  if raw.len != 32:
    return err[SecretBox, OAuthError](
      oauthError(oeInternal, "secret box key must be 32 bytes"))
  result = newSecretBox(toBytes(raw))

# --------------------------------------------------------------- runtime ---

proc noopAudit*(): OAuthAudit =
  OAuthAudit(record: proc (e: OAuthEvent):
      Result[bool, OAuthError] {.closure.} =
    result = ok[bool, OAuthError](true))

proc noopLimiter*(): RateLimiter =
  RateLimiter(hit: proc (key: string; windowSeconds, limit: int; now: int64):
      Result[bool, OAuthError] {.closure.} =
    result = ok[bool, OAuthError](true))

type
  RateWindow = object
    start: int64
    count: int

  RateState = ref object
    lock: Lock
    rows: Table[string, RateWindow]

proc inMemoryRateLimiter*(): RateLimiter =
  ## A per-process fixed window. Good enough for the MVP; a multi-instance
  ## deployment implements the same port over SQL or Redis.
  let st = RateState(rows: initTable[string, RateWindow]())
  initLock(st.lock)
  result = RateLimiter(
    hit: proc (key: string; windowSeconds, limit: int; now: int64):
        Result[bool, OAuthError] {.closure.} =
      acquire(st.lock)
      try:
        # A crude bound: a process under a key-spray attack must not grow the
        # table without limit. A persistent limiter is the production answer.
        if st.rows.len > 50_000:
          st.rows.clear()
        var w = st.rows.getOrDefault(key, RateWindow(start: now, count: 0))
        if w.count == 0 or now - w.start >= int64(windowSeconds):
          st.rows[key] = RateWindow(start: now, count: 1)
          result = ok[bool, OAuthError](true)
        elif w.count >= limit:
          result = ok[bool, OAuthError](false)
        else:
          inc w.count
          st.rows[key] = w
          result = ok[bool, OAuthError](true)
      finally:
        release(st.lock))

proc newOAuthRuntime*(cfg: OAuthConfig; users: UserStore;
                      identities: ExternalIdentityStore;
                      states: OAuthStateStore; devices: DeviceFlowStore;
                      box: SecretBox; consumer: OAuthConsumer): OAuthRuntime =
  var providers: seq[OAuthProviderRuntime] = @[]
  var i = 0
  while i < cfg.providers.len:
    providers.add OAuthProviderRuntime(config: cfg.providers[i],
                                       transport: httpTransport(cfg.providers[i]))
    inc i
  result = OAuthRuntime(config: cfg, providers: providers, users: users,
                        identities: identities, states: states,
                        devices: devices, box: box, audit: noopAudit(),
                        limiter: inMemoryRateLimiter(), consumer: consumer)

proc providerIndex*(rt: OAuthRuntime; name: string): int =
  var i = 0
  while i < rt.providers.len:
    if rt.providers[i].config.name == name:
      return i
    inc i
  result = -1

proc providerForDevice*(rt: OAuthRuntime; deviceCode: string):
    Result[string, OAuthError] =
  ## The device flow row carries its provider; the poll route uses it to pick
  ## the right transport when more than one provider is configured. A missing
  ## or unavailable store fails closed instead of guessing a provider.
  if rt.devices == nil:
    return err[string, OAuthError](
      oauthError(oeInternal, "device store is not configured"))
  case rt.devices.byDeviceHash(hashToken(deviceCode))
  of Ok(f): result = ok[string, OAuthError](f.provider)
  of Err(e):
    case e.kind
    of oseNotFound:
      result = err[string, OAuthError](
        oauthError(oeStateInvalid, "unknown device code"))
    else:
      result = err[string, OAuthError](
        oauthError(oeInternal, e.detail))