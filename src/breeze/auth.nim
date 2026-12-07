## breeze/auth — the HTTP adapter for oath + aegis + helm.
##
## `authenticate` reads a Bearer access token or the server-side session and
## binds a `Principal` into the request scope. Guards are permissive by
## default: a public route simply ignores the binding, `requireAuth` cuts.
##
## Browser flows keep the helm session as the identity root. API flows use
## Bearer access tokens plus opaque refresh tokens. CSRF is mounted by the
## app on the browser subtree only; a Bearer request needs no CSRF token.

import std/[assertions, result, strutils, times, uri]
import vessel
import stratus/http
import helm
import sigil
import aegis
import oath

{.feature: "assumeSync".}

type
  UnauthPolicyKind* = enum
    upFault, upRedirect

  UnauthPolicy* = object
    kind*: UnauthPolicyKind
    location*: string

  AuthConfig* = object
    users*: UserStore
    grants*: GrantSource
    jwtKey*: HmacKey
    issuer*: string
    audience*: string
    accessTtlSeconds*: int64
    policy*: UnauthPolicy
    sessionUserKey*: string
    sessionVersionKey*: string
    sessionScopeKey*: string

  TokenPair* = object
    accessToken*: string
    refreshToken*: string
    tokenType*: string
    expiresAt*: int64
    refreshExpiresAt*: int64

const
  defaultAccessTtlSeconds* = 900
  defaultRefreshTtlSeconds* = 30 * 24 * 3600

var kPrincipal = localKey[Principal]("breeze.auth.principal")
var kAuthConfig = localKey[AuthConfig]("breeze.auth.config")

func uaFault*(): UnauthPolicy =
  UnauthPolicy(kind: upFault)

func uaRedirect*(location: string): UnauthPolicy =
  UnauthPolicy(kind: upRedirect, location: location)

func authConfig*(users: UserStore; grants: GrantSource; jwtKey: HmacKey;
                 issuer, audience: string;
                 accessTtlSeconds = defaultAccessTtlSeconds;
                 policy = uaFault()): AuthConfig =
  AuthConfig(users: users, grants: grants, jwtKey: jwtKey,
             issuer: issuer, audience: audience,
             accessTtlSeconds: accessTtlSeconds, policy: policy,
             sessionUserKey: "uid", sessionVersionKey: "ver",
             sessionScopeKey: "scope")

func userKey(cfg: AuthConfig): string =
  if cfg.sessionUserKey.len > 0: cfg.sessionUserKey else: "uid"

func versionKey(cfg: AuthConfig): string =
  if cfg.sessionVersionKey.len > 0: cfg.sessionVersionKey else: "ver"

func scopeKey(cfg: AuthConfig): string =
  if cfg.sessionScopeKey.len > 0: cfg.sessionScopeKey else: "scope"

func accessOf(cfg: AuthConfig): AccessConfig =
  accessConfig(cfg.issuer, cfg.audience,
    (if cfg.accessTtlSeconds > 0: cfg.accessTtlSeconds
     else: defaultAccessTtlSeconds), HS256)

proc validateAuthConfig*(cfg: AuthConfig): Result[bool, string] =
  ## Startup validation. Wiring mistakes should fail at boot, not as a 500 on
  ## the first login.
  if cfg.accessTtlSeconds <= 0:
    return err[bool, string]("access TTL must be positive")
  if cfg.policy.kind == upRedirect:
    if cfg.policy.location.len == 0:
      return err[bool, string]("redirect policy needs a location")
    if not cfg.policy.location.startsWith("/"):
      return err[bool, string]("redirect policy must be a local path")
  if cfg.jwtKey.len > 0:
    if cfg.jwtKey.len < 32:
      return err[bool, string]("JWT key must be at least 32 bytes")
    if cfg.issuer.len == 0 or cfg.audience.len == 0:
      return err[bool, string]("JWT issuer and audience are required")
  result = ok[bool, string](true)

proc noStore*(x: Exchange) =
  ## Token and authentication responses must never be cached by a browser or
  ## a shared proxy.
  x.pending.headers.setHeader("Cache-Control", "no-store")

proc fail*(x: Exchange; e: AuthError) =
  ## The auth-specific failure terminal: no-store plus the Fault mapping.
  noStore(x)
  x.fail(toFault(e))

proc toFault*(e: AuthError): Fault =
  ## The only place authentication outcomes become HTTP faults. Details that
  ## could identify an account or a token never reach the client.
  case e.kind
  of aeInvalidCredentials, aeUnknownUser, aeTokenInvalid, aeRefreshInvalid,
     aeRefreshExpired, aeRefreshRevoked, aeRefreshReused:
    unauthenticated("invalid credentials")
  of aeAccountDisabled:
    forbidden("account disabled")
  of aeAccountLocked:
    forbidden("account locked")
  of aeEmailTaken:
    conflict("email already registered")
  of aeInvalidEmail:
    invalid("email", "invalid address")
  of aeWeakPassword:
    invalid("password", "does not meet the policy")
  of aeStoreFailed, aeInternal:
    internal(e.detail)

proc bearerToken(header: string): string =
  let sp = header.find(' ')
  if sp <= 0: return ""
  if cmpIgnoreCase(header[0 ..< sp], "Bearer") != 0: return ""
  result = strip(header[sp + 1 ..< header.len])

proc isAuthenticated(x: Exchange): bool =
  case x.scope.local(kPrincipal)
  of Ok(p): p.publicId.len > 0
  of Err(_): false

proc principalOrNone*(x: Exchange): Result[Principal, bool] =
  ## For handlers that want to branch without being cut. `Err` means the
  ## request is anonymous.
  case x.scope.local(kPrincipal)
  of Ok(p):
    if p.publicId.len > 0: result = ok[Principal, bool](p)
    else: result = err[Principal, bool](false)
  of Err(_): result = err[Principal, bool](false)

proc hasPrincipal*(x: Exchange): bool =
  isAuthenticated(x)

proc loadPrincipal*(cfg: AuthConfig; publicId, scope: string):
    Result[Principal, AuthError] =
  ## Reload the user and its roles. Used by the session path and by API login
  ## before signing a token.
  case oath.loadPrincipal(cfg.users, publicId)
  of Err(e): return err(e)
  of Ok(base):
    var p = base
    p.scope = scope
    case cfg.grants.rolesFor(publicId, scope)
    of Ok(roles): p.roles = roles
    of Err(e):
      return err(authError(aeStoreFailed, e.detail))
    result = ok(p)

proc serverNow(): int64 =
  toUnix(getTime())

proc reject*(x: Exchange; policy: UnauthPolicy) =
  ## One unauthenticated answer for both consumers.
  noStore(x)
  case policy.kind
  of upRedirect:
    var location = policy.location
    let target = x.req.path
    if target.len > 0 and target != "/":
      location.add(if location.find('?') >= 0: "&" else: "?")
      location.add("next=")
      location.add(encodeUrl(target))
    x.respond(redirect(location))
  of upFault:
    x.pending.headers.setHeader("WWW-Authenticate", "Bearer")
    x.fail(unauthenticated("authentication required"))

proc policyFor(x: Exchange): UnauthPolicy =
  case x.scope.local(kAuthConfig)
  of Ok(cfg): result = cfg.policy
  of Err(_): result = uaFault()

proc principal*(x: Exchange): Principal =
  ## The request principal. Without one, this answers the configured
  ## unauthenticated response and returns a zero value; mount `authenticate`
  ## before using it.
  case x.scope.local(kPrincipal)
  of Ok(p):
    if p.publicId.len > 0: result = p
    else:
      reject(x, policyFor(x))
      result = Principal()
  of Err(_):
    reject(x, policyFor(x))
    result = Principal()


proc versionMatches(text: string; version: int64): bool =
  if text.len == 0: return true
  try:
    result = int64(parseInt(text)) == version
  except:
    result = false

func authenticate*(cfg: AuthConfig): Middleware =
  ## Load a principal when a credential is present and continue. An invalid
  ## credential is a 401, never silently anonymous. A public route with no
  ## credential still reaches its handler.
  result = proc (next: Handler): Handler {.closure.} =
    result = proc (x: Exchange) {.passive, closure.} =
      x.scope.bindLocal(kAuthConfig, cfg)
      let header = x.header("Authorization")
      if header.len > 0:
        let token = bearerToken(header)
        if token.len == 0 or cfg.jwtKey.len == 0:
          reject(x, cfg.policy)
          return
        case verifyAccess(token, cfg.jwtKey, accessOf(cfg), serverNow())
        of Ok(p):
          x.scope.bindLocal(kPrincipal, p)
        of Err(_):
          reject(x, cfg.policy)
          return
      else:
        let s = sessionOf(x)
        if s.attached:
          let publicId = s.get(userKey(cfg))
          if publicId.len > 0:
            let scope = s.get(scopeKey(cfg))
            case loadPrincipal(cfg, publicId, scope)
            of Ok(p):
              if versionMatches(s.get(versionKey(cfg)), p.authVersion):
                x.scope.bindLocal(kPrincipal, p)
              else:
                # A password change or an explicit bump invalidates the
                # browser session as well as API tokens.
                s.destroy()
            of Err(e):
              case e.kind
              of aeUnknownUser, aeAccountDisabled, aeAccountLocked:
                s.destroy()
              else:
                x.fail(toFault(e))
                return
      next(x)

func requireAuth*(): Middleware =
  ## Cut an anonymous request using the policy bound by `authenticate`.
  result = proc (next: Handler): Handler {.closure.} =
    result = proc (x: Exchange) {.passive, closure.} =
      if isAuthenticated(x):
        next(x)
      else:
        reject(x, policyFor(x))

func requireAuth*(policy: UnauthPolicy): Middleware =
  ## Per-subtree override: an API subtree uses `uaFault`, a browser subtree
  ## uses `uaRedirect`.
  result = proc (next: Handler): Handler {.closure.} =
    result = proc (x: Exchange) {.passive, closure.} =
      if isAuthenticated(x):
        next(x)
      else:
        reject(x, policy)

func requireRole*(role: string): Middleware =
  result = proc (next: Handler): Handler {.closure.} =
    result = proc (x: Exchange) {.passive, closure.} =
      case x.scope.local(kPrincipal)
      of Ok(p):
        if p.hasRole(role):
          next(x)
        else:
          noStore(x)
          x.fail(forbidden("role " & role))
      of Err(_):
        reject(x, policyFor(x))

func requireRole*(role: string; policy: UnauthPolicy): Middleware =
  result = proc (next: Handler): Handler {.closure.} =
    result = proc (x: Exchange) {.passive, closure.} =
      case x.scope.local(kPrincipal)
      of Ok(p):
        if p.hasRole(role):
          next(x)
        else:
          x.fail(forbidden("role " & role))
      of Err(_):
        reject(x, policy)

func requireAnyRole*(roles: seq[string]): Middleware =
  result = proc (next: Handler): Handler {.closure.} =
    result = proc (x: Exchange) {.passive, closure.} =
      case x.scope.local(kPrincipal)
      of Ok(p):
        if p.hasAnyRole(roles):
          next(x)
        else:
          noStore(x)
          x.fail(forbidden("role"))
      of Err(_):
        reject(x, policyFor(x))

proc establishSession*(x: Exchange; cfg: AuthConfig; p: Principal):
    Result[bool, AuthError] =
  ## Install a Principal as the server-side session, regenerating the id
  ## first. Shared by password login and OAuth so neither duplicates the
  ## fixation guard.
  let s = sessionOf(x)
  if not s.attached:
    return err[bool, AuthError](authError(aeInternal, "sessions are not mounted"))
  s.regenerate()
  if s.randomFailed:
    return err[bool, AuthError](
      authError(aeInternal, "session regeneration failed"))
  s.put(userKey(cfg), p.publicId)
  if p.authVersion > 0:
    s.put(versionKey(cfg), $p.authVersion)
  else:
    s.delete(versionKey(cfg))
  if p.scope.len > 0:
    s.put(scopeKey(cfg), p.scope)
  else:
    s.delete(scopeKey(cfg))
  x.scope.bindLocal(kPrincipal, p)
  result = ok[bool, AuthError](true)

proc issueTokens*(cfg: AuthConfig; refresh: RefreshStore; p: Principal;
                  now: int64; refreshTtlSeconds = defaultRefreshTtlSeconds):
    Result[TokenPair, AuthError] =
  ## Access + refresh pair for an already-loaded Principal. Shared by API
  ## login, OAuth web consumers and the device flow.
  if cfg.jwtKey.len == 0:
    return err[TokenPair, AuthError](
      authError(aeInternal, "JWT key is not configured"))
  case signAccess(p, cfg.jwtKey, accessOf(cfg), now)
  of Err(e): result = err[TokenPair, AuthError](e)
  of Ok(access):
    case startRefresh(refresh, p, refreshTtlSeconds, now)
    of Err(e): result = err[TokenPair, AuthError](e)
    of Ok(issued):
      result = ok[TokenPair, AuthError](TokenPair(
        accessToken: access.token,
        refreshToken: issued.token,
        tokenType: "Bearer",
        expiresAt: access.expiresAt,
        refreshExpiresAt: issued.expiresAt))

proc loginBrowser*(x: Exchange; cfg: AuthConfig; email, password: string;
                   hasher: PasswordHasher; scope = ""):
    Result[Principal, AuthError] =
  ## Verify credentials and install the session. `regenerate` runs before the
  ## identity is written, so a pre-login session id cannot be fixated.
  if not sessionOf(x).attached:
    return err[Principal, AuthError](
      authError(aeInternal, "sessions are not mounted"))
  case oath.authenticate(cfg.users, email, password, hasher)
  of Err(e): result = err(e)
  of Ok(base):
    case loadPrincipal(cfg, base.publicId, scope)
    of Err(e): result = err(e)
    of Ok(p):
      case establishSession(x, cfg, p)
      of Ok(_): result = ok(p)
      of Err(e): result = err(e)

proc logoutBrowser*(x: Exchange): bool =
  ## Destroy the server-side session. The cookie is expired by helm after the
  ## handler answers.
  let s = sessionOf(x)
  if s.attached:
    s.destroy()
    # A later check in the same request must see an anonymous principal.
    x.scope.bindLocal(kPrincipal, Principal())
    result = true
  else:
    result = false

proc loginApi*(cfg: AuthConfig; refresh: RefreshStore; email, password: string;
               hasher: PasswordHasher; now: int64;
               refreshTtlSeconds = defaultRefreshTtlSeconds;
               scope = ""): Result[TokenPair, AuthError] =
  ## Credentials -> roles -> access token + first refresh token. The handler
  ## decides how to serialize the pair.
  case oath.authenticate(cfg.users, email, password, hasher)
  of Err(e): result = err(e)
  of Ok(base):
    case loadPrincipal(cfg, base.publicId, scope)
    of Err(e): result = err(e)
    of Ok(p):
      result = issueTokens(cfg, refresh, p, now, refreshTtlSeconds)

proc refreshApi*(cfg: AuthConfig; refresh: RefreshStore; presented: string;
                 now: int64; refreshTtlSeconds = defaultRefreshTtlSeconds):
    Result[TokenPair, AuthError] =
  ## Rotate the refresh token, reload roles, and issue a new access token.
  if cfg.jwtKey.len == 0:
    return err(authError(aeInternal, "JWT key is not configured"))
  case rotateRefresh(refresh, cfg.users, presented, refreshTtlSeconds, now)
  of Err(e): result = err(e)
  of Ok(rotated):
    case loadPrincipal(cfg, rotated.principal.publicId,
                       rotated.principal.scope)
    of Err(e): result = err(e)
    of Ok(p):
      case signAccess(p, cfg.jwtKey, accessOf(cfg), now)
      of Err(e): result = err(e)
      of Ok(access):
        result = ok(TokenPair(
          accessToken: access.token,
          refreshToken: rotated.token,
          tokenType: "Bearer",
          expiresAt: access.expiresAt,
          refreshExpiresAt: rotated.expiresAt))