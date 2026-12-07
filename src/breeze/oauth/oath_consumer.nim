## breeze/oauth/oath_consumer — the opt-in consumer for apps that already use
## `oath` + `breeze/auth` + `helm`.
##
## It is deliberately outside `breeze/oauth`: an app with another session or
## token model implements `OAuthConsumer` itself.

import std/[result, strutils, uri, times]
import stratus/http
import oath
import oath/oauth
import breeze/auth
import breeze/oauth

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

func localTarget(s: string): string =
  if s.len > 0 and s[0] == '/':
    result = s
  else:
    result = "/"

proc oathConsumer*(cfg: AuthConfig; refresh: RefreshStore;
                   refreshTtlSeconds = defaultRefreshTtlSeconds;
                   loginPath = "/login"): OAuthConsumer =
  ## `onAuthenticated` installs a helm session and redirects. `onDeviceAuthorized`
  ## emits the API token pair. `onLinkRequired` sends the user to the login
  ## page with the provider to link afterwards.
  result = OAuthConsumer(
    currentUser: proc (x: Exchange): Result[string, OAuthError] {.closure.} =
      case principalOrNone(x)
      of Ok(p): result = ok[string, OAuthError](p.publicId)
      of Err(_): result = ok[string, OAuthError](""),
    onAuthenticated: proc (x: Exchange; r: OAuthResult):
        Result[bool, OAuthError] {.closure.} =
      noStore(x)
      if r.resolution.kind == rkLinked:
        x.respond(redirect(localTarget(r.redirectAfter), 303))
        return ok[bool, OAuthError](true)
      if r.resolution.user.publicId.len == 0:
        return err[bool, OAuthError](
          oauthError(oeInternal, "resolution has no user"))
      case loadPrincipal(cfg, r.resolution.user.publicId, "")
      of Err(e): result = err[bool, OAuthError](
        oauthError(oeInternal, e.detail))
      of Ok(p):
        case establishSession(x, cfg, p)
        of Err(e): result = err[bool, OAuthError](
          oauthError(oeInternal, e.detail))
        of Ok(_):
          x.respond(redirect(localTarget(r.redirectAfter), 303))
          result = ok[bool, OAuthError](true),
    onLinkRequired: proc (x: Exchange; profile: OAuthProfile;
                          redirectAfter: string):
        Result[bool, OAuthError] {.closure.} =
      noStore(x)
      let next = localTarget(redirectAfter)
      x.respond(redirect(loginPath & "?next=" & encodeUrl(next) &
                         "&link=" & profile.provider, 303))
      result = ok[bool, OAuthError](true),
    onDeviceAuthorized: proc (x: Exchange; r: OAuthResult):
        Result[bool, OAuthError] {.closure.} =
      noStore(x)
      if r.resolution.user.publicId.len == 0:
        return err[bool, OAuthError](
          oauthError(oeInternal, "resolution has no user"))
      case loadPrincipal(cfg, r.resolution.user.publicId, "")
      of Err(e): result = err[bool, OAuthError](
        oauthError(oeInternal, e.detail))
      of Ok(p):
        let now = toUnix(getTime())
        case issueTokens(cfg, refresh, p, now, refreshTtlSeconds)
        of Err(e): result = err[bool, OAuthError](
          oauthError(oeInternal, e.detail))
        of Ok(pair):
          var body = "{\"access_token\":" & jsonQuote(pair.accessToken)
          body.add ",\"refresh_token\":" & jsonQuote(pair.refreshToken)
          body.add ",\"token_type\":" & jsonQuote(pair.tokenType)
          body.add ",\"expires_in\":" & $int(pair.expiresAt - now)
          body.add ",\"refresh_expires_in\":" &
                   $int(pair.refreshExpiresAt - now) & "}"
          x.respond(json(body))
          result = ok[bool, OAuthError](true))