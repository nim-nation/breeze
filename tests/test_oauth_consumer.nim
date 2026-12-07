## Compile and instantiate the opt-in consumer adapter. The layering test
## keeps `breeze/oauth` free of `breeze/auth`; this file proves the adapter
## itself builds and binds the session principal.

import std/[syncio, assertions, result, strutils]
import std/http/httpmsg
import vessel
import stratus/http
import sigil
import aegis
import oath
import oath/oauth
import breeze/auth
import breeze/oauth
import breeze/auth_store
import breeze/oauth/oath_consumer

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

let a = mustAuth()
case migrateAuth(a)
of Ok(_): discard
of Err(e): raiseAssert("migrate: " & $e)

let users: UserStore = sqliteUserStore(a)
let grants: GrantSource = sqliteGrantStore(a)
let refresh: RefreshStore = sqliteRefreshStore(a)
let cfg: AuthConfig = authConfig(users, grants,
  hmacKey("a secret of at least 32 bytes long!!"), "app", "web")
let consumer: OAuthConsumer = oathConsumer(cfg, refresh)
check(consumer.currentUser != nil, "currentUser bound")
check(consumer.onAuthenticated != nil, "onAuthenticated bound")
check(consumer.onLinkRequired != nil, "onLinkRequired bound")
check(consumer.onDeviceAuthorized != nil, "onDeviceAuthorized bound")

let req = Request(meth: "GET", methodTag: TagId(0'u32), path: "/",
                  query: "", headers: @[], body: "", peer: "127.0.0.1")
let x = newExchange(req, resolver(newGraph()), newHttpTags())
case consumer.currentUser(x)
of Ok(v): check(v.len == 0, "anonymous user is empty")
of Err(e): check(false, "currentUser: " & $e.kind)

var devUser = UserRecord()
case users.create("usr_dev", "dev@example.com", "")
of Ok(u): devUser = u
of Err(e): raiseAssert("dev user: " & e.detail)
let outcome = OAuthResult(
  profile: OAuthProfile(provider: "github", subject: "dev-1",
                        email: "dev@example.com", emailVerified: true),
  resolution: AccountResolution(kind: rkCreated, user: devUser),
  redirectAfter: "")
let deviceExchange = newExchange(req, resolver(newGraph()), newHttpTags())
case consumer.onDeviceAuthorized(deviceExchange, outcome)
of Ok(v): check(v, "device authorized hook")
of Err(e): check(false, "device hook: " & $e.kind)
check(deviceExchange.pending.status == 200, "device token status")
check(deviceExchange.pending.data.contains("access_token"),
      "device access token")
check(deviceExchange.pending.data.contains("refresh_token"),
      "device refresh token")

let linkExchange = newExchange(req, resolver(newGraph()), newHttpTags())
case consumer.onLinkRequired(linkExchange,
                             OAuthProfile(provider: "github", subject: "x"),
                             "//evil.com")
of Ok(v): check(v, "link required hook")
of Err(e): check(false, "link hook: " & $e.kind)
check(linkExchange.pending.status == 303, "link redirect status")
check(linkExchange.pending.headers.get("Location").contains("link=github"),
      "link redirect provider")

a.close()
echo "ok: " & $checks & " checks"