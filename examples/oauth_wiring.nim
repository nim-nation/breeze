## Compile-only OAuth wiring example.
##
## It demonstrates the correct order: auth DB + migrations, OAuth tables,
## stores, provider config, SecretBox, runtime, consumer, routes. It does not
## start a server and uses placeholder credentials; replace them with env
## values in a real app.
##
##   nimony c -p:src ... examples/oauth_wiring.nim

import std/[os, result, syncio, envvars]
import vessel
import stratus/http
import helm
import sigil
import aegis
import oath
import breeze/auth
import breeze/auth_store
import breeze/oauth
import breeze/oauth_routes
import breeze/oauth_store
import breeze/oauth/oath_consumer

proc main() {.raises.} =
  let authPath = getEnv("OAUTH_AUTH_DB", "auth.db")
  case openAuthDb(authPath)
  of Err(e):
    echo "open auth: ", $e
  of Ok(a):
    discard migrateAuth(a)
    let oauthDb = wrapOAuthDb(a.db)
    discard migrateOAuth(oauthDb)

    let users: UserStore = sqliteUserStore(a)
    let grants: GrantSource = sqliteGrantStore(a)
    let refresh: RefreshStore = sqliteRefreshStore(a)
    let authCfg: AuthConfig = authConfig(
      users, grants,
      hmacKey(getEnv("OAUTH_JWT_KEY",
                     "replace-me-with-at-least-32-bytes!!")),
      "example-api", "example-web")

    let provider = githubProvider(
      getEnv("GITHUB_CLIENT_ID", "client-id"),
      getEnv("GITHUB_CLIENT_SECRET", "client-secret"),
      getEnv("GITHUB_REDIRECT_URI",
             "https://app.example/oauth/github/callback"))
    let oauthCfg = OAuthConfig(
      providers: @[provider], stateTtlSeconds: 600, deviceTtlSeconds: 900,
      defaultRole: "user", redirectAllowlist: @["/", "/settings"],
      secureCookies: getEnv("OAUTH_SECURE_COOKIES", "false") == "true")
    case validateOAuthConfig(oauthCfg)
    of Err(e):
      echo "oauth config: ", e
    of Ok(_):
      case newSecretBoxBase64(getEnv(
          "OAUTH_DEVICE_KEY",
          "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="))
      of Err(e):
        echo "secret box: ", e.kind
      of Ok(box):
        let runtime = newOAuthRuntime(
          oauthCfg, users, sqliteExternalIdentityStore(oauthDb),
          sqliteOAuthStateStore(oauthDb), sqliteDeviceFlowStore(oauthDb),
          box, oathConsumer(authCfg, refresh))
        runtime.audit = sqliteOAuthAudit(oauthDb)

        let app = stratus(newGraph())
          .around(withSessions(newMemoryStore(), developmentSessionConfig()))
          .around(authenticate(authCfg))
          .mount("/oauth", oauthRoutes(runtime))
        case app.seal()
        of Ok(sealed):
          echo "oauth example routes: ", sealed.routeCount
        of Err(e):
          echo "seal: ", $e

    a.close()

try:
  main()
except:
  echo "oauth example failed"