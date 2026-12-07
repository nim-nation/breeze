# OAuth2 en breeze — transporte, rutas y stores

`breeze` es la mitad HTTP de OAuth2. `oath/oauth` tiene el protocolo; esta
mitad tiene `std/httpclient`, TLS, cookies, rutas y SQLite. **No crea sesiones
ni emite tokens**: llama a un `OAuthConsumer` que aporta la app.

## Módulos

| Módulo | Qué hace |
|---|---|
| `breeze/oauth` | token exchange, userinfo/emails, device polling, presets, `SecretBox` ChaCha20-Poly1305, `OAuthConsumer`, rate limiter in-memory |
| `breeze/oauth_routes` | rutas montables de start/callback/link/unlink y device flow |
| `breeze/oauth_store` | SQLite para `oauth_states`, `oauth_device_flows`, `oauth_identities`, auditoría |
| `breeze/oauth/oath_consumer` | adapter opt-in para apps con `oath` + `breeze/auth` + `helm` |

`breeze/oauth` no importa `breeze/auth`; el adapter `oath_consumer` es el único
módulo OAuth que sí lo hace. `breeze/ci/check_oauth_layering.sh` lo verifica.

## Orden de migraciones

`createWithIdentity` necesita `users` y `roles`, así que:

```nim
case openAuthDb("auth.db")
of Ok(a):
  discard migrateAuth(a)                 # users, roles, refresh
  let oauthDb = wrapOAuthDb(a.db)
  discard migrateOAuth(oauthDb)          # oauth_* tables
  # ...
of Err(e):
  echo $e
```

`wrapOAuthDb` comparte la conexión y crea su propio `Lock`; para producción
con concurrencia usá `openOAuthDb` con una conexión dedicada, no dos locks
sobre la misma conexión.

## Configuración

La librería recibe `OAuthConfig` ya parseada. La app elige JSON/env. Ejemplo:

```json
{
  "oauth": {
    "providers": {
      "github": {
        "clientId": "Iv1...",
        "clientSecretEnv": "OAUTH_GITHUB_SECRET",
        "redirectUri": "https://app.example/oauth/github/callback",
        "scopes": ["read:user", "user:email"]
      }
    },
    "stateTtlSeconds": 600,
    "deviceTtlSeconds": 900,
    "redirectAllowlist": ["/", "/settings"]
  }
}
```

`clientSecretEnv` es una convención de la app: la librería recibe
`OAuthProviderConfig.clientSecret` ya resuelto desde env/Docker secret.

| Provider | Authorize | Userinfo | Device | Scopes |
|---|---|---|---|---|
| GitHub | `https://github.com/login/oauth/authorize` | `https://api.github.com/user` | `https://github.com/login/device/code` | `read:user user:email` |
| GitLab | `https://gitlab.com/oauth/authorize` | `https://gitlab.com/api/v4/user` | `https://gitlab.com/oauth/authorize_device` (>= 17.3) | `read_user` |
| Gitea | `{base}/login/oauth/authorize` | `{base}/api/v1/user` | no hasta versión con soporte | mínimo de identidad |

- `validateOAuthConfig` exige `https://` (redirect/emails incluidos),
  `clientId`, `clientSecret`, scopes no vacíos, nombres de provider únicos y
  una allowlist de redirects local. Los tests inyectan un proveedor HTTP
  local explícito.
- GitHub: habilitar **Device Flow** en la OAuth App.
- Gitea: `{base}` se configura y se valida contra allowlist; nunca se toma de
  un query param.
- Scopes mínimos: identidad/email. No pedir `repo`.

## Wiring mínimo

El ejemplo completo y compilable es
[`examples/oauth_wiring.nim`](../examples/oauth_wiring.nim). El orden es:

1. abrir `auth.db`, `migrateAuth`, `migrateOAuth`;
2. crear `sqliteUserStore`, `sqliteGrantStore`, `sqliteRefreshStore`;
3. crear `sqliteExternalIdentityStore`, `sqliteOAuthStateStore`,
   `sqliteDeviceFlowStore`, `sqliteOAuthAudit`;
4. construir `OAuthConfig` + `newSecretBoxBase64`;
5. `newOAuthRuntime(..., consumer)`;
6. `runtime.audit = sqliteOAuthAudit(oauthDb)`;
7. `app.mount("/oauth", oauthRoutes(runtime))`.

`newOAuthRuntime` usa `inMemoryRateLimiter()` por defecto. La auditoría queda
no-op hasta que la app asigne `sqliteOAuthAudit`.

## El contrato del consumidor

```nim
type
  OAuthConsumer* = ref object
    currentUser*: proc (x: Exchange): Result[string, OAuthError] {.closure.}
    onAuthenticated*: proc (x: Exchange; r: OAuthResult):
      Result[bool, OAuthError] {.closure.}
    onLinkRequired*: proc (x: Exchange; profile: OAuthProfile;
                           redirectAfter: string):
      Result[bool, OAuthError] {.closure.}
    onDeviceAuthorized*: proc (x: Exchange; r: OAuthResult):
      Result[bool, OAuthError] {.closure.}
```

Reglas:

- Cada hook debe responder el `Exchange` y devolver `Ok(true)`. Si devuelve
  `Ok(false)` o no responde, la ruta termina en 500.
- `currentUser` devuelve el id local para link/unlink; `""` significa anónimo.
- `onAuthenticated` recibe `rkLogin`, `rkCreated` o `rkLinked`. Para link no
  cambies la sesión; para login/created creá la sesión.
- `onDeviceAuthorized` responde el JSON del token de la app; la librería no
  impone formato ni TTL.
- Nunca respondas con el access token del proveedor.

`breeze/oauth/oath_consumer` implementa esto con `helm`/`breeze/auth` y
`issueTokens`, y redirige `onLinkRequired` a `/login?next=...&link=provider`.
Podés reemplazarlo si tu app tiene otro modelo de sesión.

## Rutas

Montadas bajo el prefijo que elijas (`/oauth` o `/auth/oauth`):

| Método | Ruta | Qué hace |
|---|---|---|
| GET | `/:provider/start?next=` | crea state + PKCE, setea cookie, redirige |
| GET | `/:provider/callback?code&state` | valida cookie+state, exchange, resuelve, llama al consumer |
| GET | `/:provider/link/start?next=` | link explícito desde sesión autenticada |
| POST | `/:provider/unlink?subject=` | borra una identidad; CSRF/reauth son del consumidor |
| POST | `/device/start?provider=` | inicia device flow |
| POST | `/device/poll` | body `{"device_code":"..."}`; provider se infiere del flow |

La cookie es `__Host-oauth-state` cuando `secureCookies = true`
(`oauthRoutes(rt)` la deriva de la config) y `oauth-state` en desarrollo.
SameSite=Lax, HttpOnly, Max-Age 600.

## Device flow

1. `POST /device/start?provider=github` devuelve
   `device_code`, `user_code`, `verification_uri`, `interval`, `expires_in`.
2. El cliente muestra el código y hace polling a `/device/poll` con su
   `device_code`; no guarda el token del proveedor.
3. `pending` y `slow_down` son respuestas 200 con `status`; `denied` y
   `expired` también. Un abuso de intervalo devuelve 429.
4. El consumidor responde el token de la app en `onDeviceAuthorized`.

El `device_code` del proveedor se guarda cifrado con ChaCha20-Poly1305 y se
purga al expirar. La clave la aporta la app (`SecretBox`); perdida la clave,
el device flow se deshabilita (fail closed).

## Seguridad

- State ligado a cookie + fila; sin cookie no hay callback.
- PKCE S256 obligatorio.
- Sin auto-link por email; link explícito desde sesión.
- `redirect_after` local + allowlist; `safeLocalPath` rechaza `//`, `\`, `..`.
- Respuestas de token/estado con `Cache-Control: no-store`.
- No loggear codes, tokens, secrets ni perfiles completos.
- El unlink exige CSRF + reautenticación en el consumidor; la librería además
  protege la última credencial.
- Rate limit in-memory por defecto (tabla acotada a 50k claves); para
  multi-instancia implementá `RateLimiter` sobre SQL/Redis.
- TLS obligatorio; `httpRequest` usa el trust store del sistema. Para una CA
  propia falta upstream de `TlsEngine` (o un cliente mínimo sobre
  `streamio.connect`). No hay switch inseguro.

## Tests

- `tests/test_oauth_transport.nim`: proveedor HTTP local, token exchange,
  userinfo/emails, device start/poll, SecretBox y limiter.
- `tests/test_oauth_routes.nim`: start/callback/link/device con consumidor
  falso, state CSRF, redirect externo, sin auto-link.
- `tests/test_oauth_store.nim`: CAS de state, intervalo/reuse de device,
  identidad transaccional, unlink/audit.
- `tests/test_oauth_consumer.nim`: el adapter opt-in compila e instancia.
- `ci/check_oauth_layering.sh`: `breeze/oauth` no importa `breeze/auth`.

Correr todo: `./run-tests.sh` (224 checks + ejemplo + layering).

## Agregar un provider

1. Agregá un preset en `breeze/oauth.nim` (`authorizeUrl`, `tokenUrl`,
   `userinfoUrl`, `emailsUrl`, `deviceCodeUrl`, scopes y `tokenAuthMethod`).
2. Si el provider no expone verificación de email, poné
   `requireVerifiedEmail = false`; el core igual no auto-vincula.
3. Si no soporta device flow, dejá `deviceCodeUrl = ""`.
4. Pasalo por `validateOAuthConfig` (https, secret, redirect exacta).
5. Agregá un test con proveedor HTTP local antes de usarlo con credenciales
   reales; mirá `tests/test_oauth_transport.nim`.

## Checklist de producción

- [ ] Redirect URI exacta registrada en el provider (sin comodines).
- [ ] `secureCookies = true` y HTTPS terminado antes de la app.
- [ ] Secrets por env/Docker secret; nunca en el repo.
- [ ] `migrateAuth` antes de `migrateOAuth`.
- [ ] `runtime.audit = sqliteOAuthAudit(oauthDb)`.
- [ ] Limiter persistente si hay más de una instancia.
- [ ] CSRF + reautenticación en el `unlink`.
- [ ] GitHub Device Flow habilitado si se usa `nimk login`.
- [ ] `./run-tests.sh` y el layering verdes.

## Pendiente

- **Smoke real** contra GitHub, GitLab y Gitea con credenciales de una app de
  prueba. Hoy el transporte se prueba contra un proveedor HTTP local.
- **Limiter persistente** para multi-instancia (SQL/Redis) y política de
  retención/purga de `oauth_events`.
- **Integración Nimkeep**: montar las rutas bajo `/auth/oauth`, cablear
  `oathConsumer`, migrar los stores y agregar el login web real.
- **`nimk login`**: cliente device flow, guardado seguro del token que emita
  Nimkeep (el modelo de token se decide en Nimkeep, no en la librería).
- **M5**: OIDC consumer con `sigil` (ID tokens); no bloquea el OAuth2 actual.
- Revisar scopes/endpoints de Gitea según la versión objetivo; el device flow
  de Gitea no está soportado por todas las versiones.