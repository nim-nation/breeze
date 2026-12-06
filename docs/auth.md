# Autenticación y autorización: guía de uso

Esta guía explica cómo montar `oath` + `aegis` + `breeze/auth` +
`breeze/auth_store` correctamente. El diseño separa tres cosas que suelen
mezclarse:

| Capa | Paquete | Responsabilidad |
|---|---|---|
| Autenticación | `oath` | passwords, refresh opaco, access JWT, `public_id` |
| Autorización | `aegis` | principal, roles, permisos, `Decision` |
| Adaptador HTTP | `breeze/auth` | Bearer/sesión, guards, `Fault`, cookies |
| Persistencia | `breeze/auth_store` | schema siphon + adapters SQLite |
| Sesión | `helm` | cookie, store server-side, regeneración |
| JWT | `sigil` | firma/verificación HMAC estricta |
| Cookies/CSRF | `anchor` | cookies y double-submit |

Nada de esto vive en `stratus`. El kernel sigue sin saber auth.

## Grafo de dependencias

```
aegis  -> std
sigil  -> std + jot
oath   -> sigil + aegis
anchor -> stratus + vessel
helm   -> anchor + stratus + vessel
breeze/auth       -> oath + aegis + helm + anchor + stratus + vessel
breeze/auth_store -> oath + aegis + siphon
```

`breeze/auth` y `breeze/auth_store` son **opt-in**. `import breeze` no los
re-exporta: una app que solo usa el mapeo de errores SQL no compila
`sigil`/`helm`.

## Instalación

En el `nimony.paths` de la app:

```
vessel/src
tide/src
stratus/src
siphon/src
anchor/src
helm/src
sigil/src
aegis/src
oath/src
breeze/src
jot/src
```

`sigil` requiere el checkout `nimony-src` mientras los parches de base64url
estricto y HMAC-SHA512 no estén en el stdlib publicado.

## Checklist de integración

1. Agregá los paths de la sección “Instalación”.
2. Abrí `auth.db` y `sessions.db`, corré `migrateAuth` y `migrateSessions` al
   arrancar. No migres por request.
3. Creá el hasher una vez (`newPasswordHasher()`); es caro.
4. Construí `authConfig` y llamá `validateAuthConfig` antes de montar.
5. Montá `withSessions` afuera, `authenticate` después, CSRF solo en browser.
6. Implementá login/refresh/logout browser y API; no mezcles el formato de
   respuesta con la lógica de `oath`.
7. Protegé cada ruta con `requireAuth`/`requireRole`; las rutas públicas no
   llevan guard.
8. Serví la cookie con `Secure` en producción y configurá `publicOrigin`.
9. Escribí un test de integración con SQLite en memoria y un curl real.
10. Documentá dónde guarda el cliente el refresh (Keychain/Keystore).
## Montaje correcto

```nim
import stratus
import helm
import anchor
import sigil
import aegis
import oath
import breeze/auth
import breeze/auth_store

let secret = getEnv("AUTH_JWT_KEY")
if secret.len < 32: quit("AUTH_JWT_KEY must be at least 32 bytes")
let key = hmacKey(secret)

let authCfg = authConfig(
  users = sqliteUserStore(authDb),
  grants = sqliteGrantStore(authDb),
  jwtKey = key,
  issuer = "example-api",
  audience = "example-web")

case validateAuthConfig(authCfg)
of Err(e): quit("auth config: " & e)
of Ok(_): discard

let app = stratus(newGraph())
  .around(withSessions(sessionStore, productionSessionConfig()))
  .around(authenticate(authCfg))
  .mount("/api", routes()
    .post("/login").handle(apiLogin)
    .post("/refresh").handle(apiRefresh)
    .post("/logout").handle(apiLogout)
    .get("/me").around(requireAuth()).handle(apiMe))
  .mount("/app", routes()
    .around(csrfMiddleware(csrfCfg))          # solo browser
    .post("/login").handle(browserLogin)
    .post("/logout").handle(browserLogout)
    .get("/me")
      .around(requireAuth(uaRedirect("/login")))
      .handle(browserMe)
    .get("/admin")
      .around(requireRole("admin", uaRedirect("/login")))
      .handle(browserAdmin))
```

Reglas de montaje:

1. **`withSessions` es el más externo.** Así el 404, el CSRF y el guard ven la
   sesión. Si queda adentro, `sessionOf(x)` devuelve un handle detached y las
   escrituras son no-op.
2. **`authenticate` va después de sesiones y antes de los guards.** Es
   permisivo: sin credencial no hay principal, pero no corta. Un guard decide.
3. **Los guards son `around`, no `before`.** En este `stratus`, `before` recibe
   un `Handler`; `around` recibe un `Middleware`. `requireAuth()` y
   `requireRole()` son middlewares.
4. **CSRF solo en el subárbol browser.** Un request con `Authorization: Bearer`
   no usa cookies y no necesita CSRF; montarlo en `/api` solo agrega ruido.
5. **La API y el browser pueden compartir `authenticate`.** La política de
   “sin credencial” se elige por subárbol con `requireAuth(policy)`.

## `AuthConfig`

| Campo | Default | Qué hace |
|---|---|---|
| `users` | obligatorio | `UserStore` de `oath` |
| `grants` | obligatorio | `GrantSource` de `aegis` |
| `jwtKey` | obligatorio para API | clave HMAC; si está vacía, no hay Bearer |
| `issuer` / `audience` | obligatorios con JWT | claims esperados |
| `accessTtlSeconds` | 900 | vida del access token |
| `policy` | `uaFault()` | 401 JSON o redirect para `requireAuth()` |
| `sessionUserKey` | `"uid"` | clave de sesión con el `public_id` |
| `sessionVersionKey` | `"ver"` | clave de sesión con `auth_version` |
| `sessionScopeKey` | `"scope"` | clave de sesión con el tenant |

`validateAuthConfig` falla al arrancar si el TTL es <= 0, si la política de
redirect no tiene location, o si hay clave JWT sin issuer/audience. Una mala
configuración no debe aparecer como 500 en el primer login.

## Flujo browser (sesión)

1. El navegador pide `GET /app/csrf`; `anchor` emite una cookie firmada y
   devuelve el token.
2. `POST /app/login` con `X-XSRF-TOKEN` y `Origin`. El handler llama
   `loginBrowser(x, cfg, email, password, hasher)`.
3. `loginBrowser`:
   - verifica credenciales con `oath.authenticate`;
   - carga el usuario y sus roles;
   - llama `s.regenerate()` (anti fixation) y falla si el CSPRNG falló;
   - escribe `uid`, `ver` y `scope` en la sesión.
4. `withSessions` guarda la sesión y emite `__Host-sid` (o `sid` en
   desarrollo): HttpOnly, Secure, SameSite=Lax.
5. En el siguiente request, `authenticate` lee la cookie, recarga el usuario y
   sus roles, compara `ver` contra `auth_version`, y bindea `kPrincipal`.
6. `logoutBrowser(x)` destruye la sesión y `helm` expira la cookie.

El navegador **nunca** recibe un JWT. Si el frontend necesita llamar a otra
API, el BFF puede mintear un access token corto desde la sesión.

### Cuándo redirigir y cuándo 401

- `uaFault()`: API. Responde 401 JSON y `WWW-Authenticate: Bearer`.
- `uaRedirect("/login")`: browser. Responde 303 a `/login?next=<path>`. El
  `next` es siempre un path del request, no una URL del cliente.

Un token inválido en una ruta pública **no** se ignora: es 401. Un request sin
credencial en una ruta pública sigue.

## Flujo API (Bearer + refresh)

1. `POST /api/login` con email/password. El handler llama
   `loginApi(cfg, refresh, email, password, hasher, now)`.
2. `loginApi` devuelve `TokenPair`:
   - `access_token`: JWT HS256, 900 s, con `sub`, `scope`, `authv`, `roles`;
   - `refresh_token`: 256 bits opacos, guardados solo como SHA-256;
   - `expires_at`, `refresh_expires_at`.
3. El cliente manda `Authorization: Bearer <access>`.
4. `POST /api/refresh` con el refresh. `refreshApi` rota:
   - el token presentado se marca usado con CAS;
   - se crea el siguiente en la misma familia;
   - se recargan usuario y roles;
   - se emite un access nuevo.
5. Presentar un refresh ya usado revoca la familia entera (`aeRefreshReused`).
6. `POST /api/logout` revoca la familia (`revokeRefresh`). Es idempotente.

El cliente debe guardar el refresh en almacenamiento seguro del sistema
(Keychain/Keystore), nunca en `localStorage`. Las respuestas con tokens
deben llevar `Cache-Control: no-store`.

### Handler de login API

```nim
proc apiLogin(x: Exchange) {.passive.} =
  let email = jsonField(x, "email")        # tu parser de body
  let password = jsonField(x, "password")
  case loginApi(cfg, refresh, email, password, hasher, toUnix(getTime()))
  of Ok(pair):
    noStore(x)                             # tokens nunca cacheables
    x.respond(json(serializePair(pair)))   # tu DTO
  of Err(e):
    x.fail(e)                              # AuthError -> Fault + no-store
```

No serialices `TokenPair` con `respondJson` genérico si tu encoder no está
probado: armá el JSON con `jot` como en el ejemplo. Lo importante es el
terminal: `noStore` en éxito, `x.fail(e)` en error.

### Errores

| `AuthError` | HTTP | Cuándo |
|---|---|---|
| `aeInvalidCredentials` | 401 | email/password incorrectos |
| `aeTokenInvalid` | 401 | firma, issuer, audience, exp o `typ` inválido |
| `aeRefreshInvalid` | 401 | token desconocido |
| `aeRefreshExpired` | 401 | refresh vencido |
| `aeRefreshReused` | 401 | reuso; familia revocada |
| `aeRefreshRevoked` | 401 | familia ya revocada |
| `aeAccountDisabled` | 403 | cuenta deshabilitada |
| `aeAccountLocked` | 403 | cuenta bloqueada |
| `aeEmailTaken` | 409 | registro duplicado |
| `aeInvalidEmail` | 422 | email inválido |
| `aeWeakPassword` | 422 | password fuera de política |
| `aeStoreFailed` / `aeInternal` | 500 | falla de configuración o store |

El detalle de un 500 no se envía al cliente; `problemJson` lo omite.

## Guards

```nim
// API: 401 JSON
.get("/me").around(requireAuth()).handle(me)

// Browser: redirect
.get("/app").around(requireAuth(uaRedirect("/login"))).handle(home)

// Rol
.get("/admin").around(requireRole("admin")).handle(admin)

// Cualquiera de varios roles
.get("/staff").around(requireAnyRole(@["admin", "editor"])).handle(staff)
```

`requireAuth()` usa la política que `authenticate` bindeó. Las sobrecargas
con `UnauthPolicy` permiten que un mismo `authenticate` sirva a un subárbol
API y a uno browser.

`x.principal()` responde con la política configurada si no hay principal y
devuelve un `Principal` cero. `x.principalOrNone()` devuelve
`Result[Principal, bool]` para ramificar sin cortar. `x.hasPrincipal()` es la
consulta booleana.

## Autorización por roles

En el MVP el principal lleva roles directos:

```nim
if p.hasRole("admin"): ...
if p.hasAnyRole(@["admin", "editor"]): ...
```

Los roles se cargan de `user_roles` con scope. No se confía en un rol que
venga del cliente: el JWT está firmado por el servidor y la sesión se recarga
del store.

La fase 4 agrega permisos e `requirePermission`; ver
`docs/auth-roadmap.md`.

## Persistencia

`breeze/auth_store` crea:

- `users`: `id` interno, `public_id` público, email único, hash, status,
  `email_verified`, `auth_version`;
- `roles`, `permissions`, `role_permissions`, `user_roles` (con scope);
- `refresh_tokens`: familia, hash, expiración, uso, revocación y scope.

`migrateAuth` es idempotente y seedea `user`/`admin`.

Los adapters son SQLite; el schema es dialect-aware, pero un adapter
PostgreSQL es trabajo nuevo (placeholders, tipos y migraciones). No lo
simules con el de SQLite.

Usa un archivo `auth.db` separado de `sessions.db`. Cada store tiene su propio
`Lock` sobre una conexión; apuntar dos stores a la misma conexión con dos
locks no es seguro. Si en el futuro querés una sola base, hay que compartir el
lock y migrar el adapter de sesiones.

### Registro

```nim
case registerUser(authDb, email, password, hasher)
of Ok(u): discard
of Err(e): discard
```

`registerUser` normaliza el email, valida el password, hashea, inserta el
usuario y le asigna `user` en una transacción. Si el rol no existe, la
transacción se revierte.

### Cambio de password y revocación

`setPassword` incrementa `auth_version`. `bumpAuthVersion` hace lo mismo de
forma explícita. En la sesión browser, el próximo request compara `ver` y
destruye la sesión si no coincide. En API, el access token sigue válido hasta
su `exp`: la verificación de `authv` contra el store es fase 4.

## Operación

- **Clave JWT**: `AUTH_JWT_KEY`, al menos 32 bytes aleatorios. Con HS256 todo
  verificador puede emitir; no lo compartas con servicios que no deban firmar.
- **Cookies**: producción `__Host-sid`, Secure, HttpOnly, SameSite=Lax.
  Desarrollo `sid` sin Secure.
- **Proxy**: configurá `publicOrigin` y `trustProxy` en CSRF; `stratus` no
  reescribe `X-Forwarded-Proto` para auth.
- **Purga**: `refresh.purge(now)` borra vencidos; `helm` purga sesiones. En el
  MVP es oportunista; fase 7 lo hace programado.
- **Logs**: nunca loguees `Authorization`, refresh, cookies, hashes ni
  passwords. El `reason` de una decisión no lleva PII.

## Cómo testear

- **Unitario sin HTTP**: `oath` con stores fake y un reloj fijo; `aegis` con
  matrices de roles.
- **Integración HTTP**: armá el chain con `withSessions` + `authenticate` y
  llamá el `Handler` con un `Exchange` y `Request` reales. Es lo que hacen
  `tests/test_auth.nim` y `tests/test_auth_store.nim`.
- **Extremo a extremo**: `examples/auth/main.nim` + curl. Cubre login browser
  con CSRF, login API, `/me`, refresh, reuse y logout.
- **SQLite real**: `openAuthDb(":memory:")` + `migrateAuth` prueba uniques,
  cascadas y transacciones.

## Errores comunes

1. Montar `authenticate` sin `withSessions` y esperar que `loginBrowser`
   funcione. Devuelve `aeInternal` a propósito.
2. Usar `.before(requireAuth())`. El guard es `Middleware`: `.around(...)`.
3. Montar CSRF sobre `/api`. El Bearer no lo necesita.
4. Guardar el JWT en `localStorage`.
5. Confiar en roles enviados por el cliente.
6. Comparar emails sin normalizar; SQLite es case-sensitive.
7. Compartir una conexión SQLite entre el store de sesiones y el de auth con
   dos locks distintos.
8. Poner `Set-Cookie` con `Secure` en `http://localhost` y no ver la cookie.
9. Redirigir a `next` sin validar que sea un path.
10. Creer que `authVersion` revoca access tokens hoy. Solo invalida sesiones
    browser; la revocación inmediata de Bearer es fase 4.

## Rendimiento

- Cada request con sesión hace dos queries: usuario y roles. Es correcto y
  simple; un caché de principal con invalidación es fase 4.
- PBKDF2 con 600k iteraciones bloquea el lane durante el login. Es el costo
  buscado, pero no lo pongas en un endpoint de listado ni en un job masivo.
  Para tráfico alto, rate limiting y un pool de hashing son fases B/7.
- La verificación de Bearer es stateless: no toca la base. Ese es el motivo
  por el que el access token dura 900 s y no se revoca al instante.

## Límites actuales

- Sin rate limiting ni lockout.
- Sin verificación de email ni reset de password.
- Sin MFA/passkeys.
- Sin listado/revocación de sesiones por usuario.
- Sin revocación inmediata de access tokens.
- HS256 únicamente; sin JWKS.
- Sin CORS helper para API cross-origin.
- `auth.db` y `sessions.db` separadas.

El roadmap (`docs/auth-roadmap.md`) detalla cómo se cierra cada uno.