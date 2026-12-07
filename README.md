# Breeze

Política HTTP en el borde del dominio. Breeze es el único paquete que conoce
**siphon** y **stratus** al mismo tiempo: traduce resultados de base de datos a
faults HTTP y ofrece el terminal `respondJson(Result)` para handlers.

## Dirección de dependencias

```
app
 ├── vessel    (DI standalone)
 ├── stratus   (HTTP, runtime)  -> vessel
 ├── siphon    (SQL, schema, migraciones)
 ├── tide      (composición de Result)
 ├── anchor    (cookies)
 ├── helm      (sesiones) -> anchor + stratus + vessel
 └── breeze    (política siphon -> stratus + session_store)
      ├── vessel
      ├── stratus
      ├── siphon
      ├── tide
      ├── anchor
      └── helm
```

- **vessel** es una hoja: no conoce HTTP ni SQL.
- **siphon** sigue siendo una hoja: no conoce vessel, stratus ni HTTP.
- **stratus** sigue siendo un kernel: no conoce SQL.
- **tide** es una hoja: solo conoce `std/result`.
- **anchor** es cookies; **helm** es sesiones; ninguno conoce siphon.
- **breeze** es el único que conoce a los tres (vessel/stratus/siphon), y
  aporta el adapter SQLite del `SessionStore` de helm.

## Módulos

| Módulo | Qué aporta |
|---|---|
| `breeze/httpglue` | `dep` y `respondJson(Result[T, DbError/DbFailure])` |
| `breeze/faults` | `DbFailure`/`DbError` -> `Fault`, `toFault` |
| `breeze/session_store` | `sqliteSessionStore(db)`, `migrateSessions(db)`, `openSessionsDb(path)` |
| `breeze/auth` | `authenticate(cfg)`, `requireAuth`, `requireRole`, login/logout browser y API |
| `breeze/auth_store` | schema siphon + `openAuthDb`, `sqliteUserStore`, `sqliteRefreshStore`, `sqliteGrantStore`, `registerUser` |
| `breeze/oauth` | transporte OAuth2, presets de proveedores, `SecretBox` y el puerto `OAuthConsumer` |
| `breeze/oauth_routes` | rutas montables de start/callback/link/unlink y device flow |
| `breeze/oauth_store` | SQLite para `oauth_states`, `oauth_device_flows` y `oauth_identities` |
| `breeze/oauth/oath_consumer` | adapter opt-in con `oath` + `breeze/auth` + `helm` |

Los terminales genéricos (`respondJson` plano, `respondJson(Result[T, Fault])`) viven
en **stratus**. Los combinadores de `Result` viven en **tide**.

`breeze/auth` y `breeze/auth_store` son **opt-in**: `import breeze` no los
re-exporta. Una app que solo usa Breeze para SQL no debe compilar
`sigil`/`helm`. Los módulos OAuth también son opt-in; `breeze/oauth` no
importa `breeze/auth`, solo el adapter `breeze/oauth/oath_consumer`.

`session_store` es el único módulo que conoce `helm` + `siphon`: helm define
el contrato, siphon ejecuta SQL, breeze los une. El payload de sesión se
guarda como BLOB porque es binario y contiene NUL. `save` es un upsert
completo (incluye `created_at`); `get` filtra filas vencidas.

## La composición canónica

Los datos fluyen value-first; el efecto HTTP termina con el `Exchange` como
sujeto:

```nim
proc getUser(x: Exchange) {.passive.} =
  let id = Query[int](name: "id").get(x)
  let db = x.resolve(kDb)
  let u = db.query(users).where(users.id == id).findOne(User, db)
  x.respondJson(u)
```

Lease: “traé el User con query(users), where(id), findOne(User, db); después
respondé JSON”.

Si querés ver la traducción del error:

```nim
let u = db.query(users).where(users.id == id).findOne(User, db).toFault()
x.respondJson(u)
```

Las dos formas terminan en la misma acción. La primera deja que Breeze aplique
la política; la segunda la hace visible.

## Reglas

- **Datos value-first**: `q.findOne(User, db)`, `r.toFault()`.
- **HTTP Exchange-first**: `x.resolve(k)`, `x.respondJson(result)`.
- **Un solo terminal**: el handler termina en `respond`/`respondJson`; no hay
  `must` ni unwrap imperativo en el medio.
- **Cálculo y efecto separados**: la query produce un `let`; el `respond` es la
  línea siguiente.
- **Una sola forma canónica**: Nimony 0.6.5 no soporta UFCS genérico con
  corchetes (`q.findOne[User](db)` no compila). La forma portable es
  `q.findOne(User, db)`.
- **Breeze solo contiene glue pairwise**: si una helper no necesita al menos
  dos de `vessel`, `stratus`, `siphon`, `anchor` y `helm`, no va acá.

## Qué no va en Breeze

- Combinadores de `Result` (`map`, `flatMap`, `mapErr`, `orElse`): van en
  `tide`.
- `respondJson` plano o `respondJson(Result[T, Fault])`: van en `stratus`.
- Extractores como `get`: van en `stratus`.
- `must`/`unwrap`: no van al camino canónico. Si hace falta un escape hatch
  para el medio del handler, se evalúa aparte.
- SQL, router, DI o lógica de negocio: en sus paquetes.

## Mapa de errores

| siphon `DbFailure` | stratus `Fault` |
|---|---|
| `dfNotFound` | `NotFound` |
| `dfConflict` | `Conflict` |
| `dfInvalid` | `Invalid` |
| `dfUnavailable` | `TooMany` |
| `dfInternal` | `Internal` |

La clasificación vive en siphon (`failureOf`); la representación HTTP vive
en Breeze (`toFault`). Ninguno de los dos invade al otro.

## Instalación

En el `nimony.paths` de tu app:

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
glyph/src
```

## Tests

```sh
cd breeze
./run-tests.sh
```

Cubre **212 checks**: mapeo de errores, terminales `respondJson(Result)`, la
composición canónica contra un `Exchange` real y SQLite en memoria, el store
de sesiones, la autenticación Bearer/sesión, el schema/adapters de auth y
OAuth2 (core en `oath`, transporte/rutas/stores y consumidor falso en
`breeze`).

## Autenticación

`breeze/auth` une `oath` (passwords, refresh, JWT), `aegis` (roles) y
`helm` (sesiones). El browser usa la sesión como raíz; la API usa Bearer.

```nim
import breeze/auth

let cfg = authConfig(users, grants, jwtKey, "example-api", "example-web")

let app = stratus(g)
  .around(withSessions(sessionStore, productionSessionConfig()))
  .around(authenticate(cfg))          # permisivo: bindea si hay credencial
  .mount("/api", routes()
    .post("/login").handle(apiLogin)
    .get("/me").around(requireAuth()).handle(me))
  .mount("/app", routes()
    .around(csrfMiddleware(csrfCfg))  # solo browser
    .get("/admin").around(requireRole("admin")).handle(admin))
```

- Un Bearer inválido es 401, nunca “anónimo”.
- `requireAuth()` usa la política de `authenticate`; `requireAuth(uaFault())`
  o `requireAuth(uaRedirect("/login"))` la sobrescriben por subárbol.
- `x.principal()` responde 401 si no hay binding; `x.principalOrNone()`
  permite ramificar.
- 401 de API lleva `WWW-Authenticate: Bearer`.
- `loginBrowser` regenera la sesión antes de escribir la identidad;
  `logoutBrowser` la destruye.
- `loginApi`/`refreshApi` devuelven un `TokenPair` (access + refresh rotativo).

`breeze/auth_store` trae el schema (`users`, `roles`, `permissions`,
`role_permissions`, `user_roles`, `refresh_tokens`) y los adapters SQLite
sobre una conexión + `Lock`. Usa un archivo `auth.db` distinto de
`sessions.db`: dos stores sobre la misma conexión necesitarían un lock
compartido, y el MVP no lo finge.

```nim
case openAuthDb("auth.db")
of Ok(a):
  discard migrateAuth(a)
  let users = sqliteUserStore(a)
  let refresh = sqliteRefreshStore(a)
  let grants = sqliteGrantStore(a)
  # registerUser(a, email, password, hasher)
of Err(e):
  echo $e
```

## OAuth2

`oath/oauth` es el core del protocolo; `breeze/oauth` el transporte y el
puerto `OAuthConsumer`; `breeze/oauth_routes` las rutas montables;
`breeze/oauth_store` los adapters SQLite. `breeze/oauth/oath_consumer` es el
adapter opt-in para apps que usan `oath` + `breeze/auth` + `helm`. Las rutas
nunca crean una sesión ni un token de la app: eso lo hace el consumidor.
Guía completa, wiring, providers y pendientes: [docs/oauth.md](docs/oauth.md).

## Sesiones

```nim
let opened = openSessionsDb("sessions.db")
case opened
of Ok(db):
  discard migrateSessions(db)
  let store = sqliteSessionStore(db)
  # app.around(withSessions(store, productionSessionConfig()))
of Err(e):
  echo $e
```

- Base dedicada `sessions.db`, WAL, `busy_timeout=5000`.
- Una conexión + `Lock` en el MVP; el pool por lane queda documentado.
- El store no sabe qué hay en el payload: recibe el key ya hasheado por helm.

## Documentación de auth

- [`docs/auth.md`](docs/auth.md): guía de montaje, flujos browser/API,
  guards, errores, operación y errores comunes.
- [`docs/auth-roadmap.md`](docs/auth-roadmap.md): fases 4–7 con datos,
  APIs, aceptación, riesgos y orden de implementación.
- [`docs/oauth.md`](docs/oauth.md): guía de OAuth2 (config, stores,
  consumer, rutas, device flow, seguridad y pendientes).
- `aegis/docs/roadmap.md`: permisos desde storage, ABAC, filtros y
  Gates/Policies.
- `oath/docs/roadmap.md`: ciclo de cuenta, rate limiting, dispositivos,
  revocación inmediata, MFA y tokens asimétricos.

## Regla

Breeze es el borde, no un cajón. Si una abstracción no es política HTTP de
dominio ni glue siphon -> stratus, no va aquí.
