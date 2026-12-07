# Roadmap de autenticación y autorización

Este documento es la referencia de las fases que siguen. Cada fase dice qué
se construye, en qué paquete, qué datos cambian, cómo se acepta y qué riesgo
tiene. El orden es deliberado: primero se hace confiable la identidad y el
rol, después el recurso, y recién al final el lenguaje de políticas.

## Resumen de fases

| Fase | Objetivo | Paquetes | Depende de | Estado |
|---|---|---|---|---|
| 0 | unique compuesto | siphon | — | hecho |
| 1 | principal/roles/Decision | aegis | — | hecho |
| 2 | passwords/refresh/JWT | oath | sigil, aegis | hecho |
| 3 | Bearer/sesión/guards/schema | breeze | 0–2 | hecho |
| 4 | permisos, herencia, `requirePermission` | aegis, breeze, auth_store | 0–3 | siguiente |
| 5 | ABAC, ownership, tenancy, filtros | aegis, breeze, auth_store | 4 | después |
| 6 | Gates/Policies/auditoría | aegis, breeze | 5 | después |
| 7 | lifecycle, MFA, revocación, JWKS | oath, breeze | 4+ | futuro |

## Primer corte concreto de la fase 4

Para que la fase 4 sea una entrega y no un paraguas:

1. `siphon`: crear `role_inherits` y su unique compuesto (ya soportado).
2. `aegis`: `RoleCatalog` + `buildAcl` + test de ciclo/duplicado/padre faltante.
3. `breeze/auth_store`: `sqliteRoleCatalog` + `loadAcl` + seed de permisos de
   ejemplo; test con SQLite real.
4. `breeze/auth`: `AuthConfig.acl`, `requirePermission`, `x.can`; test de
   matriz rol/permiso/scope.
5. `breeze`: actualizar `docs/auth.md` con permisos y el ejemplo con un
   endpoint `requirePermission`.
6. Cierre: `ci/check.sh` de cada paquete, ejemplo HTTP y curl de 403.

## Estado actual (fases 0–3)

Implementado y probado:

- `siphon`: unique compuesto como `CREATE UNIQUE INDEX`.
- `aegis`: principal, roles, herencia en memoria, grants con scope,
  `Decision` allow/deny/abstain, `seal` con ciclos y duplicados.
- `oath`: PBKDF2-HMAC-SHA256, login, refresh opaco rotativo con reuse
  detection, access JWT HS256, `public_id` opaco, `auth_version`,
  `bumpAuthVersion`, TTL validado.
- `breeze/auth`: Bearer + sesión, `kPrincipal`, `requireAuth`,
  `requireRole`, `requireAnyRole`, login/logout browser, `loginApi`,
  `refreshApi`.
- `breeze/auth_store`: schema, migraciones, stores SQLite, registro
  transaccional, scope en refresh.

Límites conocidos: ver la última sección de `docs/auth.md`.

## Fase paralela — Cliente OAuth2 (implementado)

`breeze/oauth` es el transporte: token exchange, userinfo, device polling,
`SecretBox` ChaCha20-Poly1305 y el puerto `OAuthConsumer`. No crea sesiones ni
emite tokens: llama a `OAuthConsumer` (`onAuthenticated`, `onLinkRequired`,
`onDeviceAuthorized`).

- `breeze/oauth_routes` monta start/callback/link/unlink y device flow.
- `breeze/oauth_store` implementa los stores SQLite de state, device flow e
  identidades externas.
- `breeze/oauth/oath_consumer` es el adapter opt-in para apps que usan
  `oath` + `breeze/auth` + `helm`.
- `oath/oauth` queda como core sin HTTP.
- Tests: core en `oath`; transporte/rutas/stores y consumidor falso en
  `breeze`. Guía y pendientes: [oauth.md](oauth.md). Esta fase es paralela a
  4–7 y no cambia el modelo de RBAC.

---

## Fase 4 — RBAC completo

**Objetivo:** que un permiso (`posts.update`, `users.manage`) sea la unidad de
autorización, que los roles puedan heredar y que el servidor pueda cambiar
roles sin redeploy.

### Datos

El schema ya tiene `roles`, `permissions`, `role_permissions` y `user_roles`.
Falta la herencia persistida. Agregar con siphon:

```nim
schema role_inherits:
  model RoleInheritRow
  id increments
  role_id bigint references roles.id ondelete cascade
  parent_id bigint references roles.id ondelete cascade
  unique(role_id, parent_id)
```

- `unique(role_id, parent_id)` impide duplicados y ciclos directos; los
  ciclos largos los detecta `aegis.seal`.
- Migración: crear tabla, backfill desde un seed opcional, sin tocar
  `user_roles`.
- `migrateAuth` ejecuta la nueva DDL con `IF NOT EXISTS`; el `check` de
  siphon ya detecta el índice compuesto faltante.

### `aegis`

Ya tiene `RoleDef`, `inherits`, `seal` y `permissionsFor`. Falta el constructor
desde datos y un caché seguro:

```nim
type
  RoleCatalog* = object
    roles*: seq[RoleDef]          # name, permissions, inherits
    grants*: seq[Grant]

proc buildAcl*(c: RoleCatalog): Result[Acl, AclError]
```

- `buildAcl` define roles, asigna grants, llama `seal` y devuelve el ACL.
- El ACL es inmutable después de `seal`.
- Agregar `permissionMatches` con namespacing exacto (`posts.*` no existe en
  esta fase; se decide explícitamente si se quiere wildcard y se documenta).
- `can` sigue usando los roles del principal; `canFor` recarga por scope.

### `breeze/auth_store`

- `sqliteRoleCatalog(db): Result[RoleCatalog, DbError]`:
  - `SELECT name FROM roles`;
  - `SELECT role_id, permission_id` unidos a nombres;
  - `SELECT role_id, parent_id` de `role_inherits`;
  - `SELECT user_id, role_id, scope` de `user_roles`.
- `loadAcl(db)` compone `buildAcl`.
- CRUD administrativo (funciones, no HTTP):
  - `createRole`, `deleteRole`, `grantPermission`, `revokePermission`,
    `assignRole`, `revokeRole`;
  - todas idempotentes y transaccionales cuando tocan más de una tabla.
- `GrantSource` se puede reemplazar por un `AclSource` que devuelva el ACL
  versionado; el contrato HTTP no cambia.

### `breeze/auth`

- `AuthConfig` gana `acl: Acl` (estático, sellado al boot) o
  `aclFor: proc (): Result[Acl, string]` (dinámico, con caché).
- `requirePermission*(permission: string): Middleware`:
  - sin principal → política de no autenticado;
  - con principal y `acl.can(p, permission)` false → 403;
  - con `hideAsNotFound` → 404 (se usa en recursos, no en gates globales).
- `requireAllPermissions` / `requireAnyPermission` si aparecen casos reales;
  no agregar API especulativa.
- `x.can(permission)` como helper de handler, sin respuesta automática.

### Aceptación

- Matriz principal × rol × permiso × scope:
  - rol directo, rol heredado, permiso directo, permiso heredado;
  - permiso inexistente = deny;
  - principal sin roles = deny;
  - scope global aplica a todos; scope puntual solo al suyo.
- `seal` rechaza ciclo, padre inexistente y rol duplicado.
- Cambiar `role_permissions` y reconstruir el ACL cambia la decisión sin
  redeploy.
- Un endpoint con `requirePermission` devuelve 403, no 500, cuando falta el
  permiso.
- Test de regresión: un rol borrado del catálogo no deja grants huérfanos
  (cascade o validación).

### Riesgos

- **Caché de ACL:** si se cachea sin versión, un cambio de rol tarda en
  verse. Empezar con reconstrucción al boot; agregar `acl_version` cuando
  exista administración en caliente.
- **Explosión de permisos:** nombres con namespace (`resource.action`), no
  frases.
- **Herencia circular:** la validación tiene que correr en el boot, no en el
  request.

---

## Fase 5 — ABAC, ownership, tenancy y scoping de queries

**Objetivo:** decidir sobre un recurso concreto y, sobre todo, que un listado
no devuelva filas que el usuario no puede ver.

### Tipos en `aegis`

```nim
type
  Resource* = object
    kind*: string
    id*: string
    ownerId*: string
    scope*: string
    attrs*: Table[string, string]

  Context* = object
    now*: int64
    method*: string
    ip*: string
    attrs*: Table[string, string]

  Check* = proc (p: Principal; r: Resource; c: Context): Decision {.closure.}
```

Helpers tipados, sin lenguaje de políticas:

- `owner(p, r)`, `sameTenant(p, r)`, `attrEq("status", "draft")`,
  `inList`, `notOlderThan`.
- `allow`, `deny(reason, hideAsNotFound)`, `abstain`.
- `combine` ya existe; el adapter finaliza abstain a deny.

### Scoping de listas

El check de ruta no protege un `findAll`. Agregar un AST de filtros:

```nim
type
  FilterKind* = enum fkAll, fkNone, fkEq, fkIn, fkAnd, fkOr, fkOwner
  Filter* = object
    kind*: FilterKind
    field*: string
    value*: string
    values*: seq[string]
    left*, right*: Filter
```

- `aegis` no conoce siphon.
- `breeze/auth_store` traduce `Filter` a `Cond` de siphon:
  `toCond(f: Filter; table: Table): Cond`.
- La policy de lectura devuelve `Filter`, no solo `Decision`.

### `breeze/auth`

- `authorize(resource, action)` que carga el recurso y devuelve 404 si no
  puede verlo, 403 si lo ve pero no puede operar.
- `visibleFilter(action)` para handlers de listado.
- `admin bypass` explícito y auditado, nunca un `if` global escondido.

### Multi-tenancy

- `Principal.scope` ya existe; `user_roles.scope` y `refresh_tokens.scope`
  también.
- Regla: un grant global aplica a todos los scopes; un grant con scope solo
  al seleccionado.
- En fase 5 se enforce: toda consulta de recursos con `scope` debe filtrar
  por `p.scope` salvo bypass de admin.
- Recursos de app necesitan columna `scope` (migración por tabla).

### Aceptación

- Usuario A no ve ni opera recursos de B: 404 en lectura, 403 en mutación
  cuando ya vio el recurso.
- Un listado con filtro no incluye filas de otro tenant, ni siquiera en el
  `count`.
- Owner puede editar su post; no puede editar el de otro; admin sí, y queda
  auditado.
- Tests de query: comparar SQL/params y resultados, no solo el status.
- Sin N+1: un listado no hace una query por fila para autorizar.

### Riesgos

- **Fuga por metadatos:** un 403 en un recurso ajeno revela existencia. Usar
  `hideAsNotFound` en lecturas.
- **Filtros incompletos:** cualquier endpoint de listado nuevo debe pasar por
  `visibleFilter`; agregar un test que recorra las rutas.
- **Admin bypass silencioso:** debe ser una decisión explícita, auditada y
  con un permiso propio.

---

## Fase 6 — Gates/Policies robustos y auditoría

**Objetivo:** un lugar único donde se decide, con composición predecible,
default deny y razones auditables.

### Registro en `aegis`

```nim
type
  Policy* = ref object
    resource*: string
    before*: seq[Check]              # admin bypass, tenant guard
    checks*: Table[string, Check]    # action -> check
    after*: seq[Check]               # auditoría; no cambia la decisión

  Registry* = ref object
    gates*: Table[string, Check]
    policies*: Table[string, Policy]
    default*: DecisionKind           # dkDeny

  ResourceResolver* = proc (kind, id: string): Result[Resource, string] {.closure.}
```

Orden de resolución (documentado y testeado):

1. Gates `before` globales (mantenimiento, super-admin, tenant isolation).
2. Policy `before` (bypass de admin, chequeo de tenant).
3. Check de la acción. Sin policy o acción → `abstain`.
4. `after` (auditoría). No puede cambiar la decisión.
5. `abstain` → `deny`.
6. El adapter HTTP traduce a 401/403/404 y registra el `reason`.

El primer `allow`/`deny` gana; `abstain` sigue. Eso evita el clásico “una
policy permitió y otra denegó, ¿quién gana?”.

### `breeze/auth`

- `authorize(gate, resource, action)` y `can(gate, resource, action)`.
- Bind del `Registry` en `AuthConfig`.
- `Fault`:
  - no autenticado → 401;
  - `deny` normal → 403;
  - `deny(hideAsNotFound)` → 404;
  - error de resolver → 500 (nunca allow).
- Auditoría: request id (usar `stratus/http/requestid` cuando esté estable),
  principal, acción, recurso, decisión, `reason`. Sin tokens ni PII.
- Modo `shadow`: evaluar y loguear sin bloquear, para comparar con el
  enforcement actual antes de activar.

### Aceptación

- Matriz principal × acción × recurso × contexto.
- Propiedad: sin policy = deny; `abstain` nunca permite.
- `before` puede cortar con allow/deny; `after` no cambia la decisión.
- Un resolver que falla no permite.
- Un `deny(hideAsNotFound)` responde 404 y no filtra existencia.
- Auditoría: toda decisión denegada tiene `reason`; un allow auditado no
  contiene secretos.
- `shadow` produce las mismas decisiones que el modo enforce antes de
  activarlo.

### Riesgos

- **Orden no obvio:** congelarlo en un test y en la documentación; no cambiarlo
  sin una fase.
- **Policies divergentes:** tests de matriz y un test de “toda acción
  registrada tiene check”.
- **Auditoría con PII:** definir campos permitidos y descartar el resto.

---

## Fase 7 — Endurecimiento y capacidades avanzadas

Esta fase agrupa lo que no bloquea el MVP pero sí una operación seria.

### 7.1 Revocación inmediata de access tokens

Hoy `authv` solo invalida sesiones browser. Opciones, en orden de costo:

1. **Cache de versiones:** al verificar Bearer, comparar `authv` contra un
   cache en memoria de `public_id -> auth_version`, con TTL corto. Un
   `bumpAuthVersion` invalida en el próximo refresh del cache.
2. **Denylist de `jti`:** mantener los `jti` revocados hasta `exp`. Más
   memoria, pero revocación exacta.
3. **Tokens asimétricos + introspección:** el servicio que emite es el único
   que firma; los demás verifican con JWKS y consultan revocación.

`bumpAuthVersion` ya existe en el port y en SQLite, así que la fase empieza
por el cache.

### 7.2 Gestión de dispositivos y sesiones

- `refresh_tokens` gana `user_agent`, `ip`, `label`, `last_used_at`.
- `GET /api/sessions` lista dispositivos; `DELETE /api/sessions/:id` revoca
  una familia.
- `logout all` revoca todas las familias del usuario y bumpea `auth_version`.
- Para sesiones browser, `helm` necesita un índice `user_id -> session_key` o
  metadata; hoy no lo tiene. Es una migración del store de sesiones.

### 7.3 Ciclo de vida de la cuenta

- Verificación de email: token de un solo uso, hash en DB, TTL, reenvío con
  rate limit.
- Reset de password: mismo patrón, revoca familias y bumpea `auth_version`.
- Cambio de password autenticado: verifica la actual, bumpea y revoca las
  demás sesiones.
- Bloqueo por intentos: contador por email/IP, ventana deslizante, backoff.
- Rate limiting de login/refresh/reset: `TooMany` ya existe en `stratus`;
  implementar en `breeze/auth` o en un middleware previo.

### 7.4 MFA y passkeys

- TOTP: secreto cifrado en reposo (hoy no hay AES en std; usar un KMS o un
  paquete externo), códigos de recuperación con hash.
- WebAuthn: requiere CBOR, COSE y verificación de firma; evaluar un paquete
  dedicado antes de meterlo en `oath`.
- El principal gana un método de auth (`amr`) y un flag `mfa`.

### 7.5 Tokens asimétricos y JWKS

- `sigil` fase 1 ya está diseñada para verificar OIDC (RS/PS/ES, JWK/JWKS).
- Falta **firmar**: el stdlib verifica RSA/ECDSA pero no firma; no hay
  Ed25519. Sin eso no hay emisión asimétrica autocontenida.
- Cuando exista, `oath.signAccess` usa una clave privada y publica JWKS;
  los demás servicios verifican sin poder emitir.
- Mientras tanto, HS256 obliga a que todo verificador pueda firmar. No lo
  presentes como separación emisor/verificador.

### 7.6 Service-to-service y OIDC

- Client credentials: `client_id`/`client_secret` hasheado, scopes, rotación.
- Tokens de servicio con `kind = pkService` y `scope`; `aegis` ya distingue
  `PrincipalKind`.
- OIDC consumer: `sigil` valida tokens externos; el mapeo de claims a
  `Principal` vive en `breeze/auth`.
- OIDC provider: bloqueado por firma asimétrica; no prometerlo hasta que el
  crypto lo permita.

### 7.7 Policy engine

- Solo si la matriz de policies tipadas se vuelve inmanejable.
- Integrar OPA/Cedar/CEL detrás de `PolicyStore`/`Check`, nunca en el core.
- El `Decision` con `reason` sigue siendo el contrato; el engine es un
  proveedor de decisiones, no un segundo modelo.

### 7.8 Operación

- Purga programada de refresh y sesiones.
- Key rotation de JWT y cookies con `previous` (anchor ya lo soporta para
  cookies; JWT necesita un key ring).
- Métricas: logins, fallos, refresh reuse, sesiones activas, latencia de
  hashing.
- Alertas: picos de 401, reuse detection, store errors.

---

## Orden recomendado y dependencias

```
Fase 4 (RBAC)        -> requiere unique compuesto (hecho)
Fase 5 (ABAC/scoping)-> requiere fase 4 y `Filter -> Cond`
Fase 6 (Policies)    -> requiere fase 5 (Resource/Context)
Fase 7.1/7.2         -> independiente; se puede adelantar si hay incidente
Fase 7.3             -> requiere rate limiting y email (infra)
Fase 7.5             -> bloqueada por crypto de firma en stdlib
```

## Definición de “fase terminada”

Una fase no está terminada hasta que:

1. El código nuevo tiene tests unitarios y de integración.
2. La documentación de uso y el roadmap están actualizados.
3. El `ci/check.sh` del paquete pasa con `nimony-src`.
4. Hay un ejemplo o test que demuestra el flujo completo.
5. Las decisiones de seguridad están escritas (no solo implementadas).
6. El rollback o la migración están documentados.