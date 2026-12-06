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

Los terminales genéricos (`respondJson` plano, `respondJson(Result[T, Fault])`) viven
en **stratus**. Los combinadores de `Result` viven en **tide**.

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
breeze/src
```

## Tests

```sh
cd breeze
NIMONY=$HOME/Scripts/nimony/bin/nimony ./run-tests.sh
```

Cubre **33 checks**: mapeo de errores, terminales `respondJson(Result)`, la
composición canónica contra un `Exchange` real y SQLite en memoria, y el
store de sesiones (migración, CRUD, expiración, purga y upsert).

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

## Regla

Breeze es el borde, no un cajón. Si una abstracción no es política HTTP de
dominio ni glue siphon -> stratus, no va aquí.
