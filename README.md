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
 └── breeze    (política siphon -> stratus)
      ├── vessel
      ├── stratus
      ├── siphon
      └── tide
```

- **vessel** es una hoja: no conoce HTTP ni SQL.
- **siphon** sigue siendo una hoja: no conoce vessel, stratus ni HTTP.
- **stratus** sigue siendo un kernel: no conoce SQL.
- **tide** es una hoja: solo conoce `std/result`.
- **breeze** es el único que conoce a los tres.

## Módulos

| Módulo | Qué aporta |
|---|---|
| `breeze/httpglue` | `dep` y `respondJson(Result[T, DbError/DbFailure])` |
| `breeze/faults` | `DbFailure`/`DbError` -> `Fault`, `toFault` |

Los terminales genéricos (`respondJson` plano, `respondJson(Result[T, Fault])`) viven
en **stratus**. Los combinadores de `Result` viven en **tide**.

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
  dos de `vessel`, `stratus` y `siphon`, no va acá.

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
breeze/src
```

## Tests

```sh
cd breeze
NIMONY=$HOME/Scripts/nimony/bin/nimony ./run-tests.sh
```

Cubre **19 checks**: mapeo de errores, terminales `respondJson(Result)` y la
composición canónica contra un `Exchange` real y SQLite en memoria.

## Regla

Breeze es el borde, no un cajón. Si una abstracción no es política HTTP de
dominio ni glue siphon -> stratus, no va aquí.
