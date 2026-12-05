# breeze — agent notes

Breeze is the HTTP policy boundary between domain results and Stratus.
It is the only package allowed to know `siphon` and `stratus` together.

## Canonical composition

```nim
proc getUser(x: Exchange) {.passive.} =
  let id = Query[int](name: "id").get(x)
  let db = x.resolve(kDb)
  let u = db.query(users).where(users.id == id).findOne(User, db)
  x.respondJson(u)
```

- Data transformations are value-first.
- HTTP effects are Exchange-first.
- Separate the calculation from the effect: `let u = ...`; `x.respondJson(u)`.
- The handler ends in `respond` or `respondJson`.
- No `must`, no `unwrap`, no ad-hoc `case r` in the canonical path.

## Nimony 0.6.5 syntax note

Generic UFCS with brackets does **not** compile:

```nim
q.findOne[User](db)   # error: undeclared field
```

Use the typedesc form:

```nim
q.findOne(User, db)
q.findAll(User, db)
```

## What belongs here

Only glue that needs at least two of `vessel`, `stratus` and `siphon`:

- `DbError`/`DbFailure` -> `Fault` mapping;
- `respondJson(Result[T, DbError/DbFailure])`;
- `dep` (vessel + stratus);
- future auth, validation, pagination and fault-observability policy.

## What does not belong here

- Generic Result combinators: use `tide`.
- Plain `respondJson` or `respondJson(Result[T, Fault])`: use `stratus`.
- Request extractors such as `get`: use `stratus`.
- `must`/`unwrap`: not part of the canonical API.
- SQL, router, DI, business logic.

## Review checklist

1. Does this helper need two of vessel/stratus/siphon? If not, it is in the wrong package.
2. Is the subject clear? Data value-first; HTTP Exchange-first.
3. Does the handler end in one terminal action?
4. Did you avoid a second way to do the same thing?
5. Run `./run-tests.sh` and keep the composition test green.
