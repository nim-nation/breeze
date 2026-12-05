## Canonical composition: the data pipeline is value-first, the HTTP
## terminal is Exchange-first.
##
##   let u = conn.query(users).where(users.id == id).findOne(User, conn)
##   x.respondJson(u)
##
## against a real SQLite connection and a real Exchange.

import std/[syncio, assertions, strutils]
import std/http/httpmsg
import stratus
import siphon
import breeze

{.feature: "assumeSync".}

schema users:
  model User
  id increments
  email text unique
  name text
  active bool default true
  bio text nullable

var checks = 0
proc check(cond: bool; what: string) =
  inc checks
  if not cond:
    raiseAssert("FAIL: " & what)

# ------------------------------------------------------------------- db --

let opened = openDb(":memory:")
case opened
of Err(e):
  raiseAssert("open failed: " & $e)
of Ok(db):
  case db.execAll(createStatements(users.meta))
  of Ok(_): discard
  of Err(e): raiseAssert("ddl failed: " & $e)

  discard db.insert(users, NewUser(email: "ada@example.com", name: "Ada"))
  discard db.insert(users, NewUser(email: "grace@example.com", name: "Grace"))

  let g = newGraph()
  let kDb = g.value(Singleton, "db", db)

  # ------------------------------------------------------------- handlers --

  proc listUsers(x: Exchange) {.closure.} =
    let conn = x.resolve(kDb)
    let us = conn.query(users).orderBy(users.id).findAll(User, conn)
    x.respondJson(us)

  proc getUser(x: Exchange) {.closure.} =
    let id = Query[int](name: "id").get(x)
    let conn = x.resolve(kDb)
    let u = conn.query(users).where(users.id == id).findOne(User, conn)
    x.respondJson(u)

  # ---------------------------------------------------------------- calls --

  proc request(query: string): Request =
    Request(meth: "GET", methodTag: TagId(0'u32), path: "/", query: query,
            headers: @[], body: "", peer: "127.0.0.1")

  let x1 = newExchange(request(""), resolver(g), newHttpTags())
  listUsers(x1)
  check(x1.pending.status == 200, "list status")
  check(x1.pending.data.contains("\"Ada\"") and
        x1.pending.data.contains("\"Grace\""), "list body has both rows")

  let x2 = newExchange(request("id=2"), resolver(g), newHttpTags())
  getUser(x2)
  check(x2.pending.status == 200, "get status")
  check(x2.pending.data.contains("\"Grace\""), "get body")

  let x3 = newExchange(request("id=999"), resolver(g), newHttpTags())
  getUser(x3)
  check(x3.pending.status == 404, "missing row is 404")

  # A closed connection is an internal failure, not a 404.
  db.close()
  let x4 = newExchange(request(""), resolver(g), newHttpTags())
  listUsers(x4)
  check(x4.pending.status == 500, "closed db is 500")

echo "ok: " & $checks & " checks"
