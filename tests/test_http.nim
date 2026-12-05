import std/[syncio, assertions, result]
import std/http/httpmsg
import stratus
import siphon
import breeze

{.feature: "assumeSync".}

var checks = 0
proc check(cond: bool; what: string) =
  inc checks
  if not cond:
    raiseAssert("FAIL: " & what)

let g = newGraph()
let kAnswer = g.value(Singleton, "answer", 42)

proc request(): Request =
  Request(meth: "GET", methodTag: TagId(0'u32), path: "/", query: "",
          headers: @[], body: "", peer: "127.0.0.1")

proc okHandler(x: Exchange) =
  let v = x.resolve(kAnswer)
  x.respondJson(ok[int, Fault](v))

proc failHandler(x: Exchange) =
  x.respondJson(err[int, Fault](notFound("missing")))

proc dbHandler(x: Exchange) =
  x.respondJson(ok[int, DbFailure](7))

proc dbFailHandler(x: Exchange) =
  x.respondJson(err[int, DbError](DbError(kind: deNotFound, what: "user")))

let x1 = newExchange(request(), resolver(g), newHttpTags())
okHandler(x1)
check(x1.pending.status == 200, "dep + respondJson status")
check(x1.pending.data == "42", "respondJson body")

let x2 = newExchange(request(), resolver(g), newHttpTags())
failHandler(x2)
check(x2.pending.status == 404, "Result Err becomes 404")

let x3 = newExchange(request(), resolver(g), newHttpTags())
dbHandler(x3)
check(x3.pending.status == 200, "db composition ok status")
check(x3.pending.data == "7", "db composition ok body")

let x4 = newExchange(request(), resolver(g), newHttpTags())
dbFailHandler(x4)
check(x4.pending.status == 404, "db composition maps DbError")

echo "ok: " & $checks & " checks"
