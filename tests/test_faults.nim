import std/[syncio, assertions]
import stratus
import siphon
{.feature: "assumeSync".}

import breeze

var checks = 0
proc check(cond: bool; what: string) =
  inc checks
  if not cond:
    raiseAssert("FAIL: " & what)

let nf = toFault(failureOf(DbError(kind: deNotFound, what: "user 42")))
check(nf.kind == NotFound, "not found -> NotFound")

let conflict = toFault(failureOf(DbError(kind: deUnique, tableName: "users",
                                         columnName: "email", detail: "dup")))
check(conflict.kind == Conflict, "unique -> Conflict")

let inv = toFault(failureOf(DbError(kind: deForeignKey, tableName: "posts",
                                    columnName: "user_id", detail: "missing")))
check(inv.kind == Invalid, "fk -> Invalid")

let busy = toFault(failureOf(DbError(kind: deBusy, waitedMs: 0)))
check(busy.kind == TooMany, "busy -> TooMany")

let internal = toFault(failureOf(DbError(kind: deType, typeColumn: "id",
                                         expected: "int64", got: "text")))
check(internal.kind == Internal, "type -> Internal")

let mapped = toFault(toFailure(err[int, DbError](DbError(kind: deNotFound, what: "x"))))
case mapped
of Err(f): check(f.kind == NotFound, "result mapping")
of Ok(_): check(false, "result mapping should fail")

let direct = toFault(DbError(kind: deNotFound, what: "direct"))
check(direct.kind == NotFound, "single DbError -> Fault")

echo "ok: " & $checks & " checks"
