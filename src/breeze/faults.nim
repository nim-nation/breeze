## breeze/faults — the siphon -> stratus bridge.
##
## siphon speaks DbFailure. stratus speaks Fault. The mapping between the two
## is HTTP policy, so it lives in Breeze, not in either package.

import std/result
import stratus/http
import siphon/values
import siphon/failure
import tide

proc toFault*(f: DbFailure): Fault =
  case f.kind
  of dfNotFound:
    notFound(f.detail)
  of dfConflict:
    conflict(f.detail)
  of dfInvalid:
    invalid((if f.field.len > 0: f.field else: "request"), f.detail)
  of dfUnavailable:
    tooMany((if f.retryAfterMs > 0: f.retryAfterMs else: 1000))
  of dfInternal:
    internal(f.detail)

proc toFault*[T](r: Result[T, DbFailure]): Result[T, Fault] =
  r.mapErr(proc (f: DbFailure): Fault = toFault(f))

proc toFault*[T](r: Result[T, DbError]): Result[T, Fault] =
  ## One step for the common case: DbError -> DbFailure -> Fault.
  ## The classification still happens in siphon; Breeze only names the
  ## composition so handlers do not have to spell it out.
  r.mapErr(proc (e: DbError): Fault = toFault(e))

proc toFault*(e: DbError): Fault =
  ## Convenience for a single error at a boundary that already unwrapped.
  toFault(failureOf(e))
