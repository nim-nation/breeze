## breeze/httpglue — domain-aware handler glue.
##
## The Exchange is the subject of HTTP effects: `x.dep(k)` and
## `x.respondJson(result)`. Data transformations stay value-first in
## Stratus and Siphon.
##
## This module owns only the Siphon -> Stratus policy. Generic JSON responses
## and value-first extraction live in Stratus; generic Result composition
## lives in tide.

import std/result
import vessel
import stratus/http
import siphon/values
import siphon/failure
import ./faults

template dep*[T](x: Exchange; k: Key[T]): T =
  ## Resolve a dependency or fail the request with 500 and leave the handler.
  ## In a sealed app this is a wiring bug, not an expected outcome.
  case x.scope.get(k)
  of Ok(v): v
  of Err(e):
    x.fail(internal($e))
    return

proc respondJson*[T](x: Exchange; r: Result[T, DbFailure]) =
  ## Map a database failure to an HTTP fault at the boundary.
  x.respondJson(toFault(r))

proc respondJson*[T](x: Exchange; r: Result[T, DbError]) =
  ## One step from the driver error to the HTTP response.
  x.respondJson(toFault(r))
