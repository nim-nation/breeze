## breeze — HTTP policy at the domain boundary.
##
## Breeze is the only package that knows `siphon` and `stratus` at the same
## time. It owns the mapping from database outcomes to HTTP faults and the
## result-aware JSON terminal for those outcomes.
##
## `import breeze` gives you:
##   breeze/httpglue       dep, respondJson(Result[T, DbError/DbFailure])
##   breeze/faults          DbError/DbFailure -> Fault
##   breeze/session_store   SQLite SessionStore for helm (siphon + helm)
##
## Auth is opt-in: `import breeze/auth` and `import breeze/auth_store`
## deliberately stay out of this umbrella. OAuth is opt-in too: use
## `breeze/oauth`, `breeze/oauth_routes`, `breeze/oauth_store` and, for apps
## with `oath` + `breeze/auth` + `helm`, `breeze/oauth/oath_consumer`.
##
## Generic Result composition belongs to `tide`. Generic HTTP responses and
## extraction belong to `stratus`. Breeze does not duplicate them.
##
## Dependency direction: breeze -> vessel, breeze -> stratus,
## breeze -> siphon, breeze -> anchor/helm (session store). siphon remains a
## leaf and never imports vessel or stratus.

import breeze/httpglue
import breeze/faults
import breeze/session_store
export httpglue
export faults
export session_store
