import std/[syncio, assertions, result, strutils]
import siphon
import sigil
import aegis
import oath
import breeze/auth
import breeze/auth_store

{.feature: "assumeSync".}

var checks = 0
proc check(cond: bool; what: string) =
  inc checks
  if not cond:
    raiseAssert("FAIL: " & what)

proc mustOpen(): AuthDb =
  case openAuthDb(":memory:")
  of Ok(v): result = v
  of Err(e): raiseAssert("open: " & $e)

let a = mustOpen()

case migrateAuth(a)
of Ok(n): check(n >= 8, "migration statements")
of Err(e): raiseAssert("migrate: " & $e)

let cfg = PasswordConfig(iterations: 1000, saltLen: 16, keyLen: 32)
var hasher = PasswordHasher()
case newPasswordHasher(cfg)
of Ok(h): hasher = h
of Err(e): raiseAssert("hasher")

var ada = UserRecord()
case registerUser(a, " Ada@Example.COM ", "correct horse", hasher)
of Ok(u):
  ada = u
  check(u.email == "ada@example.com", "email normalized")
  check(u.status == userStatusActive, "active")
  check(u.authVersion == 1, "auth version")
  check(u.publicId.startsWith("usr_"), "public id")
of Err(e): raiseAssert("register: " & $e.kind)

case registerUser(a, "ada@example.com", "another one", hasher)
of Ok(_): check(false, "duplicate accepted")
of Err(e): check(e.kind == aeEmailTaken, "duplicate rejected")

case registerUser(a, "bad", "correct horse", hasher)
of Ok(_): check(false, "bad email accepted")
of Err(e): check(e.kind == aeInvalidEmail, "bad email rejected")

case registerUser(a, "short@example.com", "short", hasher)
of Ok(_): check(false, "short password accepted")
of Err(e): check(e.kind == aeWeakPassword, "short password rejected")

# Missing role rolls the whole transaction back.
case registerUser(a, "ghost@example.com", "correct horse", hasher,
                  defaultRole = "ghost")
of Ok(_): check(false, "missing role accepted")
of Err(e): check(e.kind == aeStoreFailed, "missing role rejected")

let users = sqliteUserStore(a)
case users.byEmail("ghost@example.com")
of Ok(_): check(false, "rolled back user exists")
of Err(e): check(e.kind == aseNotFound, "transaction rolled back")

case users.byEmail("ADA@EXAMPLE.COM")
of Ok(u): check(u.publicId == ada.publicId, "lookup normalizes email")
of Err(e): raiseAssert("normalized lookup: " & $e.detail)

case users.byPublicId(ada.publicId)
of Ok(u): check(u.id == ada.id, "by public id")
of Err(e): raiseAssert("byPublicId: " & $e.detail)

let grants = sqliteGrantStore(a)
case grants.rolesFor(ada.publicId, "")
of Ok(roles):
  check(roles.len == 1, "one role")
  check(roles[0] == "user", "default role")
of Err(e): raiseAssert("rolesFor: " & $e.detail)

# Composite unique on user_roles.
case a.db.exec(Statement(
  sql: "INSERT INTO user_roles (user_id, role_id, scope) VALUES (?, ?, '')",
  params: @[toDb(ada.id), toDb(1'i64)]))
of Ok(_): check(false, "duplicate role accepted")
of Err(e): check(e.kind == deUnique, "composite unique enforced")

# A scoped grant does not leak into the global scope.
case a.db.exec(Statement(
  sql: "INSERT INTO roles (name, description) VALUES ('billing', 'Billing')",
  params: @[]))
of Ok(_): discard
of Err(e): raiseAssert("role insert: " & $e)
case a.db.exec(Statement(
  sql: "INSERT INTO user_roles (user_id, role_id, scope) " &
       "VALUES (?, (SELECT id FROM roles WHERE name = 'billing'), 'org:1')",
  params: @[toDb(ada.id)]))
of Ok(_): discard
of Err(e): raiseAssert("scoped grant: " & $e)

case grants.rolesFor(ada.publicId, "")
of Ok(roles): check(roles.len == 1, "global excludes scoped")
of Err(e): raiseAssert("roles global")
case grants.rolesFor(ada.publicId, "org:1")
of Ok(roles): check(roles.len == 2, "scope includes scoped")
of Err(e): raiseAssert("roles scoped")

# Refresh store.
let refresh = sqliteRefreshStore(a)
var scopedPrincipal = newPrincipal(ada.publicId)
scopedPrincipal.scope = "org:1"
var first = RefreshRecord()
case startRefresh(refresh, scopedPrincipal, 100, 5000)
of Ok(r):
  check(r.token.len == 43, "refresh token")
  case refresh.find(hashToken(r.token))
  of Ok(rec):
    first = rec
    check(rec.userPublicId == ada.publicId, "refresh user")
    check(rec.scope == "org:1", "refresh keeps scope")
    check(rec.usedAt == 0, "unused")
  of Err(e): raiseAssert("find: " & $e.detail)
of Err(e): raiseAssert("startRefresh: " & $e.kind)

case refresh.markUsed(first.id, "next-hash", 5001)
of Ok(v): check(v, "mark used")
of Err(e): raiseAssert("markUsed: " & $e.detail)
case refresh.markUsed(first.id, "again", 5002)
of Ok(v): check(not v, "CAS rejects second use")
of Err(e): raiseAssert("markUsed2: " & $e.detail)

case refresh.revokeFamily(first.familyId, 5003)
of Ok(n): check(n == 1, "revoke family")
of Err(e): raiseAssert("revoke: " & $e.detail)
case refresh.find(hashToken("missing"))
of Ok(_): check(false, "missing token found")
of Err(e): check(e.kind == aseNotFound, "missing token not found")

# A refresh for a user that no longer exists is a missing subject.
case startRefresh(refresh, newPrincipal("usr_missing"), 100, 6000)
of Ok(_): check(false, "orphan refresh accepted")
of Err(e): check(e.kind == aeUnknownUser, "orphan refresh rejected")

# setPassword / setStatus
case users.bumpAuthVersion(ada.publicId)
of Ok(v): check(v == 2, "bump auth version")
of Err(e): raiseAssert("bump: " & $e.detail)
case users.byPublicId(ada.publicId)
of Ok(u): check(u.authVersion == 2, "bump persisted")
of Err(e): raiseAssert("bump read: " & $e.detail)
case users.bumpAuthVersion("usr_missing")
of Ok(_): check(false, "bump missing accepted")
of Err(e): check(e.kind == aseNotFound, "bump missing rejected")

# Revoke every family of one user.
var allToken = IssuedRefresh()
case startRefresh(refresh, newPrincipal(ada.publicId), 100, 7500)
of Ok(r): allToken = r
of Err(e): raiseAssert("start all: " & $e.kind)
case revokeAllForUser(refresh, ada.publicId, 7501)
of Ok(n): check(n >= 1, "revoke all families")
of Err(e): raiseAssert("revokeAll: " & $e.detail)
case refresh.find(hashToken(allToken.token))
of Ok(rec): check(rec.revokedAt == 7501, "family revoked by user")
of Err(e): raiseAssert("find all: " & $e.detail)

# API pair against the real stores: login, verify, rotate, reuse.
let authCfg = authConfig(users, grants,
  hmacKey("a secret of at least 32 bytes long!!"), "app", "api")
var pair = TokenPair()
case loginApi(authCfg, refresh, "ada@example.com", "correct horse", hasher, 9000)
of Ok(p): pair = p
of Err(e): raiseAssert("loginApi: " & $e.kind)
case verifyAccess(pair.accessToken,
                  hmacKey("a secret of at least 32 bytes long!!"),
                  accessConfig("app", "api"), 9001)
of Ok(p): check(p.publicId == ada.publicId, "loginApi access subject")
of Err(e): raiseAssert("loginApi verify: " & $e.kind)

var nextPair = TokenPair()
case refreshApi(authCfg, refresh, pair.refreshToken, 9002)
of Ok(p):
  nextPair = p
  check(p.refreshToken != pair.refreshToken, "refreshApi rotates")
of Err(e): raiseAssert("refreshApi: " & $e.kind)
case refreshApi(authCfg, refresh, pair.refreshToken, 9003)
of Ok(_): check(false, "refreshApi reuse accepted")
of Err(e): check(e.kind == aeRefreshReused, "refreshApi reuse rejected")
case verifyAccess(nextPair.accessToken,
                  hmacKey("a secret of at least 32 bytes long!!"),
                  accessConfig("app", "api"), 9004)
of Ok(p): check(p.publicId == ada.publicId, "rotated access subject")
of Err(e): raiseAssert("rotated verify: " & $e.kind)

case users.setPassword(ada.publicId, "new-hash")
of Ok(v): check(v, "set password")
of Err(e): raiseAssert("setPassword: " & $e.detail)
case users.byPublicId(ada.publicId)
of Ok(u): check(u.authVersion == 3, "password change bumps version")
of Err(e): raiseAssert("password bump read: " & $e.detail)
case users.setPassword("usr_missing", "x")
of Ok(v): check(not v, "set password missing")
of Err(e): raiseAssert("setPassword2")
case users.setStatus(ada.publicId, userStatusDisabled)
of Ok(v): check(v, "set status")
of Err(e): raiseAssert("setStatus")
case users.byPublicId(ada.publicId)
of Ok(u): check(u.status == userStatusDisabled, "status persisted")
of Err(e): raiseAssert("status read")

# Duplicate user email is a conflict through the port.
case users.create("usr_other", "ADA@EXAMPLE.COM", "x")
of Ok(_): check(false, "duplicate create accepted")
of Err(e): check(e.kind == aseConflict, "duplicate create conflict")

a.close()
echo "ok: " & $checks & " checks"