## breeze/auth_store — the SQLite adapter for oath and aegis.
##
## The schema is one siphon description: users, roles, permissions, the two
## join tables and refresh tokens. The ports stay public (UserStore,
## RefreshStore, GrantSource); an app that wants another schema implements
## them and ignores this module.
##
## MVP shape: one dedicated connection protected by a Lock, exactly like
## breeze/session_store. Sessions live in their own database for the same
## reason: two stores over one connection need one shared lock, and the MVP
## keeps them separate instead of pretending otherwise.

import std/[locks, result, strutils, times]
import siphon
import aegis/grant_source
import oath

{.feature: "assumeSync".}

schema users:
  model UserRow
  id increments
  public_id text unique
  email text unique
  password_hash text default ""
  status text default "active"
  email_verified bool default false
  auth_version bigint default 1
  created_at bigint default 0
  updated_at bigint default 0

schema roles:
  model RoleRow
  id increments
  name text unique
  description text default ""

schema permissions:
  model PermissionRow
  id increments
  name text unique
  description text default ""

schema role_permissions:
  model RolePermissionRow
  id increments
  role_id bigint references roles.id ondelete cascade
  permission_id bigint references permissions.id ondelete cascade
  unique(role_id, permission_id)

schema user_roles:
  model UserRoleRow
  id increments
  user_id bigint references users.id ondelete cascade index
  role_id bigint references roles.id ondelete cascade
  scope text default ""
  unique(user_id, role_id, scope)

schema refresh_tokens:
  model RefreshTokenRow
  id increments
  family_id text index
  user_id bigint references users.id ondelete cascade index
  scope text default ""
  token_hash text unique
  created_at bigint
  expires_at bigint
  used_at bigint default 0
  revoked_at bigint default 0
  replaced_by text default ""

type
  AuthDb* = ref object
    lock: Lock
    db: Db

proc openAuthDb*(path = "auth.db"): Result[AuthDb, DbError] =
  case openDb(path, defaultConfig())
  of Err(e): result = err[AuthDb, DbError](e)
  of Ok(db):
    let a = AuthDb(db: db)
    initLock(a.lock)
    result = ok[AuthDb, DbError](a)

proc close*(a: AuthDb) =
  a.db.close()

proc db*(a: AuthDb): Db =
  a.db

proc appendStatements(dst: var seq[Statement]; src: seq[Statement]) =
  var i = 0
  while i < src.len:
    dst.add src[i]
    inc i

proc migrateAuth*(db: Db): Result[int, DbError] =
  ## Idempotent DDL plus the two roles the MVP expects. Permissions stay empty
  ## until the RBAC phase.
  var stmts: seq[Statement] = @[]
  appendStatements(stmts, createStatements(users.meta, db.dialect,
                                           ifNotExists = true))
  appendStatements(stmts, createStatements(roles.meta, db.dialect,
                                           ifNotExists = true))
  appendStatements(stmts, createStatements(permissions.meta, db.dialect,
                                           ifNotExists = true))
  appendStatements(stmts, createStatements(role_permissions.meta, db.dialect,
                                           ifNotExists = true))
  appendStatements(stmts, createStatements(user_roles.meta, db.dialect,
                                           ifNotExists = true))
  appendStatements(stmts, createStatements(refresh_tokens.meta, db.dialect,
                                           ifNotExists = true))
  stmts.add Statement(
    sql: "INSERT INTO roles (name, description) SELECT ?, ? " &
         "WHERE NOT EXISTS (SELECT 1 FROM roles WHERE name = ?)",
    params: @[toDb("user"), toDb("Default user"), toDb("user")])
  stmts.add Statement(
    sql: "INSERT INTO roles (name, description) SELECT ?, ? " &
         "WHERE NOT EXISTS (SELECT 1 FROM roles WHERE name = ?)",
    params: @[toDb("admin"), toDb("Administrator"), toDb("admin")])
  case db.execAll(stmts)
  of Ok(_): result = ok[int, DbError](stmts.len)
  of Err(e): result = err[int, DbError](e)

proc migrateAuth*(a: AuthDb): Result[int, DbError] =
  result = migrateAuth(a.db)

proc mapDb(e: DbError): AuthStoreError =
  case e.kind
  of deUnique: authStoreError(aseConflict, $e)
  of deNotFound, deForeignKey:
    authStoreError(aseNotFound, $e)
  of deNotNull: authStoreError(aseInternal, $e)
  of deBusy: authStoreError(aseUnavailable, $e)
  else: authStoreError(aseInternal, $e)

proc readUser(row: Row): Result[UserRecord, DbError] =
  if row.values.len != 7:
    return err[UserRecord, DbError](DbError(kind: deType,
      typeColumn: "users", expected: "7 columns",
      got: $row.values.len))
  var u = UserRecord()
  case asType[int64](row.values[0], "id")
  of Ok(v): u.id = v
  of Err(e): return err[UserRecord, DbError](e)
  case asType[string](row.values[1], "public_id")
  of Ok(v): u.publicId = v
  of Err(e): return err[UserRecord, DbError](e)
  case asType[string](row.values[2], "email")
  of Ok(v): u.email = v
  of Err(e): return err[UserRecord, DbError](e)
  case asType[string](row.values[3], "password_hash")
  of Ok(v): u.passwordHash = v
  of Err(e): return err[UserRecord, DbError](e)
  case asType[string](row.values[4], "status")
  of Ok(v): u.status = v
  of Err(e): return err[UserRecord, DbError](e)
  var verified = 0'i64
  case asType[int64](row.values[5], "email_verified")
  of Ok(v): verified = v
  of Err(e): return err[UserRecord, DbError](e)
  u.emailVerified = verified != 0
  case asType[int64](row.values[6], "auth_version")
  of Ok(v): u.authVersion = v
  of Err(e): return err[UserRecord, DbError](e)
  result = ok[UserRecord, DbError](u)

const userColumns =
  "id, public_id, email, password_hash, status, email_verified, auth_version"

proc sqliteUserStore*(a: AuthDb): UserStore =
  result = UserStore(
    byEmail: proc (email: string): Result[UserRecord, AuthStoreError] {.closure.} =
      let normalized = normalizeEmail(email)
      acquire(a.lock)
      try:
        case a.db.queryStatement(Statement(
          sql: "SELECT " & userColumns & " FROM users WHERE email = ?",
          params: @[toDb(normalized)]))
        of Err(e): result = err[UserRecord, AuthStoreError](mapDb(e))
        of Ok(rows):
          if rows.len == 0:
            result = err[UserRecord, AuthStoreError](
              authStoreError(aseNotFound, normalized))
          else:
            case readUser(rows[0])
            of Ok(u): result = ok[UserRecord, AuthStoreError](u)
            of Err(e): result = err[UserRecord, AuthStoreError](mapDb(e))
      finally:
        release(a.lock),

    byPublicId: proc (publicId: string):
        Result[UserRecord, AuthStoreError] {.closure.} =
      acquire(a.lock)
      try:
        case a.db.queryStatement(Statement(
          sql: "SELECT " & userColumns & " FROM users WHERE public_id = ?",
          params: @[toDb(publicId)]))
        of Err(e): result = err[UserRecord, AuthStoreError](mapDb(e))
        of Ok(rows):
          if rows.len == 0:
            result = err[UserRecord, AuthStoreError](
              authStoreError(aseNotFound, publicId))
          else:
            case readUser(rows[0])
            of Ok(u): result = ok[UserRecord, AuthStoreError](u)
            of Err(e): result = err[UserRecord, AuthStoreError](mapDb(e))
      finally:
        release(a.lock),

    create: proc (publicId, email, passwordHash: string):
        Result[UserRecord, AuthStoreError] {.closure.} =
      let normalized = normalizeEmail(email)
      acquire(a.lock)
      try:
        let now = toUnix(getTime())
        case a.db.exec(Statement(
          sql: "INSERT INTO users " &
               "(public_id, email, password_hash, status, email_verified, " &
               "auth_version, created_at, updated_at) " &
               "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
          params: @[toDb(publicId), toDb(normalized), toDb(passwordHash),
                    toDb(userStatusActive), toDb(false), toDb(1'i64),
                    toDb(now), toDb(now)]))
        of Err(e): result = err[UserRecord, AuthStoreError](mapDb(e))
        of Ok(_):
          case a.db.queryStatement(Statement(
            sql: "SELECT " & userColumns & " FROM users WHERE public_id = ?",
            params: @[toDb(publicId)]))
          of Err(e): result = err[UserRecord, AuthStoreError](mapDb(e))
          of Ok(rows):
            if rows.len == 0:
              result = err[UserRecord, AuthStoreError](
                authStoreError(aseInternal, "inserted user is missing"))
            else:
              case readUser(rows[0])
              of Ok(u): result = ok[UserRecord, AuthStoreError](u)
              of Err(e): result = err[UserRecord, AuthStoreError](mapDb(e))
      finally:
        release(a.lock),

    setPassword: proc (publicId, passwordHash: string):
        Result[bool, AuthStoreError] {.closure.} =
      acquire(a.lock)
      try:
        case a.db.exec(Statement(
          sql: "UPDATE users SET password_hash = ?, " &
               "auth_version = auth_version + 1, updated_at = ? " &
               "WHERE public_id = ?",
          params: @[toDb(passwordHash), toDb(toUnix(getTime())),
                    toDb(publicId)]))
        of Ok(info): result = ok[bool, AuthStoreError](info.changes > 0)
        of Err(e): result = err[bool, AuthStoreError](mapDb(e))
      finally:
        release(a.lock),

    updatePasswordHash: proc (publicId, passwordHash: string):
        Result[bool, AuthStoreError] {.closure.} =
      acquire(a.lock)
      try:
        case a.db.exec(Statement(
          sql: "UPDATE users SET password_hash = ?, updated_at = ? " &
               "WHERE public_id = ?",
          params: @[toDb(passwordHash), toDb(toUnix(getTime())),
                    toDb(publicId)]))
        of Ok(info): result = ok[bool, AuthStoreError](info.changes > 0)
        of Err(e): result = err[bool, AuthStoreError](mapDb(e))
      finally:
        release(a.lock),

    setStatus: proc (publicId, status: string):
        Result[bool, AuthStoreError] {.closure.} =
      acquire(a.lock)
      try:
        case a.db.exec(Statement(
          sql: "UPDATE users SET status = ?, updated_at = ? " &
               "WHERE public_id = ?",
          params: @[toDb(status), toDb(toUnix(getTime())),
                    toDb(publicId)]))
        of Ok(info): result = ok[bool, AuthStoreError](info.changes > 0)
        of Err(e): result = err[bool, AuthStoreError](mapDb(e))
      finally:
        release(a.lock),

    bumpAuthVersion: proc (publicId: string):
        Result[int64, AuthStoreError] {.closure.} =
      acquire(a.lock)
      try:
        case a.db.exec(Statement(
          sql: "UPDATE users SET auth_version = auth_version + 1, " &
               "updated_at = ? WHERE public_id = ?",
          params: @[toDb(toUnix(getTime())), toDb(publicId)]))
        of Err(e): result = err[int64, AuthStoreError](mapDb(e))
        of Ok(info):
          if info.changes == 0:
            result = err[int64, AuthStoreError](
              authStoreError(aseNotFound, publicId))
          else:
            case a.db.queryStatement(Statement(
              sql: "SELECT auth_version FROM users WHERE public_id = ?",
              params: @[toDb(publicId)]))
            of Err(e): result = err[int64, AuthStoreError](mapDb(e))
            of Ok(rows):
              if rows.len == 0:
                result = err[int64, AuthStoreError](
                  authStoreError(aseNotFound, publicId))
              else:
                case asType[int64](rows[0].values[0], "auth_version")
                of Ok(v): result = ok[int64, AuthStoreError](v)
                of Err(e): result = err[int64, AuthStoreError](mapDb(e))
      finally:
        release(a.lock))

proc readRefresh(row: Row): Result[RefreshRecord, DbError] =
  if row.values.len != 10:
    return err[RefreshRecord, DbError](DbError(kind: deType,
      typeColumn: "refresh_tokens", expected: "10 columns",
      got: $row.values.len))
  var r = RefreshRecord()
  case asType[int64](row.values[0], "id")
  of Ok(v): r.id = v
  of Err(e): return err[RefreshRecord, DbError](e)
  case asType[string](row.values[1], "family_id")
  of Ok(v): r.familyId = v
  of Err(e): return err[RefreshRecord, DbError](e)
  case asType[string](row.values[2], "public_id")
  of Ok(v): r.userPublicId = v
  of Err(e): return err[RefreshRecord, DbError](e)
  case asType[string](row.values[3], "scope")
  of Ok(v): r.scope = v
  of Err(e): return err[RefreshRecord, DbError](e)
  case asType[string](row.values[4], "token_hash")
  of Ok(v): r.tokenHash = v
  of Err(e): return err[RefreshRecord, DbError](e)
  case asType[int64](row.values[5], "created_at")
  of Ok(v): r.createdAt = v
  of Err(e): return err[RefreshRecord, DbError](e)
  case asType[int64](row.values[6], "expires_at")
  of Ok(v): r.expiresAt = v
  of Err(e): return err[RefreshRecord, DbError](e)
  case asType[int64](row.values[7], "used_at")
  of Ok(v): r.usedAt = v
  of Err(e): return err[RefreshRecord, DbError](e)
  case asType[int64](row.values[8], "revoked_at")
  of Ok(v): r.revokedAt = v
  of Err(e): return err[RefreshRecord, DbError](e)
  case asType[string](row.values[9], "replaced_by")
  of Ok(v): r.replacedBy = v
  of Err(e): return err[RefreshRecord, DbError](e)
  result = ok[RefreshRecord, DbError](r)

proc sqliteRefreshStore*(a: AuthDb): RefreshStore =
  result = RefreshStore(
    create: proc (r: RefreshRecord): Result[bool, AuthStoreError] {.closure.} =
      acquire(a.lock)
      try:
        case a.db.exec(Statement(
          sql: "INSERT INTO refresh_tokens " &
               "(family_id, user_id, scope, token_hash, created_at, " &
               "expires_at, used_at, revoked_at, replaced_by) " &
               "VALUES (?, (SELECT id FROM users WHERE public_id = ?), ?, " &
               "?, ?, ?, ?, ?, ?)",
          params: @[toDb(r.familyId), toDb(r.userPublicId), toDb(r.scope),
                    toDb(r.tokenHash), toDb(r.createdAt), toDb(r.expiresAt),
                    toDb(r.usedAt), toDb(r.revokedAt), toDb(r.replacedBy)]))
        of Ok(_): result = ok[bool, AuthStoreError](true)
        of Err(e):
          # The user_id subselect is NOT NULL when the user is gone; that is
          # a missing subject, not an internal failure.
          if e.kind == deNotNull:
            result = err[bool, AuthStoreError](
              authStoreError(aseNotFound, "user"))
          else:
            result = err[bool, AuthStoreError](mapDb(e))
      finally:
        release(a.lock),

    find: proc (tokenHash: string):
        Result[RefreshRecord, AuthStoreError] {.closure.} =
      acquire(a.lock)
      try:
        case a.db.queryStatement(Statement(
          sql: "SELECT rt.id, rt.family_id, u.public_id, rt.scope, " &
               "rt.token_hash, rt.created_at, rt.expires_at, rt.used_at, " &
               "rt.revoked_at, rt.replaced_by FROM refresh_tokens rt " &
               "JOIN users u ON u.id = rt.user_id WHERE rt.token_hash = ?",
          params: @[toDb(tokenHash)]))
        of Err(e): result = err[RefreshRecord, AuthStoreError](mapDb(e))
        of Ok(rows):
          if rows.len == 0:
            result = err[RefreshRecord, AuthStoreError](
              authStoreError(aseNotFound, "refresh token"))
          else:
            case readRefresh(rows[0])
            of Ok(r): result = ok[RefreshRecord, AuthStoreError](r)
            of Err(e): result = err[RefreshRecord, AuthStoreError](mapDb(e))
      finally:
        release(a.lock),

    markUsed: proc (id: int64; replacedBy: string; now: int64):
        Result[bool, AuthStoreError] {.closure.} =
      acquire(a.lock)
      try:
        case a.db.exec(Statement(
          sql: "UPDATE refresh_tokens SET used_at = ?, replaced_by = ? " &
               "WHERE id = ? AND used_at = 0",
          params: @[toDb(now), toDb(replacedBy), toDb(id)]))
        of Ok(info): result = ok[bool, AuthStoreError](info.changes > 0)
        of Err(e): result = err[bool, AuthStoreError](mapDb(e))
      finally:
        release(a.lock),

    revokeFamily: proc (familyId: string; now: int64):
        Result[int, AuthStoreError] {.closure.} =
      acquire(a.lock)
      try:
        case a.db.exec(Statement(
          sql: "UPDATE refresh_tokens SET revoked_at = ? " &
               "WHERE family_id = ? AND revoked_at = 0",
          params: @[toDb(now), toDb(familyId)]))
        of Ok(info): result = ok[int, AuthStoreError](int(info.changes))
        of Err(e): result = err[int, AuthStoreError](mapDb(e))
      finally:
        release(a.lock),

    revokeAllForUser: proc (userPublicId: string; now: int64):
        Result[int, AuthStoreError] {.closure.} =
      acquire(a.lock)
      try:
        case a.db.exec(Statement(
          sql: "UPDATE refresh_tokens SET revoked_at = ? " &
               "WHERE user_id = (SELECT id FROM users WHERE public_id = ?) " &
               "AND revoked_at = 0",
          params: @[toDb(now), toDb(userPublicId)]))
        of Ok(info): result = ok[int, AuthStoreError](int(info.changes))
        of Err(e): result = err[int, AuthStoreError](mapDb(e))
      finally:
        release(a.lock),

    revokeToken: proc (tokenHash: string; now: int64):
        Result[bool, AuthStoreError] {.closure.} =
      acquire(a.lock)
      try:
        case a.db.exec(Statement(
          sql: "UPDATE refresh_tokens SET revoked_at = ? " &
               "WHERE token_hash = ? AND revoked_at = 0",
          params: @[toDb(now), toDb(tokenHash)]))
        of Ok(info): result = ok[bool, AuthStoreError](info.changes > 0)
        of Err(e): result = err[bool, AuthStoreError](mapDb(e))
      finally:
        release(a.lock),

    purge: proc (nowUnix: int64): Result[int, AuthStoreError] {.closure.} =
      acquire(a.lock)
      try:
        case a.db.exec(Statement(
          sql: "DELETE FROM refresh_tokens WHERE expires_at <= ?",
          params: @[toDb(nowUnix)]))
        of Ok(info): result = ok[int, AuthStoreError](int(info.changes))
        of Err(e): result = err[int, AuthStoreError](mapDb(e))
      finally:
        release(a.lock))

proc sqliteGrantStore*(a: AuthDb): GrantSource =
  result = GrantSource(
    rolesFor: proc (subject, scope: string):
        Result[seq[string], GrantSourceError] {.closure.} =
      acquire(a.lock)
      try:
        case a.db.queryStatement(Statement(
          sql: "SELECT DISTINCT r.name FROM user_roles ur " &
               "JOIN roles r ON r.id = ur.role_id " &
               "JOIN users u ON u.id = ur.user_id " &
               "WHERE u.public_id = ? AND (ur.scope = '' OR ur.scope = ?) " &
               "ORDER BY r.name",
          params: @[toDb(subject), toDb(scope)]))
        of Err(e):
          result = err[seq[string], GrantSourceError](
            grantSourceError(gseUnavailable, $e))
        of Ok(rows):
          var roles: seq[string] = @[]
          var i = 0
          while i < rows.len:
            case asType[string](rows[i].values[0], "name")
            of Ok(name): roles.add name
            of Err(e):
              return err[seq[string], GrantSourceError](
                grantSourceError(gseInternal, $e))
            inc i
          result = ok[seq[string], GrantSourceError](roles)
      finally:
        release(a.lock))

proc registerUser*(a: AuthDb; email, password: string;
                   hasher: PasswordHasher; defaultRole = "user"):
    Result[UserRecord, AuthError] =
  ## The batteries-included path: hash, insert the user and grant the default
  ## role in one transaction. The ports remain public for a custom schema.
  let normalized = normalizeEmail(email)
  if not isValidEmail(normalized):
    return err(authError(aeInvalidEmail))
  if password.len < minPasswordBytes:
    return err(authError(aeWeakPassword, "password is too short"))
  if password.len > maxPasswordBytes:
    return err(authError(aeWeakPassword, "password is too long"))
  var encoded = ""
  case hasher.hash(password)
  of Ok(h): encoded = h
  of Err(e): return err(e)
  var publicId = ""
  case newPublicId()
  of Ok(id): publicId = id
  of Err(e): return err(e)

  acquire(a.lock)
  try:
    let now = toUnix(getTime())
    case a.db.transaction(proc (tx: Db): Result[UserRecord, DbError] {.closure.} =
      case tx.exec(Statement(
        sql: "INSERT INTO users " &
             "(public_id, email, password_hash, status, email_verified, " &
             "auth_version, created_at, updated_at) " &
             "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        params: @[toDb(publicId), toDb(normalized), toDb(encoded),
                  toDb(userStatusActive), toDb(false), toDb(1'i64),
                  toDb(now), toDb(now)]))
      of Err(e): return err[UserRecord, DbError](e)
      of Ok(_): discard
      var roleId = 0'i64
      case tx.queryStatement(Statement(
        sql: "SELECT id FROM roles WHERE name = ?",
        params: @[toDb(defaultRole)]))
      of Err(e): return err[UserRecord, DbError](e)
      of Ok(rows):
        if rows.len == 0:
          return err[UserRecord, DbError](
            DbError(kind: deMigration,
                    message: "default role missing: " & defaultRole))
        case asType[int64](rows[0].values[0], "id")
        of Ok(v): roleId = v
        of Err(e): return err[UserRecord, DbError](e)
      case tx.exec(Statement(
        sql: "INSERT INTO user_roles (user_id, role_id, scope) " &
             "VALUES ((SELECT id FROM users WHERE public_id = ?), ?, '')",
        params: @[toDb(publicId), toDb(roleId)]))
      of Err(e): return err[UserRecord, DbError](e)
      of Ok(_): discard
      case tx.queryStatement(Statement(
        sql: "SELECT " & userColumns & " FROM users WHERE public_id = ?",
        params: @[toDb(publicId)]))
      of Err(e): result = err[UserRecord, DbError](e)
      of Ok(rows):
        if rows.len == 0:
          result = err[UserRecord, DbError](
            DbError(kind: deNotFound, what: publicId))
        else:
          result = readUser(rows[0]))
    of Ok(u): result = ok[UserRecord, AuthError](u)
    of Err(e): result = err[UserRecord, AuthError](storeFailure(mapDb(e)))
  finally:
    release(a.lock)