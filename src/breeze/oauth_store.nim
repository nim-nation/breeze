## breeze/oauth_store — SQLite adapters for the OAuth ports.
##
## The state/device stores use a CAS update so a second use is an error, not a
## replay. The identity store creates the user, the default role and the
## external identity in one transaction. One connection plus a Lock, like
## breeze/auth_store.

import std/[locks, result, strutils, times]
import siphon
import anchor/crypto
import oath
import oath/oauth

type
  OAuthDb* = ref object
    lock: Lock
    db: Db

proc openOAuthDb*(path = "auth.db"): Result[OAuthDb, DbError] =
  case openDb(path, defaultConfig())
  of Err(e): result = err[OAuthDb, DbError](e)
  of Ok(db):
    let o = OAuthDb(db: db)
    initLock(o.lock)
    result = ok[OAuthDb, DbError](o)

proc wrapOAuthDb*(db: Db): OAuthDb =
  ## Wrap an existing connection (for tests and apps that already opened the
  ## auth database). The caller owns the connection. This creates a second
  ## lock; use `openOAuthDb` for a separate connection in production instead
  ## of sharing one `Db` between concurrent stores.
  let o = OAuthDb(db: db)
  initLock(o.lock)
  result = o

proc close*(o: OAuthDb) =
  o.db.close()

proc db*(o: OAuthDb): Db =
  o.db

proc migrateOAuth*(db: Db): Result[int, DbError] =
  ## Creates the OAuth tables. Run `migrateAuth` first: `createWithIdentity`
  ## needs `users` and `roles`.
  let stmts = @[
    Statement(sql: "CREATE TABLE IF NOT EXISTS oauth_identities (" &
      "provider TEXT NOT NULL, subject TEXT NOT NULL, " &
      "user_public_id TEXT NOT NULL REFERENCES users(public_id) " &
      "ON DELETE CASCADE, email TEXT NOT NULL, " &
      "email_verified INTEGER NOT NULL, login TEXT NOT NULL, " &
      "avatar_url TEXT NOT NULL, created_at INTEGER NOT NULL, " &
      "last_login_at INTEGER NOT NULL, " &
      "PRIMARY KEY (provider, subject), " &
      "UNIQUE (user_public_id, provider))"),
    Statement(sql: "CREATE INDEX IF NOT EXISTS oauth_identities_user " &
      "ON oauth_identities(user_public_id)"),
    Statement(sql: "CREATE TABLE IF NOT EXISTS oauth_states (" &
      "state_hash TEXT PRIMARY KEY, provider TEXT NOT NULL, " &
      "mode TEXT NOT NULL, user_public_id TEXT NOT NULL DEFAULT '', " &
      "pkce_verifier TEXT NOT NULL, redirect_after TEXT NOT NULL DEFAULT '', " &
      "created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, " &
      "consumed_at INTEGER NOT NULL DEFAULT 0)"),
    Statement(sql: "CREATE INDEX IF NOT EXISTS oauth_states_expires " &
      "ON oauth_states(expires_at)"),
    Statement(sql: "CREATE TABLE IF NOT EXISTS oauth_device_flows (" &
      "device_hash TEXT PRIMARY KEY, provider TEXT NOT NULL, " &
      "provider_device_code BLOB NOT NULL, user_code_hash TEXT NOT NULL, " &
      "interval_seconds INTEGER NOT NULL, created_at INTEGER NOT NULL, " &
      "expires_at INTEGER NOT NULL, last_poll_at INTEGER NOT NULL DEFAULT 0, " &
      "consumed_at INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL)"),
    Statement(sql: "CREATE INDEX IF NOT EXISTS oauth_device_flows_expires " &
      "ON oauth_device_flows(expires_at)"),
    Statement(sql: "CREATE TABLE IF NOT EXISTS oauth_events (" &
      "id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, " &
      "provider TEXT NOT NULL, subject_hash TEXT NOT NULL DEFAULT '', " &
      "user_public_id TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL, " &
      "ip_hash TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '')")]
  case db.execAll(stmts)
  of Ok(_): result = ok[int, DbError](stmts.len)
  of Err(e): result = err[int, DbError](e)

proc migrateOAuth*(o: OAuthDb): Result[int, DbError] =
  result = migrateOAuth(o.db)

proc mapOAuth(e: DbError): OAuthStoreError =
  case e.kind
  of deUnique: oauthStoreError(oseConflict, $e)
  of deNotFound, deForeignKey: oauthStoreError(oseNotFound, $e)
  of deBusy: oauthStoreError(oseUnavailable, $e)
  else: oauthStoreError(oseInternal, $e)

proc mapAuth(e: DbError): AuthStoreError =
  case e.kind
  of deUnique: authStoreError(aseConflict, $e)
  of deNotFound, deForeignKey: authStoreError(aseNotFound, $e)
  of deBusy: authStoreError(aseUnavailable, $e)
  else: authStoreError(aseInternal, $e)

# ------------------------------------------------------------------ state ---

const stateColumns =
  "state_hash, provider, mode, user_public_id, pkce_verifier, " &
  "redirect_after, created_at, expires_at, consumed_at"

proc readState(row: Row): Result[OAuthState, DbError] =
  if row.values.len != 9:
    return err[OAuthState, DbError](DbError(kind: deType,
      typeColumn: "oauth_states", expected: "9 columns",
      got: $row.values.len))
  var s = OAuthState()
  case asType[string](row.values[0], "state_hash")
  of Ok(v): s.stateHash = v
  of Err(e): return err[OAuthState, DbError](e)
  case asType[string](row.values[1], "provider")
  of Ok(v): s.provider = v
  of Err(e): return err[OAuthState, DbError](e)
  case asType[string](row.values[2], "mode")
  of Ok(v): s.mode = v
  of Err(e): return err[OAuthState, DbError](e)
  case asType[string](row.values[3], "user_public_id")
  of Ok(v): s.userPublicId = v
  of Err(e): return err[OAuthState, DbError](e)
  case asType[string](row.values[4], "pkce_verifier")
  of Ok(v): s.pkceVerifier = v
  of Err(e): return err[OAuthState, DbError](e)
  case asType[string](row.values[5], "redirect_after")
  of Ok(v): s.redirectAfter = v
  of Err(e): return err[OAuthState, DbError](e)
  case asType[int64](row.values[6], "created_at")
  of Ok(v): s.createdAt = v
  of Err(e): return err[OAuthState, DbError](e)
  case asType[int64](row.values[7], "expires_at")
  of Ok(v): s.expiresAt = v
  of Err(e): return err[OAuthState, DbError](e)
  case asType[int64](row.values[8], "consumed_at")
  of Ok(v): s.consumedAt = v
  of Err(e): return err[OAuthState, DbError](e)
  result = ok[OAuthState, DbError](s)

proc loadState(db: Db; h: string): Result[OAuthState, DbError] =
  case db.queryStatement(Statement(
      sql: "SELECT " & stateColumns & " FROM oauth_states WHERE state_hash = ?",
      params: @[toDb(h)]))
  of Err(e): result = err[OAuthState, DbError](e)
  of Ok(rows):
    if rows.len == 0:
      result = err[OAuthState, DbError](DbError(kind: deNotFound,
        what: "oauth state"))
    else:
      result = readState(rows[0])

proc sqliteOAuthStateStore*(o: OAuthDb): OAuthStateStore =
  result = OAuthStateStore(
    create: proc (s: OAuthState): Result[bool, OAuthStoreError] {.closure.} =
      acquire(o.lock)
      try:
        let stmt = Statement(
          sql: "INSERT INTO oauth_states (" & stateColumns & ") " &
               "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
          params: @[toDb(s.stateHash), toDb(s.provider), toDb(s.mode),
                    toDb(s.userPublicId), toDb(s.pkceVerifier),
                    toDb(s.redirectAfter), toDb(s.createdAt),
                    toDb(s.expiresAt), toDb(s.consumedAt)])
        case o.db.exec(stmt)
        of Ok(_): result = ok[bool, OAuthStoreError](true)
        of Err(e): result = err[bool, OAuthStoreError](mapOAuth(e))
      finally:
        release(o.lock),
    consume: proc (h: string; now: int64):
        Result[OAuthState, OAuthStoreError] {.closure.} =
      acquire(o.lock)
      try:
        let cas = Statement(
          sql: "UPDATE oauth_states SET consumed_at = ? " &
               "WHERE state_hash = ? AND consumed_at = 0 AND expires_at > ?",
          params: @[toDb(now), toDb(h), toDb(now)])
        case o.db.exec(cas)
        of Err(e): result = err[OAuthState, OAuthStoreError](mapOAuth(e))
        of Ok(info):
          case loadState(o.db, h)
          of Ok(s):
            if info.changes == 0:
              if s.consumedAt != 0:
                result = err[OAuthState, OAuthStoreError](
                  oauthStoreError(oseReused))
              elif s.expiresAt <= now:
                result = err[OAuthState, OAuthStoreError](
                  oauthStoreError(oseExpired))
              else:
                result = err[OAuthState, OAuthStoreError](
                  oauthStoreError(oseConflict))
            else:
              result = ok[OAuthState, OAuthStoreError](s)
          of Err(e):
            result = err[OAuthState, OAuthStoreError](mapOAuth(e))
      finally:
        release(o.lock),
    purge: proc (now: int64): Result[int, OAuthStoreError] {.closure.} =
      acquire(o.lock)
      try:
        case o.db.exec(Statement(
          sql: "DELETE FROM oauth_states WHERE expires_at <= ?",
          params: @[toDb(now)]))
        of Ok(info): result = ok[int, OAuthStoreError](int(info.changes))
        of Err(e): result = err[int, OAuthStoreError](mapOAuth(e))
      finally:
        release(o.lock))

# ----------------------------------------------------------------- device ---

const deviceColumns =
  "device_hash, provider, provider_device_code, user_code_hash, " &
  "interval_seconds, created_at, expires_at, last_poll_at, consumed_at, status"

proc readDevice(row: Row): Result[DeviceFlow, DbError] =
  if row.values.len != 10:
    return err[DeviceFlow, DbError](DbError(kind: deType,
      typeColumn: "oauth_device_flows", expected: "10 columns",
      got: $row.values.len))
  var d = DeviceFlow()
  case asType[string](row.values[0], "device_hash")
  of Ok(v): d.deviceHash = v
  of Err(e): return err[DeviceFlow, DbError](e)
  case asType[string](row.values[1], "provider")
  of Ok(v): d.provider = v
  of Err(e): return err[DeviceFlow, DbError](e)
  case asType[seq[byte]](row.values[2], "provider_device_code")
  of Ok(v): d.providerDeviceCode = stringOf(v)
  of Err(e): return err[DeviceFlow, DbError](e)
  case asType[string](row.values[3], "user_code_hash")
  of Ok(v): d.userCodeHash = v
  of Err(e): return err[DeviceFlow, DbError](e)
  case asType[int64](row.values[4], "interval_seconds")
  of Ok(v): d.interval = v
  of Err(e): return err[DeviceFlow, DbError](e)
  case asType[int64](row.values[5], "created_at")
  of Ok(v): d.createdAt = v
  of Err(e): return err[DeviceFlow, DbError](e)
  case asType[int64](row.values[6], "expires_at")
  of Ok(v): d.expiresAt = v
  of Err(e): return err[DeviceFlow, DbError](e)
  case asType[int64](row.values[7], "last_poll_at")
  of Ok(v): d.lastPollAt = v
  of Err(e): return err[DeviceFlow, DbError](e)
  case asType[int64](row.values[8], "consumed_at")
  of Ok(v): d.consumedAt = v
  of Err(e): return err[DeviceFlow, DbError](e)
  case asType[string](row.values[9], "status")
  of Ok(v): d.status = v
  of Err(e): return err[DeviceFlow, DbError](e)
  result = ok[DeviceFlow, DbError](d)

proc loadDevice(db: Db; h: string): Result[DeviceFlow, DbError] =
  case db.queryStatement(Statement(
      sql: "SELECT " & deviceColumns & " FROM oauth_device_flows " &
           "WHERE device_hash = ?",
      params: @[toDb(h)]))
  of Err(e): result = err[DeviceFlow, DbError](e)
  of Ok(rows):
    if rows.len == 0:
      result = err[DeviceFlow, DbError](DbError(kind: deNotFound,
        what: "oauth device"))
    else:
      result = readDevice(rows[0])

proc sqliteDeviceFlowStore*(o: OAuthDb): DeviceFlowStore =
  result = DeviceFlowStore(
    create: proc (d: DeviceFlow): Result[bool, OAuthStoreError] {.closure.} =
      acquire(o.lock)
      try:
        let stmt = Statement(
          sql: "INSERT INTO oauth_device_flows (" & deviceColumns & ") " &
               "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
          params: @[toDb(d.deviceHash), toDb(d.provider),
                    toDb(bytesOf(d.providerDeviceCode)),
                    toDb(d.userCodeHash), toDb(d.interval), toDb(d.createdAt),
                    toDb(d.expiresAt), toDb(d.lastPollAt), toDb(d.consumedAt),
                    toDb(d.status)])
        case o.db.exec(stmt)
        of Ok(_): result = ok[bool, OAuthStoreError](true)
        of Err(e): result = err[bool, OAuthStoreError](mapOAuth(e))
      finally:
        release(o.lock),
    byDeviceHash: proc (h: string): Result[DeviceFlow, OAuthStoreError] {.closure.} =
      acquire(o.lock)
      try:
        case loadDevice(o.db, h)
        of Ok(d): result = ok[DeviceFlow, OAuthStoreError](d)
        of Err(e): result = err[DeviceFlow, OAuthStoreError](mapOAuth(e))
      finally:
        release(o.lock),
    beginPoll: proc (h: string; now: int64):
        Result[DeviceFlow, OAuthStoreError] {.closure.} =
      acquire(o.lock)
      try:
        let cas = Statement(
          sql: "UPDATE oauth_device_flows SET last_poll_at = ? " &
               "WHERE device_hash = ? AND consumed_at = 0 AND expires_at > ? " &
               "AND (last_poll_at = 0 OR last_poll_at + interval_seconds <= ?)",
          params: @[toDb(now), toDb(h), toDb(now), toDb(now)])
        case o.db.exec(cas)
        of Err(e): result = err[DeviceFlow, OAuthStoreError](mapOAuth(e))
        of Ok(info):
          case loadDevice(o.db, h)
          of Ok(d):
            if info.changes == 0:
              if d.consumedAt != 0:
                result = err[DeviceFlow, OAuthStoreError](
                  oauthStoreError(oseReused))
              elif d.expiresAt <= now:
                result = err[DeviceFlow, OAuthStoreError](
                  oauthStoreError(oseExpired))
              else:
                result = err[DeviceFlow, OAuthStoreError](
                  oauthStoreError(oseConflict))
            else:
              result = ok[DeviceFlow, OAuthStoreError](d)
          of Err(e):
            result = err[DeviceFlow, OAuthStoreError](mapOAuth(e))
      finally:
        release(o.lock),
    updateInterval: proc (h: string; interval: int64; now: int64):
        Result[bool, OAuthStoreError] {.closure.} =
      acquire(o.lock)
      try:
        case o.db.exec(Statement(
          sql: "UPDATE oauth_device_flows SET interval_seconds = ? " &
               "WHERE device_hash = ? AND consumed_at = 0",
          params: @[toDb(interval), toDb(h)]))
        of Ok(info): result = ok[bool, OAuthStoreError](info.changes > 0)
        of Err(e): result = err[bool, OAuthStoreError](mapOAuth(e))
      finally:
        release(o.lock),
    complete: proc (h: string; status: string; now: int64):
        Result[bool, OAuthStoreError] {.closure.} =
      acquire(o.lock)
      try:
        case o.db.exec(Statement(
          sql: "UPDATE oauth_device_flows SET status = ?, consumed_at = ? " &
               "WHERE device_hash = ? AND consumed_at = 0",
          params: @[toDb(status), toDb(now), toDb(h)]))
        of Ok(info): result = ok[bool, OAuthStoreError](info.changes > 0)
        of Err(e): result = err[bool, OAuthStoreError](mapOAuth(e))
      finally:
        release(o.lock),
    purge: proc (now: int64): Result[int, OAuthStoreError] {.closure.} =
      acquire(o.lock)
      try:
        case o.db.exec(Statement(
          sql: "DELETE FROM oauth_device_flows WHERE expires_at <= ?",
          params: @[toDb(now)]))
        of Ok(info): result = ok[int, OAuthStoreError](int(info.changes))
        of Err(e): result = err[int, OAuthStoreError](mapOAuth(e))
      finally:
        release(o.lock))

# ---------------------------------------------------------------- audit ---

proc sqliteOAuthAudit*(o: OAuthDb): OAuthAudit =
  result = OAuthAudit(
    record: proc (e: OAuthEvent): Result[bool, OAuthError] {.closure.} =
      acquire(o.lock)
      try:
        case o.db.exec(Statement(
          sql: "INSERT INTO oauth_events (at, provider, subject_hash, " &
               "user_public_id, kind, ip_hash, detail) VALUES (?, ?, ?, ?, ?, ?, ?)",
          params: @[toDb(e.at), toDb(e.provider), toDb(e.subjectHash),
                    toDb(e.userPublicId), toDb(e.kind), toDb(e.ipHash),
                    toDb(e.detail)]))
        of Ok(_): result = ok[bool, OAuthError](true)
        of Err(e2): result = err[bool, OAuthError](
          oauthError(oeInternal, $e2))
      finally:
        release(o.lock))

# ------------------------------------------------------------- identities ---

const identityColumns =
  "provider, subject, user_public_id, email, email_verified, login, " &
  "avatar_url, created_at, last_login_at"

const userColumns =
  "id, public_id, email, password_hash, status, email_verified, auth_version"

proc readIdentity(row: Row): Result[ExternalIdentity, DbError] =
  if row.values.len != 9:
    return err[ExternalIdentity, DbError](DbError(kind: deType,
      typeColumn: "oauth_identities", expected: "9 columns",
      got: $row.values.len))
  var i = ExternalIdentity()
  case asType[string](row.values[0], "provider")
  of Ok(v): i.provider = v
  of Err(e): return err[ExternalIdentity, DbError](e)
  case asType[string](row.values[1], "subject")
  of Ok(v): i.subject = v
  of Err(e): return err[ExternalIdentity, DbError](e)
  case asType[string](row.values[2], "user_public_id")
  of Ok(v): i.userPublicId = v
  of Err(e): return err[ExternalIdentity, DbError](e)
  case asType[string](row.values[3], "email")
  of Ok(v): i.email = v
  of Err(e): return err[ExternalIdentity, DbError](e)
  var verified = 0'i64
  case asType[int64](row.values[4], "email_verified")
  of Ok(v): verified = v
  of Err(e): return err[ExternalIdentity, DbError](e)
  i.emailVerified = verified != 0
  case asType[string](row.values[5], "login")
  of Ok(v): i.login = v
  of Err(e): return err[ExternalIdentity, DbError](e)
  case asType[string](row.values[6], "avatar_url")
  of Ok(v): i.avatarUrl = v
  of Err(e): return err[ExternalIdentity, DbError](e)
  case asType[int64](row.values[7], "created_at")
  of Ok(v): i.createdAt = v
  of Err(e): return err[ExternalIdentity, DbError](e)
  case asType[int64](row.values[8], "last_login_at")
  of Ok(v): i.lastLoginAt = v
  of Err(e): return err[ExternalIdentity, DbError](e)
  result = ok[ExternalIdentity, DbError](i)

proc readUser(row: Row): Result[UserRecord, DbError] =
  if row.values.len != 7:
    return err[UserRecord, DbError](DbError(kind: deType,
      typeColumn: "users", expected: "7 columns", got: $row.values.len))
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

proc loadUser(db: Db; publicId: string): Result[UserRecord, DbError] =
  case db.queryStatement(Statement(
      sql: "SELECT " & userColumns & " FROM users WHERE public_id = ?",
      params: @[toDb(publicId)]))
  of Err(e): result = err[UserRecord, DbError](e)
  of Ok(rows):
    if rows.len == 0:
      result = err[UserRecord, DbError](DbError(kind: deNotFound,
        what: publicId))
    else:
      result = readUser(rows[0])

proc sqliteExternalIdentityStore*(o: OAuthDb): ExternalIdentityStore =
  result = ExternalIdentityStore(
    byProviderSubject: proc (provider, subject: string):
        Result[ExternalIdentity, AuthStoreError] {.closure.} =
      acquire(o.lock)
      try:
        case o.db.queryStatement(Statement(
          sql: "SELECT " & identityColumns & " FROM oauth_identities " &
               "WHERE provider = ? AND subject = ?",
          params: @[toDb(provider), toDb(subject)]))
        of Err(e): result = err[ExternalIdentity, AuthStoreError](mapAuth(e))
        of Ok(rows):
          if rows.len == 0:
            result = err[ExternalIdentity, AuthStoreError](
              authStoreError(aseNotFound))
          else:
            case readIdentity(rows[0])
            of Ok(i): result = ok[ExternalIdentity, AuthStoreError](i)
            of Err(e): result = err[ExternalIdentity, AuthStoreError](mapAuth(e))
      finally:
        release(o.lock),
    byUser: proc (userPublicId: string):
        Result[seq[ExternalIdentity], AuthStoreError] {.closure.} =
      acquire(o.lock)
      try:
        case o.db.queryStatement(Statement(
          sql: "SELECT " & identityColumns & " FROM oauth_identities " &
               "WHERE user_public_id = ? ORDER BY provider, subject",
          params: @[toDb(userPublicId)]))
        of Err(e): result = err[seq[ExternalIdentity], AuthStoreError](mapAuth(e))
        of Ok(rows):
          var ids: seq[ExternalIdentity] = @[]
          var i = 0
          while i < rows.len:
            case readIdentity(rows[i])
            of Ok(id): ids.add id
            of Err(e):
              return err[seq[ExternalIdentity], AuthStoreError](mapAuth(e))
            inc i
          result = ok[seq[ExternalIdentity], AuthStoreError](ids)
      finally:
        release(o.lock),
    link: proc (identity: ExternalIdentity):
        Result[bool, AuthStoreError] {.closure.} =
      acquire(o.lock)
      try:
        case o.db.exec(Statement(
          sql: "INSERT INTO oauth_identities (" & identityColumns & ") " &
               "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
          params: @[toDb(identity.provider), toDb(identity.subject),
                    toDb(identity.userPublicId), toDb(identity.email),
                    toDb(identity.emailVerified), toDb(identity.login),
                    toDb(identity.avatarUrl), toDb(identity.createdAt),
                    toDb(identity.lastLoginAt)]))
        of Ok(_): result = ok[bool, AuthStoreError](true)
        of Err(e): result = err[bool, AuthStoreError](mapAuth(e))
      finally:
        release(o.lock),
    createWithIdentity: proc (identity: ExternalIdentity; defaultRole: string):
        Result[UserRecord, AuthStoreError] {.closure.} =
      acquire(o.lock)
      try:
        let now = toUnix(getTime())
        case o.db.transaction(proc (tx: Db):
            Result[UserRecord, DbError] {.closure.} =
          case tx.exec(Statement(
            sql: "INSERT INTO users (public_id, email, password_hash, " &
                 "status, email_verified, auth_version, created_at, " &
                 "updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            params: @[toDb(identity.userPublicId), toDb(identity.email),
                      toDb(""), toDb(userStatusActive),
                      toDb(identity.emailVerified), toDb(1'i64),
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
              return err[UserRecord, DbError](DbError(kind: deMigration,
                message: "default role missing: " & defaultRole))
            case asType[int64](rows[0].values[0], "id")
            of Ok(v): roleId = v
            of Err(e): return err[UserRecord, DbError](e)
          case tx.exec(Statement(
            sql: "INSERT INTO user_roles (user_id, role_id, scope) " &
                 "VALUES ((SELECT id FROM users WHERE public_id = ?), ?, '')",
            params: @[toDb(identity.userPublicId), toDb(roleId)]))
          of Err(e): return err[UserRecord, DbError](e)
          of Ok(_): discard
          case tx.exec(Statement(
            sql: "INSERT INTO oauth_identities (" & identityColumns & ") " &
                 "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params: @[toDb(identity.provider), toDb(identity.subject),
                      toDb(identity.userPublicId), toDb(identity.email),
                      toDb(identity.emailVerified), toDb(identity.login),
                      toDb(identity.avatarUrl), toDb(identity.createdAt),
                      toDb(identity.lastLoginAt)]))
          of Err(e): return err[UserRecord, DbError](e)
          of Ok(_): discard
          case tx.queryStatement(Statement(
            sql: "SELECT " & userColumns & " FROM users WHERE public_id = ?",
            params: @[toDb(identity.userPublicId)]))
          of Err(e): result = err[UserRecord, DbError](e)
          of Ok(rows):
            if rows.len == 0:
              result = err[UserRecord, DbError](DbError(kind: deNotFound,
                what: identity.userPublicId))
            else:
              result = readUser(rows[0]))
        of Ok(u): result = ok[UserRecord, AuthStoreError](u)
        of Err(e): result = err[UserRecord, AuthStoreError](mapAuth(e))
      finally:
        release(o.lock),
    touch: proc (provider, subject: string; now: int64):
        Result[bool, AuthStoreError] {.closure.} =
      acquire(o.lock)
      try:
        case o.db.exec(Statement(
          sql: "UPDATE oauth_identities SET last_login_at = ? " &
               "WHERE provider = ? AND subject = ?",
          params: @[toDb(now), toDb(provider), toDb(subject)]))
        of Ok(info): result = ok[bool, AuthStoreError](info.changes > 0)
        of Err(e): result = err[bool, AuthStoreError](mapAuth(e))
      finally:
        release(o.lock),
    unlink: proc (provider, subject: string):
        Result[bool, AuthStoreError] {.closure.} =
      acquire(o.lock)
      try:
        case o.db.exec(Statement(
          sql: "DELETE FROM oauth_identities WHERE provider = ? AND subject = ?",
          params: @[toDb(provider), toDb(subject)]))
        of Ok(info): result = ok[bool, AuthStoreError](info.changes > 0)
        of Err(e): result = err[bool, AuthStoreError](mapAuth(e))
      finally:
        release(o.lock))