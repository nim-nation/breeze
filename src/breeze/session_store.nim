## breeze/session_store — the SQLite adapter for helm's SessionStore.
##
## This is the only place that knows both a session store and siphon. helm
## defines the contract; the app opens `sessions.db` and mounts the store.
##
## The MVP uses one dedicated connection protected by a lock. SQLite in WAL
## mode is safe for that shape; a per-lane pool is a documented follow-up.

import std/[locks, result, strutils, times]
import siphon
import anchor/crypto
import helm

type
  SqliteState = ref object
    lock: Lock
    db: Db

proc migrateSessions*(db: Db): Result[int, DbError] =
  ## Idempotent DDL. The table stores the already-hashed key and an opaque
  ## payload; the session layer owns the encoding.
  let stmts = @[
    Statement(sql: "CREATE TABLE IF NOT EXISTS sessions (" &
      "id_hash TEXT PRIMARY KEY, " &
      "payload BLOB NOT NULL, " &
      "created_at INTEGER NOT NULL, " &
      "last_seen INTEGER NOT NULL, " &
      "expires_at INTEGER NOT NULL)"),
    Statement(sql: "CREATE INDEX IF NOT EXISTS sessions_expires " &
      "ON sessions(expires_at)")]
  case db.execAll(stmts)
  of Ok(_): result = ok[int, DbError](stmts.len)
  of Err(e): result = err[int, DbError](e)

proc openSessionsDb*(path = "sessions.db"): Result[Db, DbError] =
  ## Open the dedicated session database with siphon's defaults (WAL,
  ## synchronous=NORMAL, busy_timeout=5000).
  result = openDb(path, defaultConfig())

proc decodeRow(key: string; row: Row): Result[SessionRecord, StoreError] =
  if row.values.len != 4:
    return err[SessionRecord, StoreError](
      storeError(seCorrupt, "sessions row has the wrong shape"))
  var payload: seq[byte] = @[]
  var createdAt, lastSeen, expiresAt: int64
  case asType[seq[byte]](row.values[0], "payload")
  of Ok(v): payload = v
  of Err(e):
    return err[SessionRecord, StoreError](
      storeError(seCorrupt, $e))
  case asType[int64](row.values[1], "created_at")
  of Ok(v): createdAt = v
  of Err(e):
    return err[SessionRecord, StoreError](
      storeError(seCorrupt, $e))
  case asType[int64](row.values[2], "last_seen")
  of Ok(v): lastSeen = v
  of Err(e):
    return err[SessionRecord, StoreError](
      storeError(seCorrupt, $e))
  case asType[int64](row.values[3], "expires_at")
  of Ok(v): expiresAt = v
  of Err(e):
    return err[SessionRecord, StoreError](
      storeError(seCorrupt, $e))
  result = ok[SessionRecord, StoreError](SessionRecord(
    key: key,
    payload: stringOf(payload),
    createdAt: createdAt,
    lastSeen: lastSeen,
    expiresAt: expiresAt))

proc sqliteSessionStore*(db: Db): SessionStore =
  ## A locked store over one connection. The key is whatever helm passes:
  ## already hashed when `hashIds` is true. `get` filters expired rows;
  ## `save` is a full upsert, including `created_at`.
  let st = SqliteState(db: db)
  initLock(st.lock)

  result = SessionStore(
    get: proc (key: string): Result[SessionRecord, StoreError] {.closure.} =
      acquire(st.lock)
      try:
        let now = toUnix(getTime())
        let stmt = Statement(
          sql: "SELECT payload, created_at, last_seen, expires_at " &
               "FROM sessions WHERE id_hash = ? AND expires_at > ?",
          params: @[toDb(key), toDb(now)])
        case st.db.queryStatement(stmt)
        of Err(e):
          result = err[SessionRecord, StoreError](
            storeError(seUnavailable, $e))
        of Ok(rows):
          if rows.len == 0:
            result = err[SessionRecord, StoreError](
              storeError(seNotFound, key))
          else:
            result = decodeRow(key, rows[0])
      finally:
        release(st.lock),

    save: proc (r: SessionRecord): Result[bool, StoreError] {.closure.} =
      acquire(st.lock)
      try:
        let stmt = Statement(
          sql: "INSERT INTO sessions " &
               "(id_hash, payload, created_at, last_seen, expires_at) " &
               "VALUES (?, ?, ?, ?, ?) " &
               "ON CONFLICT(id_hash) DO UPDATE SET " &
               "payload = excluded.payload, " &
               "created_at = excluded.created_at, " &
               "last_seen = excluded.last_seen, " &
               "expires_at = excluded.expires_at",
          params: @[toDb(r.key), toDb(bytesOf(r.payload)), toDb(r.createdAt),
                    toDb(r.lastSeen), toDb(r.expiresAt)])
        case st.db.exec(stmt)
        of Ok(_): result = ok[bool, StoreError](true)
        of Err(e):
          result = err[bool, StoreError](
            storeError(seUnavailable, $e))
      finally:
        release(st.lock),

    destroy: proc (key: string): Result[bool, StoreError] {.closure.} =
      acquire(st.lock)
      try:
        let stmt = Statement(
          sql: "DELETE FROM sessions WHERE id_hash = ?",
          params: @[toDb(key)])
        case st.db.exec(stmt)
        of Ok(info): result = ok[bool, StoreError](info.changes > 0)
        of Err(e):
          result = err[bool, StoreError](
            storeError(seUnavailable, $e))
      finally:
        release(st.lock),

    purge: proc (nowUnix: int64): Result[int, StoreError] {.closure.} =
      acquire(st.lock)
      try:
        let stmt = Statement(
          sql: "DELETE FROM sessions WHERE expires_at <= ?",
          params: @[toDb(nowUnix)])
        case st.db.exec(stmt)
        of Ok(info): result = ok[int, StoreError](int(info.changes))
        of Err(e):
          result = err[int, StoreError](
            storeError(seUnavailable, $e))
      finally:
        release(st.lock))