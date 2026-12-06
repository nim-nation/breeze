import std/[assertions, result, syncio, times]
import siphon
import helm
import breeze
import ./harness

proc run(db: Db) =
  case migrateSessions(db)
  of Ok(n): eqInt(n, 2, "two DDL statements")
  of Err(e): raiseAssert("migrate: " & $e)
  case migrateSessions(db)
  of Ok(_): discard
  of Err(e): raiseAssert("second migrate: " & $e)

  let sessions = sqliteSessionStore(db)
  let now = toUnix(getTime())

  case sessions.get("missing")
  of Ok(_): raiseAssert("missing returned a row")
  of Err(e): eqInt(ord(e.kind), ord(seNotFound), "missing is not found")

  let rec = SessionRecord(key: "abc", payload: "hello", createdAt: now,
                          lastSeen: now, expiresAt: now + 1000)
  case sessions.save(rec)
  of Ok(_): discard
  of Err(e): raiseAssert("save: " & e.detail)

  case sessions.get("abc")
  of Ok(r):
    eqStr(r.key, "abc", "key")
    eqStr(r.payload, "hello", "payload")
    eqInt(int(r.createdAt), int(now), "createdAt")
    eqInt(int(r.expiresAt), int(now + 1000), "expiresAt")
  of Err(e): raiseAssert("get: " & e.detail)

  var changed = rec
  changed.payload = "updated"
  changed.createdAt = now + 5
  changed.lastSeen = now + 5
  changed.expiresAt = now + 2000
  discard sessions.save(changed)
  case sessions.get("abc")
  of Ok(r):
    eqStr(r.payload, "updated", "payload updated")
    eqInt(int(r.createdAt), int(now + 5), "createdAt updated")
    eqInt(int(r.expiresAt), int(now + 2000), "expiresAt updated")
  of Err(e): raiseAssert("get updated: " & e.detail)

  discard sessions.save(SessionRecord(key: "old", payload: "x", createdAt: now,
                                       lastSeen: now, expiresAt: now - 1))
  case sessions.get("old")
  of Ok(_): raiseAssert("expired row returned")
  of Err(e): eqInt(ord(e.kind), ord(seNotFound), "expired is not found")
  case sessions.purge(now)
  of Ok(n): check(n >= 1, "purge count")
  of Err(e): raiseAssert("purge: " & e.detail)

  # The payload is binary and contains NUL bytes; the store must not truncate
  # it at the first NUL (a TEXT column would).
  let binary = "\x01\x00\x00\x00\x01\x00\x00\x00\x01x\x00\x00\x00\x01y\x00\x00\x00\x00"
  discard sessions.save(SessionRecord(key: "bin", payload: binary, createdAt: now,
                                       lastSeen: now, expiresAt: now + 1000))
  case sessions.get("bin")
  of Ok(r): eqStr(r.payload, binary, "binary payload roundtrip")
  of Err(e): raiseAssert("binary get: " & e.detail)

  case sessions.destroy("abc")
  of Ok(found): eqBool(found, true, "destroy found")
  of Err(e): raiseAssert("destroy: " & e.detail)
  case sessions.destroy("abc")
  of Ok(found): eqBool(found, false, "destroy missing")
  of Err(e): raiseAssert("destroy missing: " & e.detail)

  db.close()
  finish()

case openSessionsDb(":memory:")
of Ok(db): run(db)
of Err(e): raiseAssert("open: " & $e)