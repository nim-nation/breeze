import std/[syncio, assertions, result, strutils]
import siphon
import oath
import oath/oauth
import breeze/auth_store
import breeze/oauth_store

{.feature: "assumeSync".}

var checks = 0
proc check(cond: bool; what: string) =
  inc checks
  if not cond:
    raiseAssert("FAIL: " & what)

proc mustAuth(): AuthDb =
  case openAuthDb(":memory:")
  of Ok(a): result = a
  of Err(e): raiseAssert("auth db: " & $e)

let a = mustAuth()
case migrateAuth(a)
of Ok(n): check(n >= 8, "auth migration")
of Err(e): raiseAssert("auth migrate: " & $e)
let o = wrapOAuthDb(a.db)
case migrateOAuth(o)
of Ok(n): check(n == 7, "oauth migration")
of Err(e): raiseAssert("oauth migrate: " & $e)

# State: single use, expiry, missing.
let states = sqliteOAuthStateStore(o)
let now = 1000'i64
let s = OAuthState(stateHash: stateHash("state"), provider: "github",
                   mode: "login", userPublicId: "", pkceVerifier: "verifier",
                   redirectAfter: "/settings", createdAt: now,
                   expiresAt: now + 100, consumedAt: 0)
case states.create(s)
of Ok(v): check(v, "state create")
of Err(e): raiseAssert("state create: " & $e.kind)
case states.consume(s.stateHash, now + 1)
of Ok(got):
  check(got.stateHash == s.stateHash, "state consumed")
  check(got.pkceVerifier == "verifier", "verifier stored")
of Err(e): raiseAssert("state consume: " & $e.kind)
case states.consume(s.stateHash, now + 2)
of Ok(_): check(false, "state reused")
of Err(e): check(e.kind == oseReused, "state reuse detected")
var expired = s
expired.stateHash = stateHash("expired")
expired.expiresAt = now - 1
discard states.create(expired)
case states.consume(expired.stateHash, now)
of Ok(_): check(false, "expired state accepted")
of Err(e): check(e.kind == oseExpired, "expired state rejected")
case states.consume(stateHash("missing"), now)
of Ok(_): check(false, "missing state accepted")
of Err(e): check(e.kind == oseNotFound, "missing state rejected")

# Device: interval CAS, interval update, completion, reuse.
let devices = sqliteDeviceFlowStore(o)
let d = DeviceFlow(deviceHash: hashToken("device"), provider: "github",
                   providerDeviceCode: "sealed-secret",
                   userCodeHash: hashToken("ABCD"), interval: 5,
                   createdAt: now, expiresAt: now + 900, lastPollAt: 0,
                   consumedAt: 0, status: "pending")
case devices.create(d)
of Ok(v): check(v, "device create")
of Err(e): raiseAssert("device create: " & $e.kind)
case devices.beginPoll(d.deviceHash, now)
of Ok(got):
  check(got.providerDeviceCode == "sealed-secret", "device secret roundtrip")
  check(got.lastPollAt == now, "poll timestamp")
of Err(e): raiseAssert("device poll: " & $e.kind)
case devices.beginPoll(d.deviceHash, now + 1)
of Ok(_): check(false, "fast poll accepted")
of Err(e): check(e.kind == oseConflict, "fast poll rejected")
case devices.updateInterval(d.deviceHash, 10, now + 1)
of Ok(v): check(v, "interval updated")
of Err(e): raiseAssert("interval: " & $e.kind)
case devices.beginPoll(d.deviceHash, now + 10)
of Ok(_): discard
of Err(e): raiseAssert("poll after interval: " & $e.kind)
case devices.complete(d.deviceHash, "authorized", now + 11)
of Ok(v): check(v, "device complete")
of Err(e): raiseAssert("complete: " & $e.kind)
case devices.beginPoll(d.deviceHash, now + 20)
of Ok(_): check(false, "consumed device accepted")
of Err(e): check(e.kind == oseReused, "consumed device rejected")
case devices.purge(now + 1000)
of Ok(n): check(n >= 1, "device purge")
of Err(e): raiseAssert("purge: " & $e.kind)

# Identities: atomic create user + role + identity.
let idents = sqliteExternalIdentityStore(o)
let identity = ExternalIdentity(provider: "github", subject: "42",
                                userPublicId: "usr_oauth", email: "ada@example.com",
                                emailVerified: true, login: "ada",
                                avatarUrl: "https://example/a", createdAt: now,
                                lastLoginAt: now)
var created = UserRecord()
case idents.createWithIdentity(identity, "user")
of Ok(u):
  created = u
  check(u.publicId == "usr_oauth", "created user")
  check(u.email == "ada@example.com", "created email")
  check(u.passwordHash.len == 0, "passwordless")
  check(u.emailVerified, "verified")
of Err(e): raiseAssert("create identity: " & $e.detail)
case idents.byProviderSubject("github", "42")
of Ok(got): check(got.userPublicId == "usr_oauth", "identity lookup")
of Err(e): raiseAssert("identity lookup: " & $e.detail)
case idents.byUser("usr_oauth")
of Ok(got): check(got.len == 1, "one identity")
of Err(e): raiseAssert("by user: " & $e.detail)
case idents.touch("github", "42", now + 50)
of Ok(v): check(v, "touch")
of Err(e): raiseAssert("touch: " & $e.detail)
case idents.byProviderSubject("github", "42")
of Ok(got): check(got.lastLoginAt == now + 50, "touch persisted")
of Err(e): raiseAssert("touch read: " & $e.detail)

# Duplicate email is a conflict, and the transaction rolls back.
let duplicate = ExternalIdentity(provider: "gitlab", subject: "g1",
                                 userPublicId: "usr_other",
                                 email: "ada@example.com", emailVerified: true,
                                 login: "ada2", avatarUrl: "", createdAt: now,
                                 lastLoginAt: now)
case idents.createWithIdentity(duplicate, "user")
of Ok(_): check(false, "duplicate identity email accepted")
of Err(e): check(e.kind == aseConflict, "duplicate email rejected")
let users = sqliteUserStore(a)
case users.byPublicId("usr_other")
of Ok(_): check(false, "rolled back user exists")
of Err(e): check(e.kind == aseNotFound, "transaction rolled back")

# Link a second provider, then unlink the first.
let second = ExternalIdentity(provider: "gitlab", subject: "g2",
                              userPublicId: "usr_oauth",
                              email: "ada@example.com", emailVerified: true,
                              login: "ada", avatarUrl: "", createdAt: now,
                              lastLoginAt: now)
case idents.link(second)
of Ok(v): check(v, "link second provider")
of Err(e): raiseAssert("link second: " & $e.detail)
case idents.link(second)
of Ok(_): check(false, "duplicate link accepted")
of Err(e): check(e.kind == aseConflict, "duplicate link rejected")
case idents.unlink("github", "42")
of Ok(v): check(v, "unlink")
of Err(e): raiseAssert("unlink: " & $e.detail)
case idents.byProviderSubject("github", "42")
of Ok(_): check(false, "unlinked identity remains")
of Err(e): check(e.kind == aseNotFound, "unlinked identity gone")

let audit = sqliteOAuthAudit(o)
case audit.record(OAuthEvent(at: now, provider: "github",
                             subjectHash: "subject", userPublicId: "usr_oauth",
                             kind: "login", ipHash: "ip", detail: ""))
of Ok(v): check(v, "audit insert")
of Err(e): raiseAssert("audit: " & $e.kind)

a.close()
echo "ok: " & $checks & " checks"