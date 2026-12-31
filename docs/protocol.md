# Arbella OS ↔ platform protocol, version 2

Status: **draft**, edited in place until the formal model (`core/agent/src/join/spec/`) and the conformance run
(§8) pass against the stand-in and then the real platform; from then on a change is made only as an erratum.

Parties: **the platform** (identity, settings editor and store, device API) and **Arbella OS** (the agent on each
computer, the sign-in broker, the `arbella-os` command line). The design and its rulings are in
`docs/specs/2026-12-18-settings-and-binding-design.md` (the "design"); this file is only the wire contract. Version 1
(seed, fetch tokens, school keys, heartbeat, CLI publish) is gone; git keeps its text.

Every byte-level rule here has a vector in `core/bundle/testdata/` (§8). The platform copies those files byte for
byte into its tests; where this text and a vector disagree, report it: both are fixed together.

## 1. Principles

1. **The platform is the only signer and the only issuer.** It signs every settings version with its settings key
   and encrypts it with the school's content key. It never sees a recovery key in clear.
2. **The computer trusts only what its image carries** (§2): the platform's origin, issuer, client id, settings
   public keys and escrow recipient. Nothing on the wire changes them.
3. **A computer joins a school by a member's sign-in, and may join several** (§4.1). Each joined school is its own
   space with its own credential (§3.1); joining or removing one school never changes another. The platform keeps no
   serial lock: the same serial may be registered under several schools at once.
4. **One checker.** The platform checks settings with this repository's checker (`bundle::settings`, run as
   `arbella-os check`), so what it publishes is what computers accept.
5. **Byte formats are language-independent and pinned by vectors**: content digest, signed message, signature,
   envelope, encodings. Archive bytes (tar, gzip) are not pinned: any writer whose archive this repository's reader
   accepts is correct.

## 2. What the image carries (the descriptor)

`/usr/lib/arbella-os/platform.toml`, written at release build from the release environment (lab images from a lab
file); never in the source tree.

```toml
origin = "https://platform.example"          # device API origin: scheme, host, optional port, no path
issuer = "https://platform.example"          # OIDC issuer, exactly as in its discovery document
client_id = "arbella-os"                     # the OIDC client the broker signs in with
settings_keys = ["<standard base64 of a 32-byte Ed25519 public key>"]   # one, or two while rotating
escrow_recipient = "age1..."                 # age X25519 recipient for recovery keys
```

- All keys required, no others. `origin` and `issuer` are `https://`, except `http://` to `127.0.0.1`, `::1`,
  `localhost` or a name under `.localhost` (RFC 6761) on lab images. `settings_keys` has one or two distinct keys.
- A settings key's id is `pk-` followed by the first 4 bytes of `sha256(raw public key)` in lowercase hex
  (`pk-1a2b3c4d`). The id is always computed from the key.
- Rotation of a settings or escrow key ships in an OS release that carries both settings keys for a while (escrow:
  the platform keeps every escrow private key it ever published).

## 3. Common rules

- TLS only, except as in §2 for lab images.
- Device API prefix: `<origin>/api/device/v2/`. The school is identified by the credential, never by the path; a
  computer makes each call about one school with that school's credential.
- Every response carries `Cache-Control: no-store`. Error bodies are JSON
  `{"error":{"code":"<code>","message":"<text>"}}`; clients act on `code` only. `429` carries `Retry-After` (seconds).
  Codes common to every call: `400 invalid` (malformed request), `401 unauthorized` (§3.1), `413 too_large`,
  `429 too_many`, `503 unavailable`.
- JSON: requests with unknown fields are refused `400 invalid` (except `status`, whose unknown fields are ignored);
  clients ignore unknown fields in answers.
- Identifiers: `device_id` 1–128 bytes UTF-8 without control characters; `serial`, `model`, `os_version`,
  `agent_version`, result `item` likewise 1–128 bytes; result `detail` ≤ 2048 bytes (the platform truncates at a
  UTF-8 boundary).
- Time: RFC 3339 with offset.
- Encodings, strict (canonical trailing bits, no line breaks): **b64** = standard base64 with padding; **b64url** =
  URL-safe base64 without padding.

### 3.1 Device credential

- Created by the computer on its encrypted root for each school it joins, before that school's first join call:
  `device_id` (a UUID v4 text) and a secret of 32 random bytes, b64url (43 characters). One credential per joined
  school; a `device_id` is never used for two schools (the platform keeps `device_id` unique across schools). A free
  computer holds none.
- Sent as headers `X-Arbella-Device: <device_id>` and `X-Arbella-Device-Secret: <secret>` on every device call (a
  free computer sends `POST support`, §4.7, without them).
- Registered only by `join` (§4.1). The platform stores `HMAC-SHA256(server key, secret)`, never the secret.
- `401 unauthorized` when a header is missing, the device is not registered, the secret does not match, or the
  computer was removed from its school. The computer cannot tell these apart and does not need to. On `join` a
  missing or malformed credential header is `400 invalid` instead (there `401` is about the access token).
- An erase (design §6.6) wipes every credential with the root; removing one school on the computer (design §6.7)
  wipes that school's. The next join registers a new one.

## 4. Device API

### 4.1 `POST join`

The only call that registers a credential. Made by the agent while a person signs in to a school the computer has not
joined (on a free computer, or when a person new to the computer signs in), before the session opens, with a new credential for that
school.

Request:
- Headers: `Authorization: Bearer <access token>` (the person's access token, issued by `issuer` to `client_id` at
  this sign-in), and the device credential headers (§3.1).
- Body: `{"serial": "<DMI serial>" | null, "model": "<DMI product name>" | null}`. `null` when the firmware gives none
  or a placeholder.

Rules, in order (first failure wins):
1. The access token is valid, unexpired and issued to `client_id` → else `401 unauthorized`.
2. The person belongs to exactly the school the token's `org` names → else `403 no_school`.
3. That school uses Arbella OS → else `403 school_not_enabled`.
4. The school has a published settings version → else `409 no_settings`.
5. `device_id` already registered: with the same secret and school, not removed → the same answer again (a retried
   join); otherwise `403 secret_mismatch`. A removed computer keeps what it had of that school until it is erased or
   the school is removed on the computer; either gives it a new credential. A computer that has not joined this
   school on its side (for example its join timed out after the platform registered it, and the school then removed
   it) and gets `secret_mismatch` makes a new credential for this school and joins once more; it holds none of this
   school's data, so this gives nothing a new join does not.
6. The school's licence for this computer has not ended (§4.4) → else `403 licence_needed`. Nothing is registered.
   This meets a computer the school had before that joins again with a new `device_id`, because it was erased or the
   school was removed on it; one the school never had is not refused.
7. Register the credential under the school with the serial, model, the person's id and the time. The serial is
   recorded, never checked: other schools' records of the same serial are neither refused nor changed.

Answer `200`:

```json
{
  "school_id": "0193a0c2-0000-7000-8000-000000000001",
  "school_name": "Example School",
  "content_key": {"number": 3, "key": "<b64url, 32 bytes>"},
  "version": 12,
  "package": "<b64 of the envelope (§5.2)>"
}
```

`package` is the latest version, sealed with `content_key`. The computer opens it (§5.3) with `current = none`; any
failure leaves the computer's schools as they were and refuses the sign-in.

### 4.2 `GET settings?after=N`

- `after`: the version the computer has (u64; absent means 0). `204` when the latest version is ≤ `after`.
- `200 application/octet-stream`: the envelope of the **latest** version (§5.2), header `X-Arbella-Version: <v>`.
- The computer asks for each joined school, with its credential, at boot, on a push doorbell, on a wake and at each
  sign-in.

### 4.3 `GET key`

- `200 {"number": <u32>, "key": "<b64url>"}`: the school's current content key.
- The computer asks only when an envelope names a key number it does not hold. When the answer's number is still
  not the envelope's, it drops the envelope and reports `key_unavailable` (§5.4); it does not ask again for that
  envelope.

### 4.4 `POST status`

Body (JSON; unknown fields ignored by the platform; `≤ 64 KiB`):

```json
{
  "device_id": "…", "serial": "…"|null, "model": "…"|null, "os_version": "…"|null, "chrome_version": "…"|null,
  "agent_version": "…",
  "settings_version": 12|null, "device_group": "grade-3"|null,
  "last_fetch_ok": "<RFC 3339>"|null, "stale": false, "os_pending_version": "…"|null,
  "quiet_since": "<RFC 3339>"|null, "user_group": "teachers"|null,
  "results": [{"item": "wifi", "ok": true, "detail": null}]
}
```

The computer reports to each joined school with that school's credential; the fields describe that school's
settings on the computer (`user_group` only while it is the selected school). `X-Arbella-Device` must equal
`device_id` (`400 invalid`). `results` beyond 200 entries are dropped. `stale` is true
after 7 days without a successful fetch. `chrome_version` is the Chrome version in use (null without Chrome); the
platform shows it with `os_version` in its list of computers. Settings the computer refused are reported as a result with `item =
"settings"`, `ok = false` and the code of §5.4 as `detail`.

Answer `200` with `{"licence": "ok"}` or `{"licence": "ended"}`: what the platform says now of the school's licence for
this computer. `204` when it says nothing. Only a `200` with one of these two values is an answer about the licence;
unknown fields are ignored, and any other `2xx` or body means the report was taken and nothing is known.

The computer keeps each joined school's last answer, by `device_id`, also over a restart. While one of them is `ended`
it removes nobody's files automatically. That is all it does with the answer: nobody signed in is interrupted, and
whether somebody may sign in is the platform's decision at the sign-in (§6).

### 4.5 `POST escrow`

Body: `{"luks_uuid": "<lowercase UUID>", "recipient": "age1…", "recovery_key_age": "<ASCII-armored age file>"}`.

- `recipient` is the descriptor's `escrow_recipient` the key was sealed to; the age file has exactly one X25519
  stanza, for that recipient. A plaintext recovery key is refused `400 invalid`. Body ≤ 4 KiB.
- The same (device, `luks_uuid`, sha256 of `recovery_key_age`) again → `204` (idempotent). At most 20 stored per
  device in 30 days → `429 too_many`.
- The computer's one recovery key is escrowed once, with the credential of the school it joined first (design §6.5);
  if that credential gets `401`, with the credential of the next joined school still on the computer.
  The platform keeps it for the computer, not for that school: no school sees it, and removing the computer from the
  school does not delete it.
- Answer `204` only once the key is durably stored. The computer binds pcrlock only after its first `204` (design
  §6.5) and retries escrow until it gets one.

### 4.6 Add-ons

These keep the bodies they have today (types in `bundle::push` and `bundle::diag`), under the v2 prefix and, for each
joined school, with that school's credential headers:

| Call | Body types |
|---|---|
| `POST push-token` | `PushTokenRequest` → `PushTokenResponse` |
| `GET inbox?after=N` | → `InboxPage` |
| `POST inbox/{seq}/result` | `InboxResult` |
| `POST diagnostics`, `POST diagnostics/{id}/complete` | `DiagUploadRequest` → `DiagUploadResponse` |

`POST diagnostics` serves only the inbox's `collect-diagnostics`; a ticket's logs go with `POST support` (§4.7).

A platform that does not offer one answers `404` with code `not_available`; the agent retries after 6 h (± 20 %
jitter) without a user-visible error. The logo is part of the settings package (`[school] logo`); there is no logo
call.

### 4.7 `POST support` (feedback)

A person's feedback from the button of design §6.11, with the computer's logs. Types `wire::SupportRequest` and
`wire::SupportAnswer`.

Headers: the credential of the session's school, or of the selected school on the sign-in screen; a free computer
sends none. Body (JSON, ≤ 16 KiB):

```json
{
  "client_id": "<lowercase UUID>",
  "created_at": "<RFC 3339>",
  "place": "login" | "desktop" | "kiosk:<app id>",
  "text": "<what happened>",
  "login_name": "<the signed-in person's login name>",
  "reply_email": "<an address the person typed>",
  "serial": "…"|null, "model": "…"|null, "os_version": "…"|null,
  "logs": {"bytes": 123456, "sha256": "<64 lowercase hex>"}
}
```

Support is always offered: `POST support` never answers `404 not_available`.

- `client_id` is made by the computer for this ticket; sending it again gives the same ticket.
- `created_at` is when the person sent it (a ticket waits on the computer while it is offline).
- `text`: 0–4000 bytes of UTF-8 (a ticket with logs only is allowed).
- `login_name`: the person signed in, the `login_name` claim of the school's ID token as the computer knows it
  (never typed into the form; byte for byte, which the broker's shape check, lowercase with one `@`, makes equal to
  the local account name); absent on the sign-in screen, in a guest session and without credential headers.
- `reply_email`: optional, only when `login_name` is absent; ≤ 254 bytes, one `@`, no spaces or control characters.
- `logs`: the archive of the 2026-11-05 diagnostics design (`bundle::diag`), with its optional screenshot; `bytes`
  1 to 5 MiB.

Rules, in order (first failure wins):
1. The credential is absent only when both `X-Arbella-Device` and `X-Arbella-Device-Secret` are missing or empty;
   otherwise it must be valid, or `401 unauthorized`. The computer then sends the same ticket again
   without credential headers; it has no school.
2. Body malformed, a limit above broken, `login_name` and `reply_email` both present, or `login_name` without
   credential headers → `400 invalid`.
3. Without credential headers: more than 3 new tickets in an hour from the same source address → `429 too_many`.
4. The same `client_id` again (with the same credential, or again without one) → the stored ticket's answer, `200`.
5. Store the ticket: its school is the credential's (none without one); its person is the member of that school with
   `login_name`, or none when there is no such member (no error). Answer `201`.

Answer (`201`, or `200` for rule 4):

```json
{"ticket": "<the platform's ticket id>", "upload": <PresignedUpload> | null}
```

`upload` is where the computer `PUT`s the logs archive (the `PresignedUpload` of `bundle::diag`, for exactly
`logs.bytes` and `logs.sha256`), or `null` when the platform already holds them. A URL that expired is replaced by
sending the ticket again (rule 4 answers with a fresh one). There is no completion call: the platform takes the
object once it is there.

The `PUT`: the URL may be on any host the platform chooses (its own or object storage); the computer assumes nothing
about it but `https://`, sends exactly the `headers` given (they include `Content-Length`), and judges expiry by
`expires_in` on its own monotonic clock. Answers: `2xx` taken; `403` the URL expired or its signature does not hold,
so the computer sends the ticket again for a fresh URL; `400` the bytes do not match `logs.bytes`/`logs.sha256`, so
the computer builds the archive again and sends the ticket with a new `client_id`; `429` and `5xx` retry with backoff.

Who sees a ticket: the platform's support handles every ticket and alone reads its logs; the ticket's school sees the
ticket (text, place, person, computer, state) but never the logs; the person sees their own tickets and the answers.

## 5. Settings packages

### 5.1 The signed archive

A `.tar.gz` with the members `manifest.toml` (the settings text, design §5), `signature`, and files under `files/`
(and `scripts/`), plain files only, as `bundle::archive` reads them: ≤ 20 MiB compressed, ≤ 64 MiB unpacked, member
paths canonical, no duplicates. The vectors in `digest-vectors.json` pin `content_digest`.

- Signed message: `b"arbella-settings-v1\n" || content_digest` (the 32 raw bytes).
- `signature` member, TOML:

  ```toml
  key_id = "pk-1a2b3c4d"
  alg = "ed25519"
  sig = "<b64 of the 64-byte Ed25519 signature>"
  ```

- The platform writes `format`, `version` (1, 2, … per school, never reused), `issued_at` and `[school] id` into the
  text before checking and signing.

### 5.2 The envelope

What the platform stores and serves (`package` in §4.1, the body in §4.2):

```
key_number   4 bytes   u32 big-endian, ≥ 1
nonce       12 bytes   random, fresh for every envelope
ciphertext   n + 16    ChaCha20-Poly1305 (RFC 8439) of the signed archive, tag appended
```

- Key: the school's content key number `key_number` (32 random bytes).
- Associated data: `b"arbella-settings-enc-v1\n" || key_number` (the same 4 bytes).
- Envelope size ≤ 20 MiB + 32 bytes.
- Content keys: one current key per school; number 1 at enable; a new key with the next number when a computer is
  removed from the school, after which the latest version is sealed again with the new key (same version number).
  Old keys are kept by the platform, never handed out again (`GET key` gives only the current one).

### 5.3 How a computer opens an envelope

Given the envelope, the content keys it holds for the school whose credential fetched it, the descriptor's settings
keys, that school's id (from the join answer) and its current version of that school (none at join):

1. Read `key_number`; no such key held → `GET key` once (§4.3).
2. Decrypt.
3. Read the archive (limits of §5.1).
4. Parse `signature`; its `key_id` must be one of the descriptor's key ids and `alg = "ed25519"`; verify.
5. Read `format = 1`, `version` and `[school] id` from the settings text; the school must be the school whose
   credential fetched it.
6. `version` ≥ current version. Equal is accepted and changes nothing; lower is refused.
7. Run the checker on the whole text and files.
8. Store the envelope and record the version on the encrypted root before applying.

### 5.4 Refusal codes (computer side)

Reported in `status` (§4.4) and pinned by vectors:

| Code | Step |
|---|---|
| `key_unavailable` | 1: the key number is not held and `GET key` did not give it |
| `decrypt_failed` | 2: authentication failed, or the envelope is shorter than 32 bytes |
| `archive_invalid` | 3 |
| `signature_invalid` | 4: unknown `key_id`, other `alg`, or a signature that does not verify |
| `school_mismatch` | 5 |
| `header_invalid` | 5: `format`, `version` or `[school] id` missing or wrong |
| `rollback` | 6 |
| `settings_invalid` | 7 |

## 6. Sign-in (OIDC)

- The broker signs in at `issuer` with `client_id` (authorization code with PKCE in the sign-in card).
- Scopes: `openid`, `profile`, `email`, `arbella.facts`, and, when signing in to the selected school of a joined
  computer, `org:<selected school id>` (the platform then signs the person in to that school, or refuses). On a free
  computer, and for a person new to the computer, no `org:` scope: a person in several schools picks one on the platform's page.
- At a new sign-in on a joined computer also `device:<device_id>`: the credential's id for the selected school, or, for
  a person new to the computer, one scope per joined school. The platform may refuse the sign-in for it on its page. An
  unlock carries none: a person with a session is never refused for the computer. Nor does any sign-in for which the
  computer cannot tell; the platform then decides as for a computer it was not told about.
- ID token claims used: `sub`, `org` (the school id, lowercase UUID; absent when the person has no school),
  `login_name` (`^[a-z0-9._-]{1,64}@[a-z0-9.-]{1,253}$`, the local user name).
- Userinfo (with the access token) gives the facts of the user-layer design
  (`docs/specs/2026-11-19-user-layer-design.md` §5): `sub`, `org`, `org_role` (`owner`, `teacher` or `student`, as
  the platform stores it), `org_nodes`, `classes`, `age_band`; `sub` and `org` must equal the ID token's.
- Signing in to the selected school admits only ID tokens whose `org` is that school, and guests. Without an `org:`
  scope any `org` is admitted: a school already joined becomes the selected school, any other is joined (§4.1).

## 7. Platform operations (no wire format; behaviour the computer relies on)

1. Enabling a school for Arbella OS creates content key 1. Its first publish is version 1; until then `join` answers
   `409 no_settings`.
2. Publish: check with the checker, stamp the header (§5.1), sign, seal with the current key, store.
3. Remove a computer from a school: its credential for that school stops working at once (`401`), the school's
   content key rotates and the latest version is sealed again (§5.2). The computer's records in other schools are
   untouched.
4. Recovery keys are decrypted only by the platform's support staff, for a person at that computer, with an audit
   record; never shown to a school.

## 8. Verification

- **Vectors** (`core/bundle/testdata/`, checked by `core/bundle/tests/vectors.rs`):
  - `digest-vectors.json`: `content_digest`.
  - `protocol-v2-vectors.json`: test-only platform keys and content keys; packages with their digest, signed
    message, signature and envelope (fixed nonce); one envelope per refusal of §5.4; the descriptor; join, key,
    status, escrow and support bodies; every error envelope of §4.
  - `escrow-v2-vectors.json`: a test-only age identity and a recovery key sealed to it (random, regenerated only by
    `ARBELLA_OS_REGEN_ESCROW=1`).
- **Conformance run**: `agent protocol-check` drives a platform through join, a second school joined with the same
  serial (the first unaffected), fetch, removal with key rotation, and escrow, and prints one JSON report. The stand-in platform (`core/standin`) passes it in this
  repository's tests; the real platform passes it before any computer uses it.
- **Model**: `core/agent/src/join/spec/Join.tla` models the computer and the platform as this text states it.
  `core/agent/src/user_layer/spec/ApplyGate.tla` goes on where a join is stored: a session opens only with the selected
  school's settings in force.
  `core/agent/src/join/spec/SignInHandOff.tla` goes on before it: what one sign-in at the school's page leaves for the
  join, one grant at a time. `core/agent/src/join/spec/SamePerson.tla` models the same steps for a login name that changes
  hands: a session finds only its own person's files.
  `core/agent/src/licence/spec/Licence.tla` models the answers about the licence (§4.4) up to the login policy.
  `core/agent/src/homes/spec/HomeCleanup.tla` goes on there: whose files are removed when, also while that is stopped.
  `image/spec/DeviceId.tla` models which sign-ins name the computer (§6).
- **Lab**: the design's §11 runs.
