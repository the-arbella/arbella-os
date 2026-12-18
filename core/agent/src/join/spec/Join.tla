-------------------------------- MODULE Join --------------------------------
(***************************************************************************)
(* Joining a school, erase, settings acceptance, and recovery-key escrow   *)
(* before pcrlock: the computers (agent, PAM, sign-in screen), the         *)
(* platform, an administrator, people, and an adversary on the package     *)
(* store, written before the code (core/agent/src/join is Task 6).         *)
(*                                                                         *)
(* Follows, at the sections named (the code does not exist yet):          *)
(*  - docs/protocol.md (protocol v2 draft): 3.1 credential (Cred,          *)
(*    Restart), 4.1 join rules 1-7 in order (JoinCode, PlatformJoin), 4.2  *)
(*    GET settings and the package store (Fetch: any stored envelope),     *)
(*    4.3 GET key (KeyAnswer), 4.5 escrow (EscrowHandle), 5.2 content keys *)
(*    and rotation (Remove, Latest), 5.3 how a computer opens an envelope  *)
(*    (Opens, Fetch, JoinReceive), 7 platform operations (Publish,         *)
(*    Remove).                                                             *)
(*  - docs/specs/2026-12-18-settings-and-binding-design.md: 6.2 states,    *)
(*    6.3 sign-in and joining (SignIn*, SessionOpen), 6.4 settings, 6.5    *)
(*    recovery key (EscrowSend, Bind), 6.6 erase (Erase, Restart), 8.4,    *)
(*    8.5 and 8.9 hardening, 11 verification.                              *)
(*  - docs/superpowers/plans/2026-12-18-settings-v2.md, Task 2 and         *)
(*    "Decisions taken while planning" 4 and 5: the broker writes the      *)
(*    person's access token to a root-only file; pam-session joins before  *)
(*    the session opens and refuses the session on failure.                *)
(* Source read at e70ff11 (docs/protocol.md as of that commit: enable      *)
(* publishes nothing, so a join before the first publish is 409            *)
(* no_settings; a removed device_id never joins again; a computer free on  *)
(* its side that gets secret_mismatch makes a new credential and joins     *)
(* once more).                                                             *)
(*                                                                         *)
(* Found by this model: on the draft at 70cdcf6, 4.1 rule 6 answered a     *)
(* retried join of a removed device_id, so a free computer whose join      *)
(* answer was lost and that was then removed got the new content key       *)
(* (RemovedLearnsNoNewKey; mutation "4.1 rule 6 as drafted at 70cdcf6").   *)
(* 31c42e5 refused it, and then such a computer stayed refused by every    *)
(* school until erased (MemberCanJoin; mutation "free computer does not    *)
(* renew its credential"); e70ff11 renews the credential (RenewOnMismatch).*)
(*                                                                         *)
(* The platform, ASSUMED from protocol v2 as written (docs/protocol.md at  *)
(* 31c42e5) and NOT yet measured against the real platform:                *)
(*  - P1 each device call is handled in one serializable step (join rules  *)
(*    1-7 read and write the records atomically).                          *)
(*  - P2 tokens are valid (rule 1) and every school uses Arbella OS (rule *)
(*    3); enable makes key 1 and no version (7.1), so rule 4 refuses a     *)
(*    join until the school's first publish.                               *)
(*  - P3 GET key answers the current key of the credential's school only   *)
(*    while its record is not removed; escrow answers 204 only after the   *)
(*    key is stored, 401 for a removed credential.                         *)
(*  - P4 removal rotates the key and reseals the latest version at once    *)
(*    (7.3).                                                               *)
(* The outside programs, ASSUMED as documented, to be measured on a lab   *)
(* VM:                                                                     *)
(*  - O1 systemd-factory-reset request: the EFI variable survives a crash  *)
(*    and the next boot rebuilds the root before the agent runs (reset;    *)
(*    Restart wipes the whole root, Crash never runs with it set).         *)
(*  - O2 pcrlock: binding is one step after the escrow answer and is part  *)
(*    of the root's state (pcr), gone with an erase.                       *)
(*  - O3 authd: the broker grants, then PAM's session phase runs           *)
(*    pam-session, and the session opens only when pam-session returns    *)
(*    success (SignInFree sends the join; SessionOpen needs jpc="joined"). *)
(*    pam-session renews the credential and sends the second join within   *)
(*    the same sign-in.                                                    *)
(* Measured (versions, dates): none yet.                                   *)
(*                                                                         *)
(* Other assumptions: TLS: join, key and escrow answers come from the      *)
(* platform unaltered; an answer goes back on the connection of its        *)
(* request and is lost when the agent gave up or rebooted (live). The      *)
(* package store and CDN are not trusted: any envelope ever stored, of any *)
(* school and version, and any envelope the adversary seals, may reach any *)
(* computer at any time (Fetch). The adversary (Leak) learns the content   *)
(* keys one computer held and seals unsigned envelopes with them; it never *)
(* has the settings signing key. AEAD and Ed25519 are perfect: an envelope *)
(* opens only with its exact key, only the platform signs. One seat per    *)
(* computer; serials are distinct (or all null). Keys are held as <<school,*)
(* number>> (a computer of school A cannot open B's key 1).               *)
(* Bounds: MaxVer versions per school, MaxKey key numbers (removal needs a *)
(* free number), MaxErase erases per computer, MaxFaults faults in all    *)
(* (join timeout, lost escrow answer, crash). Not modelled: token expiry,  *)
(* 429 and Retry-After, GET settings' after (Fetch hands any stored       *)
(* envelope, so after=0 or absent is covered), the 7-day stale notice, the *)
(* checker (7: accepts all signed text), descriptor key rotation, push    *)
(* and status.                                                             *)
(*                                                                         *)
(* Liveness: weak fairness on the agent, PAM and the platform; strong      *)
(* fairness on a member trying to sign in; none on faults, erase, the      *)
(* administrator, the adversary or delivery from the store.                *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Computers,   \* model values, e.g. {c1, c2}
          People,      \* subset of {"mA", "mB", "nos", "guest"}: member of A, member of B, no school, guest
          MaxVer,      \* versions per school
          MaxKey,      \* content key numbers per school
          MaxErase,    \* erases per computer
          MaxFaults,   \* timeouts, lost answers and crashes in all
          Leak,        \* TRUE: the adversary learns one computer's content keys
          NullSerial,  \* TRUE: the firmware gives no serial
          Locks        \* the [[device]] locked values an administrator may publish

None == "-"
Schools == {"A", "B"}
Org(p) == CASE p = "mA" -> "A" [] p = "mB" -> "B" [] OTHER -> None
Members == {p \in People : Org(p) \in Schools}
Serial(c) == IF NullSerial THEN None ELSE c

\* An envelope (5.2): the school and version its signed text names, the key it is sealed with, whether the platform
\* signed it, and the settings' locked flag.
Env == [school : Schools, ver : 1..MaxVer, seal : Schools \X (1..MaxKey), signed : BOOLEAN, locked : BOOLEAN]
\* An optional value is a set of at most one element (TLC cannot compare a record with a string).
Get(o) == CHOOSE x \in o : TRUE
VerOf(o) == IF o = {} THEN 0 ELSE Get(o).ver

VARIABLES
  \* the computer's encrypted root
  school,    \* school[c]: the joined school from the join answer, or None
  keys,      \* keys[c]: content keys held, <<school, number>>
  pkg,       \* pkg[c]: {the accepted envelope} with its version (5.3 step 8), or {}
  escrowed,  \* escrowed[c]: the platform answered 204 to this root's escrow
  pcr,       \* pcr[c]: pcrlock bound
  cred,      \* cred[c]: the credential's generation; the credential is <<c, cred[c]>>
  \* outside the root
  reset,     \* reset[c]: FactoryResetRequest set (EFI variable)
  gen,       \* gen[c]: erases done; the root's identity (its LUKS uuid)
  \* the agent's and PAM's memory
  mver,      \* mver[c]: the agent's current version, loaded from the root at boot
  jpc,       \* jpc[c]: pam-session's join: "idle" | "sent" | "joined" (accepted, session not yet open)
  jp,        \* jp[c]: the person signing in through the join
  session,   \* session[c]: the person of the open session, or None
  esc,       \* esc[c]: the escrow call: "idle" | "sent" | "acked"
  \* the network
  jreqs,     \* join requests in flight: [c, cred, p, live]; live: the agent still waits on its connection
  jans,      \* jans[c]: {the join answer on c's connection}, or {}
  \* the platform
  pver,      \* pver[s]: the latest version
  pkey,      \* pkey[s]: the current content key number
  plock,     \* plock[s]: the latest version's locked flag
  records,   \* device records [cred, serial, school, removed, rkey]; rkey: the key number at removal
  escrows,   \* stored recovery keys, <<c, root>>
  seen,      \* every envelope ever in the store, the platform's and the adversary's
  \* the adversary and the bounds
  leaked,    \* content keys the adversary holds
  faults

root == <<school, keys, pkg, escrowed, pcr, cred>>
mem == <<mver, jpc, jp, session, esc>>
platform == <<pver, pkey, plock, records, escrows, seen>>
vars == <<root, reset, gen, mem, jreqs, jans, platform, leaked, faults>>

Cred(c) == <<c, cred[c]>>
\* 4.1 rule 6 (e70ff11): a computer free on its side answered secret_mismatch makes a new credential and joins once
\* more. A mutation replaces this line.
RenewOnMismatch == TRUE
Latest(s) == [school |-> s, ver |-> pver[s], seal |-> <<s, pkey[s]>>, signed |-> TRUE, locked |-> plock[s]]
Locked(c) == pkg[c] # {} /\ Get(pkg[c]).locked
LiveRecord(c) == {r \in records : r.cred = Cred(c) /\ ~r.removed}

\* 5.3 steps 2 to 6 (step 1, GET key, is in Fetch): decrypt, verify the signature, the school, no rollback.
Verified(e, s) == e.signed /\ e.school = s
Opens(e, s, K, cur) == e.seal \in K /\ Verified(e, s) /\ e.ver >= cur

\* 4.3 GET key with the device credential.
KeyAnswer(c) == {<<r.school, pkey[r.school]>> : r \in LiveRecord(c)}

\* 4.1 rule 6: the record of the device_id, if it is registered.
Rule6Record(q) == {r \in records : r.cred = q.cred}

\* 4.1 rules 1 to 7 in order (first failure wins).
JoinCode(q) ==
  LET s == Org(q.p) IN
  CASE s = None -> "no_school"
    [] pver[s] = 0 -> "no_settings"
    [] Serial(q.c) # None /\ \E r \in records : r.serial = Serial(q.c) /\ ~r.removed /\ r.school # s -> "serial_held"
    [] \E r \in Rule6Record(q) : r.removed \/ r.school # s -> "secret_mismatch"
    [] OTHER -> "ok"
NewRecord(q) == [cred |-> q.cred, serial |-> Serial(q.c), school |-> Org(q.p), removed |-> FALSE, rkey |-> 0]
Refusal(code) == [code |-> code, school |-> None, key |-> {}, pkg |-> {}]

\* The agent's connections of c are gone (it gave up, or c rebooted): answers to them are lost.
Orphan(c) == {IF q.c = c THEN [q EXCEPT !.live = FALSE] ELSE q : q \in jreqs}

TypeOK ==
  /\ school \in [Computers -> Schools \cup {None}]
  /\ keys \in [Computers -> SUBSET (Schools \X (1..MaxKey))]
  /\ pkg \in [Computers -> SUBSET Env] /\ \A c \in Computers : Cardinality(pkg[c]) <= 1
  /\ escrowed \in [Computers -> BOOLEAN] /\ pcr \in [Computers -> BOOLEAN]
  /\ cred \in [Computers -> Nat] /\ gen \in [Computers -> 0..MaxErase]
  /\ reset \in [Computers -> BOOLEAN]
  /\ mver \in [Computers -> 0..MaxVer]
  /\ jpc \in [Computers -> {"idle", "sent", "joined"}]
  /\ jp \in [Computers -> People \cup {None}]
  /\ session \in [Computers -> People \cup {None}]
  /\ esc \in [Computers -> {"idle", "sent", "acked"}]
  /\ \A q \in jreqs : q.c \in Computers /\ q.p \in People /\ q.live \in BOOLEAN
  /\ pver \in [Schools -> 0..MaxVer] /\ pkey \in [Schools -> 1..MaxKey] /\ plock \in [Schools -> BOOLEAN]
  /\ seen \subseteq Env /\ leaked \subseteq Schools \X (1..MaxKey)
  /\ faults \in 0..MaxFaults

Init ==
  /\ school = [c \in Computers |-> None] /\ keys = [c \in Computers |-> {}] /\ pkg = [c \in Computers |-> {}]
  /\ escrowed = [c \in Computers |-> FALSE] /\ pcr = [c \in Computers |-> FALSE] /\ cred = [c \in Computers |-> 0]
  /\ reset = [c \in Computers |-> FALSE] /\ gen = [c \in Computers |-> 0]
  /\ mver = [c \in Computers |-> 0] /\ jpc = [c \in Computers |-> "idle"] /\ jp = [c \in Computers |-> None]
  /\ session = [c \in Computers |-> None] /\ esc = [c \in Computers |-> "idle"]
  /\ jreqs = {} /\ jans = [c \in Computers |-> {}]
  \* 7.1: enabling a school creates key 1; nothing is published yet.
  /\ pver = [s \in Schools |-> 0] /\ pkey = [s \in Schools |-> 1] /\ plock = [s \in Schools |-> FALSE]
  /\ records = {} /\ escrows = {}
  /\ seen = {}
  /\ leaked = {} /\ faults = 0

(***************************************************************************)
(* Sign-in (design 6.3). The screen is free when no session is open, no   *)
(* join is under way and no erase is pending.                              *)
(***************************************************************************)
Screen(c) == session[c] = None /\ jpc[c] = "idle" /\ ~reset[c]

SignInGuest(c) ==
  /\ Screen(c) /\ "guest" \in People
  /\ session' = [session EXCEPT ![c] = "guest"]
  /\ UNCHANGED <<root, reset, gen, mver, jpc, jp, esc, jreqs, jans, platform, leaked, faults>>

\* 6.3.4: on a joined computer the broker admits only members of the joined school (and guests); no join.
SignInJoined(c, p) ==
  /\ Screen(c) /\ school[c] # None /\ Org(p) = school[c]
  /\ session' = [session EXCEPT ![c] = p]
  /\ UNCHANGED <<root, reset, gen, mver, jpc, jp, esc, jreqs, jans, platform, leaked, faults>>

\* 6.3.1-2, plan decision 5: on a free computer the broker grants and writes the token file; pam-session reads it
\* and sends the join with the credential and the serial (O3).
SignInFree(c, p) ==
  /\ Screen(c) /\ school[c] = None /\ p # "guest"
  /\ jpc' = [jpc EXCEPT ![c] = "sent"] /\ jp' = [jp EXCEPT ![c] = p]
  /\ jreqs' = jreqs \cup {[c |-> c, cred |-> Cred(c), p |-> p, live |-> TRUE]}
  /\ UNCHANGED <<root, reset, gen, mver, session, esc, jans, platform, leaked, faults>>

\* 4.1: the platform handles a join (P1). Its answer reaches the agent only on a live connection.
PlatformJoin(q) ==
  /\ q \in jreqs
  /\ LET code == JoinCode(q)
         s == Org(q.p)
     IN /\ records' = IF code = "ok" /\ Rule6Record(q) = {} THEN records \cup {NewRecord(q)} ELSE records
        /\ jans' = IF ~q.live THEN jans
                   ELSE [jans EXCEPT ![q.c] =
                          {IF code = "ok" THEN [code |-> code, school |-> s, key |-> {<<s, pkey[s]>>}, pkg |-> {Latest(s)}]
                           ELSE Refusal(code)}]
  /\ jreqs' = jreqs \ {q}
  /\ UNCHANGED <<root, reset, gen, mem, pver, pkey, plock, escrows, seen, leaked, faults>>

\* 4.1 answer, 5.3 with current = none: the computer opens the package or stays free and refuses the sign-in.
JoinReceive(c) ==
  /\ jpc[c] = "sent" /\ jans[c] # {}
  /\ LET a == Get(jans[c]) IN
       IF a.code = "ok" /\ Opens(Get(a.pkg), a.school, a.key, 0)
         THEN /\ school' = [school EXCEPT ![c] = a.school]
              /\ keys' = [keys EXCEPT ![c] = a.key]
              /\ pkg' = [pkg EXCEPT ![c] = a.pkg]
              /\ mver' = [mver EXCEPT ![c] = VerOf(a.pkg)]
              /\ jpc' = [jpc EXCEPT ![c] = "joined"]
              /\ UNCHANGED jp
              /\ UNCHANGED <<cred, jreqs>>
         ELSE IF a.code = "secret_mismatch" /\ RenewOnMismatch
         \* The new credential is registered nowhere, so the second join cannot meet rule 6 again.
         THEN /\ cred' = [cred EXCEPT ![c] = @ + 1]
              /\ jreqs' = jreqs \cup {[c |-> c, cred |-> <<c, cred[c] + 1>>, p |-> jp[c], live |-> TRUE]}
              /\ UNCHANGED <<school, keys, pkg, mver, jpc, jp>>
         ELSE /\ jpc' = [jpc EXCEPT ![c] = "idle"] /\ jp' = [jp EXCEPT ![c] = None]
              /\ UNCHANGED <<school, keys, pkg, mver, cred, jreqs>>
  /\ jans' = [jans EXCEPT ![c] = {}]
  /\ UNCHANGED <<escrowed, pcr, reset, gen, session, esc, platform, leaked, faults>>

\* pam-session returns success: the session opens.
SessionOpen(c) ==
  /\ jpc[c] = "joined"
  /\ session' = [session EXCEPT ![c] = jp[c]]
  /\ jpc' = [jpc EXCEPT ![c] = "idle"] /\ jp' = [jp EXCEPT ![c] = None]
  /\ UNCHANGED <<root, reset, gen, mver, esc, jreqs, jans, platform, leaked, faults>>

\* The agent gives up waiting (a lost request or answer, a slow platform): the sign-in is refused. The request may
\* still take effect.
JoinTimeout(c) ==
  /\ jpc[c] = "sent" /\ faults < MaxFaults
  /\ faults' = faults + 1
  /\ jpc' = [jpc EXCEPT ![c] = "idle"] /\ jp' = [jp EXCEPT ![c] = None]
  /\ jans' = [jans EXCEPT ![c] = {}] /\ jreqs' = Orphan(c)
  /\ UNCHANGED <<root, reset, gen, mver, session, esc, platform, leaked>>

SignOut(c) ==
  /\ session[c] # None
  /\ session' = [session EXCEPT ![c] = None]
  /\ UNCHANGED <<root, reset, gen, mver, jpc, jp, esc, jreqs, jans, platform, leaked, faults>>

(***************************************************************************)
(* Settings (4.2, 4.3, 5.3). The store or CDN hands any envelope it ever  *)
(* held to a joined computer; a key it lacks is asked once by GET key.     *)
(***************************************************************************)
Fetch(c, e) ==
  /\ e \in seen /\ school[c] # None /\ ~reset[c]
  /\ LET K == IF e.seal \in keys[c] THEN keys[c] ELSE keys[c] \cup KeyAnswer(c)
     IN /\ keys' = [keys EXCEPT ![c] = K]
        /\ IF Opens(e, school[c], K, mver[c]) /\ e.ver # mver[c]
             THEN /\ pkg' = [pkg EXCEPT ![c] = {e}]
                  /\ mver' = [mver EXCEPT ![c] = e.ver]
             ELSE UNCHANGED <<pkg, mver>>
  /\ UNCHANGED <<school, escrowed, pcr, cred, reset, gen, jpc, jp, session, esc, jreqs, jans, platform, leaked, faults>>

(***************************************************************************)
(* Recovery key (design 6.5, protocol 4.5).                                *)
(***************************************************************************)
EscrowSend(c) ==
  /\ school[c] # None /\ ~escrowed[c] /\ esc[c] = "idle" /\ ~reset[c]
  /\ esc' = [esc EXCEPT ![c] = "sent"]
  /\ UNCHANGED <<root, reset, gen, mver, jpc, jp, session, jreqs, jans, platform, leaked, faults>>

\* The platform stores the key durably, then answers 204; a removed or unknown credential gets 401 (P3).
EscrowHandle(c) ==
  /\ esc[c] = "sent"
  /\ IF LiveRecord(c) # {}
       THEN /\ escrows' = escrows \cup {<<c, gen[c]>>}
            /\ esc' = [esc EXCEPT ![c] = "acked"]
       ELSE /\ esc' = [esc EXCEPT ![c] = "idle"]
            /\ UNCHANGED escrows
  /\ UNCHANGED <<root, reset, gen, mver, jpc, jp, session, jreqs, jans, pver, pkey, plock, records, seen, leaked, faults>>

EscrowAck(c) ==
  /\ esc[c] = "acked"
  /\ escrowed' = [escrowed EXCEPT ![c] = TRUE]
  /\ esc' = [esc EXCEPT ![c] = "idle"]
  /\ UNCHANGED <<school, keys, pkg, pcr, cred, reset, gen, mver, jpc, jp, session, jreqs, jans, platform, leaked, faults>>

\* The request or the 204 is lost; the agent retries.
EscrowLost(c) ==
  /\ esc[c] # "idle" /\ faults < MaxFaults
  /\ faults' = faults + 1
  /\ esc' = [esc EXCEPT ![c] = "idle"]
  /\ UNCHANGED <<root, reset, gen, mver, jpc, jp, session, jreqs, jans, platform, leaked>>

\* pcrlock is bound only after the platform's 204 for this root (O2).
Bind(c) ==
  /\ escrowed[c] /\ ~pcr[c] /\ ~reset[c]
  /\ pcr' = [pcr EXCEPT ![c] = TRUE]
  /\ UNCHANGED <<school, keys, pkg, escrowed, cred, reset, gen, mem, jreqs, jans, platform, leaked, faults>>

(***************************************************************************)
(* Erase (design 6.6, O1) and crashes.                                     *)
(***************************************************************************)
\* Ctrl+Alt+Shift+R on the sign-in screen, at any step of a join; nothing on a locked computer.
Erase(c) ==
  /\ session[c] = None /\ ~reset[c] /\ ~Locked(c) /\ gen[c] < MaxErase
  /\ reset' = [reset EXCEPT ![c] = TRUE]
  /\ UNCHANGED <<root, gen, mem, jreqs, jans, platform, leaked, faults>>

\* What the agent and PAM lose at any boot.
BootMemory(c) ==
  /\ jpc' = [jpc EXCEPT ![c] = "idle"] /\ jp' = [jp EXCEPT ![c] = None]
  /\ session' = [session EXCEPT ![c] = None] /\ esc' = [esc EXCEPT ![c] = "idle"]
  /\ jans' = [jans EXCEPT ![c] = {}] /\ jreqs' = Orphan(c)

\* The agent restarts the computer; the boot sees the request and rebuilds the root; first boot makes a credential.
Restart(c) ==
  /\ reset[c]
  /\ school' = [school EXCEPT ![c] = None]
  /\ keys' = [keys EXCEPT ![c] = {}]
  /\ pkg' = [pkg EXCEPT ![c] = {}]
  /\ escrowed' = [escrowed EXCEPT ![c] = FALSE]
  /\ pcr' = [pcr EXCEPT ![c] = FALSE]
  /\ cred' = [cred EXCEPT ![c] = @ + 1]
  /\ gen' = [gen EXCEPT ![c] = @ + 1]
  /\ reset' = [reset EXCEPT ![c] = FALSE]
  /\ mver' = [mver EXCEPT ![c] = 0]
  /\ BootMemory(c)
  /\ UNCHANGED <<platform, leaked, faults>>

\* The version the agent loads from the root at boot.
RecordedVersion(c) == VerOf(pkg[c])

\* A crash or power loss: memory and connections go, the root stays.
Crash(c) ==
  /\ ~reset[c] /\ faults < MaxFaults
  /\ faults' = faults + 1
  /\ mver' = [mver EXCEPT ![c] = RecordedVersion(c)]
  /\ BootMemory(c)
  /\ UNCHANGED <<root, reset, gen, platform, leaked>>

(***************************************************************************)
(* The administrator (7.2, 7.3) and the adversary.                         *)
(***************************************************************************)
Publish(s, l) ==
  /\ pver[s] < MaxVer
  /\ pver' = [pver EXCEPT ![s] = @ + 1] /\ plock' = [plock EXCEPT ![s] = l]
  /\ seen' = seen \cup {[school |-> s, ver |-> pver[s] + 1, seal |-> <<s, pkey[s]>>, signed |-> TRUE, locked |-> l]}
  /\ UNCHANGED <<root, reset, gen, mem, jreqs, jans, pkey, records, escrows, leaked, faults>>

\* Removal: the credential stops working, the serial is released, the key rotates, the latest version is resealed.
Remove(r) ==
  /\ r \in records /\ ~r.removed /\ pkey[r.school] < MaxKey
  /\ records' = (records \ {r}) \cup {[r EXCEPT !.removed = TRUE, !.rkey = pkey[r.school]]}
  /\ pkey' = [pkey EXCEPT ![r.school] = @ + 1]
  /\ seen' = IF pver[r.school] = 0 THEN seen
             ELSE seen \cup {[Latest(r.school) EXCEPT !.seal = <<r.school, pkey[r.school] + 1>>]}
  /\ UNCHANGED <<root, reset, gen, mem, jreqs, jans, pver, plock, escrows, leaked, faults>>

\* A computer's content keys leak; the adversary puts unsigned, locked, newest-numbered settings in the store.
LeakKeys(c) ==
  /\ Leak /\ leaked = {} /\ keys[c] # {}
  /\ leaked' = keys[c]
  /\ seen' = seen \cup {[school |-> k[1], ver |-> MaxVer, seal |-> k, signed |-> FALSE, locked |-> TRUE] : k \in keys[c]}
  /\ UNCHANGED <<root, reset, gen, mem, jreqs, jans, pver, pkey, plock, records, escrows, faults>>

Next ==
  \/ \E c \in Computers :
       \/ SignInGuest(c) \/ JoinReceive(c) \/ SessionOpen(c) \/ JoinTimeout(c) \/ SignOut(c)
       \/ EscrowSend(c) \/ EscrowHandle(c) \/ EscrowAck(c) \/ EscrowLost(c) \/ Bind(c)
       \/ Erase(c) \/ Restart(c) \/ Crash(c) \/ LeakKeys(c)
  \/ \E c \in Computers, p \in People : SignInJoined(c, p) \/ SignInFree(c, p)
  \/ \E c \in Computers, e \in Env : Fetch(c, e)
  \/ \E q \in jreqs : PlatformJoin(q)
  \/ \E s \in Schools, l \in Locks : Publish(s, l)
  \/ \E r \in records : Remove(r)

Fair ==
  /\ \A c \in Computers :
       /\ WF_vars(JoinReceive(c)) /\ WF_vars(SessionOpen(c)) /\ WF_vars(SignOut(c)) /\ WF_vars(Restart(c))
       /\ WF_vars(EscrowSend(c)) /\ WF_vars(EscrowHandle(c)) /\ WF_vars(EscrowAck(c)) /\ WF_vars(Bind(c))
       /\ \A p \in Members : SF_vars(SignInFree(c, p)) /\ SF_vars(SignInJoined(c, p))
  /\ WF_vars(\E q \in jreqs : PlatformJoin(q))

Spec == Init /\ [][Next]_vars /\ Fair

(***************************************************************************)
(* Properties                                                              *)
(***************************************************************************)
\* (1) design 8.5: a school member's session opens only on a computer whose accepted settings are that school's,
\* signed by the platform; nobody without a school gets a session other than a guest's.
MemberHasSchoolSettings ==
  \A c \in Computers : session[c] \notin {None, "guest"} =>
    (pkg[c] # {} /\ Get(pkg[c]).signed /\ Get(pkg[c]).school = Org(session[c]))

\* (2) design 8.4: the accepted version on the root never goes down, also across reboots, except by an erase.
VersionNeverDecreases ==
  [][\A c \in Computers : gen'[c] = gen[c] => VerOf(pkg'[c]) >= VerOf(pkg[c])]_vars

\* (3) design 6.4: while a computer's credential is removed it holds no content key of that school made at or after
\* its removal, so it cannot open an envelope sealed after it (the reseal and every later version).
RemovedLearnsNoNewKey ==
  \A c \in Computers, r \in records :
    (r.cred = Cred(c) /\ r.removed) => \A k \in keys[c] : k[1] = r.school => k[2] <= r.rkey

\* (4) design 6.5: pcrlock is bound only after the platform stored this root's recovery key.
EscrowBeforePcrlock == \A c \in Computers : pcr[c] => <<c, gen[c]>> \in escrows

\* (5) design 8.9: a serial held by a school (record not removed) is never registered to another school.
SerialHeldByOneSchool ==
  \A r1, r2 \in records :
    (r1.serial # None /\ r1.serial = r2.serial /\ ~r1.removed /\ ~r2.removed) => r1.school = r2.school

\* (6) design 6.6, plan review focus 5: an erase wins: the boot after it leaves no school, key, version, pcrlock,
\* escrow mark or credential, whatever step of a join it interrupted.
EraseWins ==
  [][\A c \in Computers : gen'[c] # gen[c] =>
       /\ school'[c] = None /\ keys'[c] = {} /\ pkg'[c] = {} /\ mver'[c] = 0
       /\ ~pcr'[c] /\ ~escrowed'[c] /\ cred'[c] # cred[c]]_vars

\* (7a) a free computer is eventually used by a member who keeps signing in, once the member's school has published
\* and while no other school holds its serial.
JoinBlocked(c, s) ==
  \/ pver[s] = 0
  \/ \E r \in records : ~r.removed /\ r.school # s /\ Serial(c) # None /\ r.serial = Serial(c)
MemberCanJoin ==
  \A c \in Computers, p \in Members :
    (school[c] = None /\ ~JoinBlocked(c, Org(p))) ~> (\E m \in Members : session[c] = m)

\* (7b) a joined computer whose record is not removed eventually escrows and binds pcrlock.
EscrowsThenBinds ==
  \A c \in Computers : (school[c] # None /\ LiveRecord(c) # {}) ~> (pcr[c] \/ school[c] = None \/ LiveRecord(c) = {})

\* States the properties depend on.
MemberSession == \E c \in Computers : session[c] \in Members
NoSettingsRefused == \E c \in Computers : \E a \in jans[c] : a.code = "no_settings"
SerialHeldRefused == \E c \in Computers : \E a \in jans[c] : a.code = "serial_held"
EraseMidJoin == \E c \in Computers : reset[c] /\ jpc[c] = "sent"
LowerVersionOffered == \E c \in Computers, e \in seen : e.signed /\ e.school = school[c] /\ e.ver < VerOf(pkg[c])
RotatedKeyFetched == \E c \in Computers : \E k \in keys[c] : k[2] = 2 /\ VerOf(pkg[c]) >= 1 /\ cred[c] = 0
LockedAtScreen == \E c \in Computers : Locked(c) /\ session[c] = None
RemovedRetriesJoin == \E c \in Computers : school[c] = None /\ jpc[c] = "sent" /\
                        \E r \in records : r.cred = Cred(c) /\ r.removed
ForgedOffered == \E c \in Computers, e \in seen : ~e.signed /\ e.seal \in keys[c]
PcrlockBound == \E c \in Computers : pcr[c]
CredentialRenewed == \E c \in Computers : cred[c] > gen[c]
=============================================================================
