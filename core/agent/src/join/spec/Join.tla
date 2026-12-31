-------------------------------- MODULE Join --------------------------------
(***************************************************************************)
(* Joining schools, erase, settings acceptance, recovery-key escrow before *)
(* pcrlock and its replacement after a recovery start, and the broker's    *)
(* expected-org file: the computers (agent, PAM, sign-in screen), the      *)
(* platform, a school's administrator on it, people, and an adversary on  *)
(* the package store. Nobody administers the computer itself (6.11).      *)
(*                                                                         *)
(* THE MODEL LEADS THE CODE. It follows the owner's rulings of 2026-12-18  *)
(* (a computer may join several schools; one escrow, kept by the platform  *)
(* for the computer). The agent at the commit below holds several schools  *)
(* (plan Task 10); the code is named per action below.                     *)
(*                                                                         *)
(* Transcribes, at the sections named:                                    *)
(*  - docs/specs/2026-12-18-settings-and-binding-design.md: section 4 rows *)
(*    of 2026-12-18 (several schools, no serial lock, no lost-computer     *)
(*    lock), 6.2 states and the selected school (sel), 6.3 sign-in and     *)
(*    joining (SignInHeld, SignInJoin), 6.4 settings per school (Fetch),   *)
(*    6.5 recovery key (Enrol, Escrow*, Bind, RecoveryStart, Reenrol,      *)
(*    WipeOld), 6.6 erase (Erase, Restart), 6.7 removing one school        *)
(*    (RemoveFirst, RemoveSecond), 6.10 the sign-in screen (Select; a     *)
(*    person new to the computer: NewPerson), 8.4, 8.5, 8.9, 8.10, 11.     *)
(*  - docs/protocol.md v2 (draft): 1.3, 3.1 one credential per joined      *)
(*    school (Cred), 4.1 join rules in order (JoinCode, PlatformJoin), 4.2 *)
(*    and the package store (Fetch: any stored envelope), 4.3 GET key      *)
(*    (KeyAnswer), 4.5 one escrow, kept for the computer, 5.2 content keys *)
(*    and rotation, 5.3 opening an envelope (Opens), 6 sign-in scopes      *)
(*    (BrokerOrg), 7 platform operations (Publish, Remove).                *)
(*  - docs/superpowers/plans/2026-12-18-settings-v2.md Task 10.            *)
(*  - The code (core/agent/src/), line numbers at the commit below:       *)
(*    join.rs join() 152 (CommitFirst: os-expected-org 245, CommitSecond:  *)
(*    school::commit_join 248, both under school::lock 235), select_held   *)
(*    293 (SignInHeld), select_recorded 302 (SignInNoFacts: the record and *)
(*    the selection read again under school::lock 303), sign_in_at 434 and *)
(*    end_new_person 458 (EndNew: pam-session removes                      *)
(*    /run/arbella-os/new-person);                                         *)
(*    support/host.rs new_person 341 (NewPerson, NewCancel, ScreenStart:   *)
(*    the marker) and new_person_open 336 (Select, RemoveFirst refuse);    *)
(*    removal.rs nobody_signed_in 30 (NobodySignedIn, for both);           *)
(*    school_cmd.rs select 46 (Select: the selection and os-expected-org   *)
(*    in one locked step) and remove 96, removal.rs remove_locally 46      *)
(*    (RemoveFirst: school::remove 346, then RemoveSecond:                 *)
(*    os-expected-org names the new selection, or goes when free);         *)
(*    system/login.rs sync_expected_org 679 (LoginStep, under the lock);   *)
(*    sync.rs fetch 48 and school::store_version 287 (Fetch, per school    *)
(*    with its credential); run.rs take_schools 673 (the credentials in    *)
(*    joined order: EscrowVia's order);                                    *)
(*    luks.rs enroll_recovery 888 (Enrol, Reenrol), escrow 1000 with the   *)
(*    loop over the joined schools on 401 at 1052 (EscrowSend,             *)
(*    EscrowHandle, EscrowAck), the old slots wiped after the 204          *)
(*    (WipeOld), add_pcrlock 1150 (Bind); repair_policy_if_failed 1305     *)
(*    records recovery_used at 1317 (RecoveryStart, see O5), which makes   *)
(*    the next round rotate the key; the escrow of the replacing key       *)
(*    clears it (1067) and the old slot goes in the same step (WipeOld).   *)
(*  - The sign-in screen (image/mkosi.extra/usr/share/gnome-shell/         *)
(*    extensions/os-login@arbellalabs.com/): schools-model.js              *)
(*    NewPersonMark, one request to the agent at a time; extension.js      *)
(*    enable (ScreenStart), _prepareSignIn (NewPerson), the prompt's reset *)
(*    (NewCancel), _switchTo (Select waits for the clear).                 *)
(* Source read at 2a89102, join.rs with the change that added              *)
(* SignInNoFacts, and removal.rs, school_cmd.rs and support/host.rs with   *)
(* the change that added NobodySignedIn.                                   *)
(* The join ends here where the school is stored. Whether the session that *)
(* follows has that school's settings: user_layer/spec/ApplyGate.tla.      *)
(*                                                                         *)
(* History found by this model: at 70cdcf6, protocol 4.1 (then rule 6, now *)
(* rule 5) answered a retried join of a removed device_id, so a removed    *)
(* computer got the new content key (mutation "70cdcf6"); 31c42e5 refused  *)
(* it and then such a computer stayed refused until erased (mutation       *)
(* "31c42e5"); e70ff11 renews the credential (RenewOnMismatch). 7045ca6    *)
(* made the free login step rewrite os-expected-org of a joined computer   *)
(* (mutation "7045ca6").                                                   *)
(*                                                                         *)
(* Without the person's facts a sign-in keeps the recorded school and the  *)
(* selection, or is refused (tests without_facts_... in join/tests.rs; the *)
(* two mutations "without the person's facts").                            *)
(*                                                                         *)
(* Accepted on 2026-12-19 after this model's counter-examples (each with a *)
(* mutation that restores the earlier text):                               *)
(*  - NewInFile: the new person's card is a volatile marker under /run     *)
(*    that the broker reads (gone at any boot); the persistent file        *)
(*    (/etc/authd/oidc/os-expected-org) always names the selected school.  *)
(*    Writing "none" to the file for a new person, as plan Task 10 read,   *)
(*    lets a crash while the card is open leave a joined computer whose    *)
(*    broker admits every school until the agent's next login step         *)
(*    (ExpectedOrgNeverFree).                                              *)
(*  - EscrowVia: on a 401 the escrow is sent again with another joined     *)
(*    school's credential (the first school's first). With only the first *)
(*    school's credential (design 6.5: "once, with the credential of that  *)
(*    first school ... retried until it succeeds"), a platform removal     *)
(*    from that school before the 204 makes every retry 401 and pcrlock is *)
(*    never bound, though another school's credential works                *)
(*    (EscrowsThenBinds). The key stays the computer's either way.         *)
(*                                                                         *)
(* The platform, ASSUMED from protocol v2 as written, NOT yet measured     *)
(* against the real platform:                                              *)
(*  - P1 each device call is handled in one serializable step (the join    *)
(*    rules read and write the records atomically).                        *)
(*  - P2 tokens are valid (rule 1) and every school uses Arbella OS (rule *)
(*    3); enable makes key 1 and no version (7.1), so rule 4 refuses a     *)
(*    join until the school's first publish. No serial lock (rule 6).      *)
(*  - P3 GET key answers the current key of the credential's school only   *)
(*    while its record is not removed; escrow answers 204 only after the   *)
(*    key is stored, 401 for a removed credential; a stored recovery key   *)
(*    is kept for the computer, never deleted by a removal (4.5).          *)
(*  - P4 removal names one record (one computer in one school), rotates    *)
(*    that school's key and reseals its latest version at once (7.3).      *)
(* The outside programs, ASSUMED as documented, OPEN items to measure on a *)
(* lab VM:                                                                 *)
(*  - O1 systemd-factory-reset request: the EFI variable survives a crash  *)
(*    and the next boot rebuilds the root before the agent runs (reset;    *)
(*    Restart wipes the whole root, /etc and os-expected-org with it;      *)
(*    Crash never runs with it set).                                       *)
(*  - O2 pcrlock and LUKS: binding is one step after the escrow answer and *)
(*    is part of the root's state (pcr), gone with an erase; enrolling and *)
(*    wiping a recovery-key slot are one step each (slots).                *)
(*  - O3 authd: the broker reads the expected org at each authentication   *)
(*    and grants, then PAM's session phase runs pam-session, and the       *)
(*    session opens only when pam-session returns success. pam-session    *)
(*    renews the credential and sends the second join in the same sign-in. *)
(*    pam-session is not killed between its two commit writes (the join's  *)
(*    timeout fires only at an await, before the commit).                  *)
(*  - O4 GDM may show the sign-in screen before the agent's boot login     *)
(*    step: os-agent-local.service is only Wanted by gdm.service, and its  *)
(*    failure or 60 s timeout does not hold GDM back (its unit file). So   *)
(*    Screen does not wait for LoginStep after a boot.                     *)
(*  - O5 a start unlocked with the recovery key leaves                     *)
(*    systemd-pcrlock-make-policy.service failed (the PCR 7 policy no      *)
(*    longer matches). The agent reads that failure as RecoveryStart; a    *)
(*    recovery start for another cause (a cleared TPM, a rotated PCR 11    *)
(*    key) is not seen, and a policy failure without one replaces the key  *)
(*    needlessly.                                                          *)
(* Measured (versions, dates): none yet.                                   *)
(*                                                                         *)
(* Other assumptions: TLS: join, key and escrow answers come from the      *)
(* platform unaltered; an answer goes back on the connection of its        *)
(* request and is lost when the agent gave up or rebooted (live). The      *)
(* package store and CDN are not trusted: any envelope ever stored, of any *)
(* school and version, and any envelope the adversary seals, may reach any *)
(* fetch of any school at any time (Fetch). The adversary (Leak) learns    *)
(* the content keys one computer held and seals unsigned envelopes with    *)
(* them; it never has the settings signing key. AEAD and Ed25519 are       *)
(* perfect: an envelope opens only with its exact key <<school, number>>.  *)
(* One seat per computer. A person in several schools is a member of one   *)
(* school per sign-in (the token carries exactly one org), so mA and mB    *)
(* cover that person. The person without a school and its no_school       *)
(* refusal are left out: pam-session refuses a token without org before   *)
(* any call (join.rs take_token). Which people the computer knows only     *)
(* decides which card opens (6.10); the model lets anyone open either card *)
(* (a known person's card is the selected school's, org:<sel>; a new      *)
(* person's has no org), which covers both. Choosing a known person, or   *)
(* the school menu, selects a school in one step (Select: the selection   *)
(* and the file); local removal and the join commit are two steps each,   *)
(* ordered as the code must order them. Every writer of the file           *)
(* (pam-session's commit, the login step) holds the school lock, so the    *)
(* login step never runs between the commit's two writes. A recovery start *)
(* (TPM unlock failed, the person typed the key the platform's support    *)
(* read out) happens only on a computer with pcrlock bound.                *)
(* Bounds: two schools; MaxVer versions per school, MaxKey key numbers     *)
(* (removal needs a free number), MaxErase erases per computer, MaxDrop    *)
(* local removals in all, MaxRot recovery starts in all, MaxFaults faults  *)
(* in all (join timeout, lost escrow answer, crash, crash of the sign-in   *)
(* screen). With two schools the "earliest joined school left" of 6.7 is   *)
(* the only one left (first).                                              *)
(* Not modelled: token expiry, 429, GET settings' after (Fetch hands any   *)
(* stored envelope), the 7-day stale notice and 6df7f93's staleness, the   *)
(* checker, descriptor key rotation, push, status, feedback (6.11), the    *)
(* join file's deletion (3fe47c2), the home folders (a removal leaves them *)
(* and a remote reset deletes them, 6.7: SamePerson.tla), update_mirror    *)
(* (6.2), Wi-Fi (6.8), a school's remote reset                             *)
(* (orchestrator's call, 2026-12-19: inbox.rs factory_reset and            *)
(* remove_school run removal.rs remove_locally under RemoveFirst's         *)
(* conditions, nobody signed in and ~newp, and the erase when it is the    *)
(* only school; unit tests a_remote_reset_* in inbox.rs). No property here *)
(* needs ~newp in RemoveFirst: without it the drop runs still pass. A      *)
(* request to the agent that gets no answer or a refusal is left out: the  *)
(* screen asks again at its next reset. A new screen opens a card, selects *)
(* or removes only once the join of the one before it has ended (Screen):  *)
(* not modelled are a late pam-session that clears the mark of the next    *)
(* screen's card, and a select or removal during such a join (the agent's  *)
(* school lock and its re-read under the lock order those).                *)
(* Sign-ins without facts (NoFacts) run in one configuration of their own; *)
(* there the broker admits on a known person's card only (AdmitNoFacts). A *)
(* school removed or selected between the admission and pam-session is     *)
(* covered; how long the broker waits for the facts is not modelled.       *)
(* Measured on a lab computer, 2026-12-31: a locked session shows the      *)
(* sign-in screen with its school menu, and the agent then removed the     *)
(* school of the person signed in, then with their home folder (Menu; the  *)
(* two mutations "while somebody is signed in"). NobodySignedIn is one step*)
(* with the write: the agent holds the session marker's lock over both,    *)
(* and pam-session, under that lock, reads the schools again before it     *)
(* writes the marker (user_layer/switch.rs on_open). The home folders      *)
(* themselves are not modelled, only that their school stays. An exam      *)
(* app's account has no marker: the moment before logind has its session   *)
(* is not covered (its home is in memory, no school's). Signing in         *)
(* over a locked session is left out: pam-session refuses a second person. *)
(* Measured on a lab computer, 2026-12-28 (gnome-shell killed with a card  *)
(* open): the marker stayed after the new screen came up, and the agent    *)
(* refused select until the marker was gone.                               *)
(*                                                                         *)
(* Liveness: weak fairness on the agent, PAM and the platform; strong      *)
(* fairness on a member trying to sign in, on a person new to the         *)
(* computer opening their card and on the escrow's school (after a 401 the *)
(* agent moves on to another joined school); none on faults, erase,       *)
(* removal, selection, cancel, recovery starts, the platform's operations, *)
(* the adversary or delivery from the store.                               *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Computers,   \* model values, e.g. {c1, c2}
          People,      \* subset of {"mA", "mB", "guest"}: member of A, member of B, guest
          MaxVer,      \* versions per school
          MaxKey,      \* content key numbers per school
          MaxErase,    \* erases per computer
          MaxDrop,     \* local removals of a school (design 6.7), in all
          MaxRot,      \* starts unlocked with the recovery key (design 6.5), in all
          MaxFaults,   \* timeouts, lost answers and crashes in all
          Leak,        \* TRUE: the adversary learns one computer's content keys
          NoFacts      \* TRUE: a known person's sign-in may come without their facts

None == "-"
Schools == {"A", "B"}
Org(p) == CASE p = "mA" -> "A" [] p = "mB" -> "B" [] OTHER -> None
Members == {p \in People : Org(p) \in Schools}
NoRecord == [p \in Members |-> None]

\* An envelope (5.2): the school and version its signed text names, the key it is sealed with, whether the platform
\* signed it.
Env == [school : Schools, ver : 1..MaxVer, seal : Schools \X (1..MaxKey), signed : BOOLEAN]
\* An optional value is a set of at most one element (TLC cannot compare a record with a string).
Get(o) == CHOOSE x \in o : TRUE
VerOf(o) == IF o = {} THEN 0 ELSE Get(o).ver

VARIABLES
  \* the computer's encrypted root
  held,      \* held[c]: the joined schools (their school records)
  own,       \* own[c][p]: the school on record for a person (schools.json people), or None
  sel,       \* sel[c]: the selected school, or None
  first,     \* first[c]: the earliest joined school still on the computer, or None
  keys,      \* keys[c]: content keys held, <<school, number>>, filed per school (KeysOf)
  pkg,       \* pkg[c][s]: {the accepted envelope of school s}, or {}
  slots,     \* slots[c]: the recovery keys enrolled in the root's LUKS slots, by number
  acked,     \* acked[c]: the newest recovery key the platform answered 204 for (luks state), 0 for none
  used,      \* used[c]: the last start used the recovery key, and it has not been replaced yet
  pcr,       \* pcr[c]: pcrlock bound
  cred,      \* cred[c][s]: the generation of the credential for school s; the credential is <<c, s, cred[c][s]>>
  eorg,      \* eorg[c]: the broker's expected-org file (/etc, on the root): a school, or None (no file)
  \* outside the root
  reset,     \* reset[c]: FactoryResetRequest set (EFI variable)
  gen,       \* gen[c]: erases done; the root's identity (its LUKS uuid)
  \* memory of the agent, PAM and the sign-in screen
  mver,      \* mver[c][s]: the agent's current version of school s, loaded from the root at boot
  jpc,       \* jpc[c]: pam-session's join: "idle" | "sent" | "half" (file written, record not yet) | "joined"
  jp,        \* jp[c]: the person signing in through the join
  session,   \* session[c]: the person of the open session, or None
  esc,       \* esc[c]: the escrow call: [st |-> "idle" | "sent" | "acked", s |-> the credential's school, k |-> key]
  newp,      \* newp[c]: the agent's volatile marker of a new person's card, which the broker reads
  card,      \* card[c]: the sign-in screen has the card of a person new to this computer open
  ready,     \* ready[c]: the agent has answered the first request of this sign-in screen, which clears the marker
  adm,       \* adm[c]: the person the broker admitted without facts, before pam-session, or None
  rpc,       \* rpc[c]: the school whose local removal is half done (record gone, file not yet), or None
  swept,     \* swept[c]: the agent's login step ran since the last boot
  \* the network
  jreqs,     \* join requests in flight: [c, s, cred, p, live]; live: the agent still waits on its connection
  jans,      \* jans[c]: {the join answer on c's connection}, or {}
  \* the platform
  pver,      \* pver[s]: the latest version
  pkey,      \* pkey[s]: the current content key number
  records,   \* device records [cred, school, removed, rkey]; rkey: the key number at removal
  escrows,   \* stored recovery keys, <<c, root, key number>>: the computer's, not a school's (protocol 4.5)
  seen,      \* every envelope ever in the store, the platform's and the adversary's
  \* the adversary and the bounds
  leaked,    \* content keys the adversary holds
  faults,
  drops,
  rots

root == <<held, own, sel, first, keys, pkg, slots, acked, used, pcr, cred, eorg>>
\* The screen's own memory; the marker (newp) is the agent's and outlives the screen.
scr == <<card, ready>>
mem == <<mver, jpc, jp, session, esc, newp, scr, adm, rpc, swept>>
platform == <<pver, pkey, records, escrows, seen>>
bounds == <<faults, drops, rots>>
vars == <<root, reset, gen, mem, jreqs, jans, platform, leaked, bounds>>

Cred(c, s) == <<c, s, cred[c][s]>>
\* 4.1 rule 5 (e70ff11): a computer that has not joined this school and is answered secret_mismatch makes a new
\* credential for this school and joins once more. A mutation replaces this line.
RenewOnMismatch == TRUE
\* Accepted 2026-12-19 (header): a new person's card is a volatile marker, never the persistent file. A mutation
\* replaces this line with the plan's earlier reading.
NewInFile == FALSE
\* A fresh sign-in screen has the agent clear the marker: the screen before it may have crashed with a card open. A
\* mutation replaces this line with the screen that took the marker to be absent.
ClearsAtStart == TRUE
\* Accepted 2026-12-19 (header): the schools whose credential an escrow may use: any joined school (the first, then
\* the next after a 401). A mutation replaces this line with design 6.5's earlier text (only the first school).
EscrowVia(c) == held[c]
\* The newest enrolled recovery key, 0 for none.
Newest(c) == IF slots[c] = {} THEN 0 ELSE CHOOSE k \in slots[c] : \A j \in slots[c] : j <= k
Latest(s) == [school |-> s, ver |-> pver[s], seal |-> <<s, pkey[s]>>, signed |-> TRUE]
LiveRecord(c, s) == {r \in records : r.cred = Cred(c, s) /\ ~r.removed}
KeysIn(K, s) == {k \in K : k[1] = s}
KeysOf(c, s) == KeysIn(keys[c], s)

\* 5.3 steps 1 and 5: the keys held for the school whose credential fetched the envelope, and that school's id.
Ring(c, s, K) == KeysIn(K, s)
SchoolOK(c, s, e) == e.school = s
\* 5.3 steps 2 to 6: decrypt, verify the signature, the school, no rollback.
Verified(c, s, e) == e.signed /\ SchoolOK(c, s, e)
Opens(c, s, e, K, cur) == e.seal \in Ring(c, s, K) /\ Verified(c, s, e) /\ e.ver >= cur

\* 4.3 GET key with the credential of school s.
KeyAnswer(c, s) == {<<r.school, pkey[r.school]>> : r \in LiveRecord(c, s)}

\* 4.1 rule 5: the record of the device_id, if it is registered.
Rule5Record(q) == {r \in records : r.cred = q.cred}

\* 4.1 rules 4 to 6 in order (first failure wins; rules 1 to 3 hold by P2).
JoinCode(q) ==
  CASE pver[q.s] = 0 -> "no_settings"
    [] \E r \in Rule5Record(q) : r.removed \/ r.school # q.s -> "secret_mismatch"
    [] OTHER -> "ok"
NewRecord(q) == [cred |-> q.cred, school |-> q.s, removed |-> FALSE, rkey |-> 0]
Refusal(code) == [code |-> code, school |-> None, key |-> {}, pkg |-> {}]

\* The agent's connections of c are gone (it gave up, or c rebooted): answers to them are lost.
Orphan(c) == {IF q.c = c THEN [q EXCEPT !.live = FALSE] ELSE q : q \in jreqs}

\* The expected org the broker uses (6.3.4, 6.10, protocol 6): none on a new person's card, else the file.
BrokerOrg(c) == IF newp[c] /\ ~NewInFile THEN None ELSE eorg[c]
Admits(c, p) == BrokerOrg(c) = None \/ Org(p) = BrokerOrg(c)

\* The school selected after removing s (6.7): the one left, or none.
SelAfter(c, s) == IF sel[c] # s THEN sel[c]
                  ELSE IF held[c] \ {s} = {} THEN None ELSE CHOOSE t \in held[c] \ {s} : TRUE

Idle == [st |-> "idle", s |-> None, k |-> 0]

TypeOK ==
  /\ held \in [Computers -> SUBSET Schools] /\ sel \in [Computers -> Schools \cup {None}]
  /\ first \in [Computers -> Schools \cup {None}]
  /\ keys \in [Computers -> SUBSET (Schools \X (1..MaxKey))]
  /\ pkg \in [Computers -> [Schools -> SUBSET Env]]
  /\ \A c \in Computers, s \in Schools : Cardinality(pkg[c][s]) <= 1
  /\ slots \in [Computers -> SUBSET (1..(MaxRot + 1))] /\ acked \in [Computers -> 0..(MaxRot + 1)]
  /\ used \in [Computers -> BOOLEAN] /\ pcr \in [Computers -> BOOLEAN]
  /\ cred \in [Computers -> [Schools -> Nat]] /\ eorg \in [Computers -> Schools \cup {None}]
  /\ reset \in [Computers -> BOOLEAN] /\ gen \in [Computers -> 0..MaxErase]
  /\ mver \in [Computers -> [Schools -> 0..MaxVer]]
  /\ jpc \in [Computers -> {"idle", "sent", "half", "joined"}]
  /\ jp \in [Computers -> People \cup {None}]
  /\ session \in [Computers -> People \cup {None}]
  /\ esc \in [Computers -> [st : {"idle", "sent", "acked"}, s : Schools \cup {None}, k : 0..(MaxRot + 1)]]
  /\ newp \in [Computers -> BOOLEAN] /\ card \in [Computers -> BOOLEAN] /\ ready \in [Computers -> BOOLEAN]
  /\ own \in [Computers -> [Members -> Schools \cup {None}]] /\ adm \in [Computers -> Members \cup {None}]
  /\ rpc \in [Computers -> Schools \cup {None}]
  /\ swept \in [Computers -> BOOLEAN]
  /\ \A q \in jreqs : q.c \in Computers /\ q.s \in Schools /\ q.p \in People /\ q.live \in BOOLEAN
  /\ pver \in [Schools -> 0..MaxVer] /\ pkey \in [Schools -> 1..MaxKey]
  /\ seen \subseteq Env /\ leaked \subseteq Schools \X (1..MaxKey)
  /\ faults \in 0..MaxFaults /\ drops \in 0..MaxDrop /\ rots \in 0..MaxRot

Init ==
  /\ held = [c \in Computers |-> {}] /\ own = [c \in Computers |-> NoRecord] /\ sel = [c \in Computers |-> None]
  /\ first = [c \in Computers |-> None]
  /\ keys = [c \in Computers |-> {}] /\ pkg = [c \in Computers |-> [s \in Schools |-> {}]]
  /\ slots = [c \in Computers |-> {}] /\ acked = [c \in Computers |-> 0] /\ used = [c \in Computers |-> FALSE]
  /\ pcr = [c \in Computers |-> FALSE] /\ cred = [c \in Computers |-> [s \in Schools |-> 0]]
  /\ eorg = [c \in Computers |-> None]
  /\ reset = [c \in Computers |-> FALSE] /\ gen = [c \in Computers |-> 0]
  /\ mver = [c \in Computers |-> [s \in Schools |-> 0]]
  /\ jpc = [c \in Computers |-> "idle"] /\ jp = [c \in Computers |-> None]
  /\ session = [c \in Computers |-> None] /\ esc = [c \in Computers |-> Idle]
  /\ newp = [c \in Computers |-> FALSE] /\ card = [c \in Computers |-> FALSE] /\ ready = [c \in Computers |-> TRUE]
  /\ adm = [c \in Computers |-> None] /\ rpc = [c \in Computers |-> None] /\ swept = [c \in Computers |-> TRUE]
  /\ jreqs = {} /\ jans = [c \in Computers |-> {}]
  \* 7.1: enabling a school creates key 1; nothing is published yet.
  /\ pver = [s \in Schools |-> 0] /\ pkey = [s \in Schools |-> 1]
  /\ records = {} /\ escrows = {} /\ seen = {}
  /\ leaked = {} /\ faults = 0 /\ drops = 0 /\ rots = 0

(***************************************************************************)
(* Sign-in (design 6.3). The menu is there when no join or removal is      *)
(* under way and no erase is pending, also over a locked session. The      *)
(* screen is free when, besides, no session is open.                       *)
(***************************************************************************)
Menu(c) == jpc[c] = "idle" /\ rpc[c] = None /\ ~reset[c]
Screen(c) == session[c] = None /\ Menu(c)
\* removal.rs nobody_signed_in: asked by a selection and by a removal, and held until the step is stored.
NobodySignedIn(c) == session[c] = None
\* No known person's card without facts is between the broker and pam-session either: one sign-in at a time.
Card(c) == Screen(c) /\ adm[c] = None

\* schools.json's record of a person's school: written with a sign-in, gone with the school. Kept only where a
\* sign-in without facts may read it.
Note(c, p, s) == IF NoFacts THEN [own EXCEPT ![c][p] = s] ELSE own

\* The end of a new person's sign-in, or its cancel: the screen is back to the selected school.
EndNew(c) ==
  /\ newp' = [newp EXCEPT ![c] = FALSE] /\ card' = [card EXCEPT ![c] = FALSE]
  /\ eorg' = IF NewInFile /\ newp[c] THEN [eorg EXCEPT ![c] = sel[c]] ELSE eorg

SignInGuest(c) ==
  /\ Card(c) /\ ~card[c] /\ "guest" \in People
  /\ session' = [session EXCEPT ![c] = "guest"]
  /\ UNCHANGED <<root, reset, gen, mver, jpc, jp, esc, newp, scr, adm, rpc, swept, jreqs, jans, platform, leaked,
                 bounds>>

\* 6.3.1 and 6.3.4: the broker admits the person; their school is held: it becomes the selected school and the session
\* opens with its settings. joined_before rewrites os-expected-org for it (7045ca6).
SignInHeld(c, p) ==
  /\ Card(c) /\ p \in Members /\ Admits(c, p) /\ Org(p) \in held[c]
  /\ session' = [session EXCEPT ![c] = p]
  /\ own' = Note(c, p, Org(p)) /\ sel' = [sel EXCEPT ![c] = Org(p)]
  /\ eorg' = [eorg EXCEPT ![c] = Org(p)]
  /\ newp' = [newp EXCEPT ![c] = FALSE] /\ card' = [card EXCEPT ![c] = FALSE]
  /\ UNCHANGED <<ready, held, first, keys, pkg, slots, acked, used, pcr, cred, reset, gen, mver, jpc, jp, esc, adm, rpc,
                 swept, jreqs, jans, platform, leaked, bounds>>

\* 6.3.1 without facts: the broker admits a person on a known person's card (org:<selected>, so no join file) and its
\* userinfo request fails or is slow. The school is the one of the card's start; it may be removed, or another one
\* selected, before pam-session runs.
AdmitNoFacts(c, p) ==
  /\ NoFacts /\ Card(c) /\ ~card[c] /\ ~newp[c] /\ held[c] # {}
  /\ p \in Members /\ BrokerOrg(c) = Org(p)
  /\ adm' = [adm EXCEPT ![c] = p]
  /\ UNCHANGED <<root, reset, gen, mver, jpc, jp, session, esc, newp, scr, rpc, swept, jreqs, jans, platform, leaked,
                 bounds>>

\* join.rs select_recorded: the person's school is the one on record, and only when it is the selected one.
NoFactsSchool(c, p) == own[c][p]
NoFactsOpens(c, p) == own[c][p] # None /\ own[c][p] = sel[c]
SignInNoFacts(c) ==
  /\ adm[c] # None /\ Screen(c)
  /\ LET p == adm[c]
         s == NoFactsSchool(c, p)
     IN IF NoFactsOpens(c, p)
          THEN /\ session' = [session EXCEPT ![c] = p]
               /\ own' = Note(c, p, s) /\ sel' = [sel EXCEPT ![c] = s] /\ eorg' = [eorg EXCEPT ![c] = s]
          ELSE UNCHANGED <<session, own, sel, eorg>>
  /\ adm' = [adm EXCEPT ![c] = None]
  /\ UNCHANGED <<held, first, keys, pkg, slots, acked, used, pcr, cred, reset, gen, mver, jpc, jp, esc, newp, scr, rpc,
                 swept, jreqs, jans, platform, leaked, bounds>>

\* 6.3.1-2: the broker admits the person, their school is not held: pam-session sends the join with that school's
\* credential (made before its first join call, 3.1) and the serial (O3).
SignInJoin(c, p) ==
  /\ Card(c) /\ p \in Members /\ Admits(c, p) /\ Org(p) \notin held[c]
  /\ jpc' = [jpc EXCEPT ![c] = "sent"] /\ jp' = [jp EXCEPT ![c] = p]
  /\ jreqs' = jreqs \cup {[c |-> c, s |-> Org(p), cred |-> Cred(c, Org(p)), p |-> p, live |-> TRUE]}
  /\ UNCHANGED <<root, reset, gen, mver, session, esc, newp, scr, adm, rpc, swept, jans, platform, leaked, bounds>>

\* 6.10: a person new to this computer types their email: the card asks no org scope, any school's member is
\* admitted (a held org selects that school, a new one joins). The mark waits for the answer to the screen's first
\* request (ready; schools-model.js NewPersonMark sends one request at a time).
NewPerson(c) ==
  /\ Card(c) /\ held[c] # {} /\ ready[c] /\ ~card[c]
  /\ newp' = [newp EXCEPT ![c] = TRUE] /\ card' = [card EXCEPT ![c] = TRUE]
  /\ eorg' = IF NewInFile THEN [eorg EXCEPT ![c] = None] ELSE eorg
  /\ UNCHANGED <<ready, held, own, sel, first, keys, pkg, slots, acked, used, pcr, cred, reset, gen, mver, jpc, jp,
                 session, esc, adm, rpc, swept, jreqs, jans, platform, leaked, bounds>>

NewCancel(c) ==
  /\ Screen(c) /\ card[c]
  /\ EndNew(c)
  /\ UNCHANGED <<ready, held, own, sel, first, keys, pkg, slots, acked, used, pcr, cred, reset, gen, mver, jpc, jp,
                 session, esc, adm, rpc, swept, jreqs, jans, platform, leaked, bounds>>

\* 6.2, 6.10: choosing a known person of another school, or the school menu, selects that school; its accepted package
\* applies, no network; their card then asks org:<that school>. The screen waits for its clear (ready), the agent
\* refuses while the marker is there (~newp).
Select(c, s) ==
  /\ Menu(c) /\ ready[c] /\ ~newp[c] /\ s \in held[c] /\ s # sel[c]
  /\ NobodySignedIn(c)
  /\ sel' = [sel EXCEPT ![c] = s]
  /\ eorg' = [eorg EXCEPT ![c] = s]
  /\ UNCHANGED <<held, own, first, keys, pkg, slots, acked, used, pcr, cred, reset, gen, mem, jreqs, jans, platform,
                 leaked,
                 bounds>>

\* 4.1: the platform handles a join (P1). Its answer reaches the agent only on a live connection.
PlatformJoin(q) ==
  /\ q \in jreqs
  /\ LET code == JoinCode(q)
     IN /\ records' = IF code = "ok" /\ Rule5Record(q) = {} THEN records \cup {NewRecord(q)} ELSE records
        /\ jans' = IF ~q.live THEN jans
                   ELSE [jans EXCEPT ![q.c] =
                          {IF code = "ok" THEN [code |-> code, school |-> q.s, key |-> {<<q.s, pkey[q.s]>>},
                                                pkg |-> {Latest(q.s)}]
                           ELSE Refusal(code)}]
  /\ jreqs' = jreqs \ {q}
  /\ UNCHANGED <<root, reset, gen, mem, pver, pkey, escrows, seen, leaked, bounds>>

\* The join's commit (join.rs): the school record with its key, package and version; the school is selected.
RecordVars == <<held, own, sel, first, keys, pkg, mver>>
StoreRecord(c, a) ==
  /\ held' = [held EXCEPT ![c] = @ \cup {a.school}] /\ own' = Note(c, jp[c], a.school)
  /\ sel' = [sel EXCEPT ![c] = a.school]
  /\ first' = [first EXCEPT ![c] = IF @ = None THEN a.school ELSE @]
  /\ keys' = [keys EXCEPT ![c] = @ \cup a.key]
  /\ pkg' = [pkg EXCEPT ![c][a.school] = a.pkg]
  /\ mver' = [mver EXCEPT ![c][a.school] = VerOf(a.pkg)]
WriteOrg(c, a) == eorg' = [eorg EXCEPT ![c] = a.school]
\* The commit's two writes in the order join.rs keeps (os-expected-org first). A mutation swaps them.
CommitFirst(c, a) == WriteOrg(c, a) /\ UNCHANGED RecordVars
CommitSecond(c, a) == StoreRecord(c, a) /\ UNCHANGED eorg

\* 4.1 answer, 5.3 with current = none: the computer opens the package and commits, or renews its credential for this
\* school and joins once more, or refuses the sign-in with its schools as before.
JoinReceive(c) ==
  /\ jpc[c] = "sent" /\ jans[c] # {}
  /\ LET a == Get(jans[c])
         s == Org(jp[c])
     IN IF a.code = "ok" /\ Opens(c, a.school, Get(a.pkg), a.key, 0)
          THEN /\ CommitFirst(c, a)
               /\ jpc' = [jpc EXCEPT ![c] = "half"]
               /\ UNCHANGED <<cred, jp, newp, card, jreqs, jans>>
          ELSE IF a.code = "secret_mismatch" /\ RenewOnMismatch
          \* The new credential is registered nowhere, so the second join cannot meet rule 5 again.
          THEN /\ cred' = [cred EXCEPT ![c][s] = @ + 1]
               /\ jreqs' = jreqs \cup {[c |-> c, s |-> s, cred |-> <<c, s, cred[c][s] + 1>>, p |-> jp[c],
                                        live |-> TRUE]}
               /\ jans' = [jans EXCEPT ![c] = {}]
               /\ UNCHANGED <<RecordVars, eorg, jpc, jp, newp, card>>
          ELSE /\ jpc' = [jpc EXCEPT ![c] = "idle"] /\ jp' = [jp EXCEPT ![c] = None]
               /\ jans' = [jans EXCEPT ![c] = {}]
               /\ EndNew(c)
               /\ UNCHANGED <<RecordVars, cred, jreqs>>
  /\ UNCHANGED <<ready, slots, acked, used, pcr, reset, gen, session, esc, adm, rpc, swept, platform, leaked, bounds>>

\* The commit's second write, still under the school lock.
JoinCommit(c) ==
  /\ jpc[c] = "half"
  /\ CommitSecond(c, Get(jans[c]))
  /\ jpc' = [jpc EXCEPT ![c] = "joined"]
  /\ jans' = [jans EXCEPT ![c] = {}]
  /\ UNCHANGED <<slots, acked, used, pcr, cred, reset, gen, jp, session, esc, newp, scr, adm, rpc, swept, jreqs,
                 platform,
                 leaked, bounds>>

\* pam-session returns success: the session opens.
SessionOpen(c) ==
  /\ jpc[c] = "joined"
  /\ session' = [session EXCEPT ![c] = jp[c]]
  /\ jpc' = [jpc EXCEPT ![c] = "idle"] /\ jp' = [jp EXCEPT ![c] = None]
  /\ EndNew(c)
  /\ UNCHANGED <<ready, held, own, sel, first, keys, pkg, slots, acked, used, pcr, cred, reset, gen, mver, esc, adm,
                 rpc, swept,
                 jreqs, jans, platform, leaked, bounds>>

\* The agent gives up waiting (a lost request or answer, a slow platform): the sign-in is refused. The request may
\* still take effect. The timeout fires only at an await, never inside the commit (O3).
JoinTimeout(c) ==
  /\ jpc[c] = "sent" /\ faults < MaxFaults
  /\ faults' = faults + 1
  /\ jpc' = [jpc EXCEPT ![c] = "idle"] /\ jp' = [jp EXCEPT ![c] = None]
  /\ jans' = [jans EXCEPT ![c] = {}] /\ jreqs' = Orphan(c)
  /\ EndNew(c)
  /\ UNCHANGED <<ready, held, own, sel, first, keys, pkg, slots, acked, used, pcr, cred, reset, gen, mver, session, esc,
                 adm, rpc, swept, platform, leaked, drops, rots>>

SignOut(c) ==
  /\ session[c] # None
  /\ session' = [session EXCEPT ![c] = None]
  /\ UNCHANGED <<root, reset, gen, mver, jpc, jp, esc, newp, scr, adm, rpc, swept, jreqs, jans, platform, leaked,
                 bounds>>

(***************************************************************************)
(* Removing one school on the computer (design 6.7): the school's          *)
(* credential, keys, package and record go first, then the file names the  *)
(* school selected after it (none when free). The platform is not told.    *)
(***************************************************************************)
DropVars == <<held, own, sel, first, keys, pkg, mver, cred>>
DropRecord(c, s) ==
  /\ held' = [held EXCEPT ![c] = @ \ {s}]
  /\ own' = [own EXCEPT ![c] = [p \in Members |-> IF @[p] = s THEN None ELSE @[p]]]
  /\ sel' = [sel EXCEPT ![c] = SelAfter(c, s)]
  /\ first' = [first EXCEPT ![c] = IF @ # s THEN @ ELSE IF held[c] \ {s} = {} THEN None
                                    ELSE CHOOSE t \in held[c] \ {s} : TRUE]
  /\ keys' = [keys EXCEPT ![c] = @ \ KeysOf(c, s)]
  /\ pkg' = [pkg EXCEPT ![c][s] = {}]
  /\ mver' = [mver EXCEPT ![c][s] = 0]
  /\ cred' = [cred EXCEPT ![c][s] = @ + 1]
\* The two writes in the order that keeps a joined computer's file naming a school. A mutation swaps them.
DropFirst(c, s) == DropRecord(c, s) /\ UNCHANGED eorg
DropSecond(c, s) == eorg' = [eorg EXCEPT ![c] = sel[c]] /\ UNCHANGED DropVars

RemoveFirst(c, s) ==
  /\ Menu(c) /\ ~newp[c] /\ s \in held[c] /\ drops < MaxDrop
  /\ NobodySignedIn(c)
  /\ DropFirst(c, s)
  /\ rpc' = [rpc EXCEPT ![c] = s]
  /\ drops' = drops + 1
  /\ UNCHANGED <<slots, acked, used, pcr, reset, gen, jpc, jp, session, esc, newp, scr, adm, swept, jreqs, jans,
                 platform,
                 leaked, faults, rots>>

RemoveSecond(c) ==
  /\ rpc[c] # None
  /\ DropSecond(c, rpc[c])
  /\ rpc' = [rpc EXCEPT ![c] = None]
  /\ UNCHANGED <<slots, acked, used, pcr, reset, gen, jpc, jp, session, esc, newp, scr, adm, swept, jreqs, jans,
                 platform,
                 leaked, bounds>>

\* The agent's login step (login.rs run_free and apply), at boot (os-agent-local, O4) and in every round, under the
\* school lock: the file names the selected school, none on a free computer.
LoginStep(c) ==
  /\ ~reset[c] /\ jpc[c] # "half"
  /\ eorg' = [eorg EXCEPT ![c] = IF newp[c] /\ NewInFile THEN None ELSE sel[c]]
  /\ swept' = [swept EXCEPT ![c] = TRUE]
  /\ UNCHANGED <<held, own, sel, first, keys, pkg, slots, acked, used, pcr, cred, reset, gen, mver, jpc, jp, session,
                 esc,
                 newp, scr, adm, rpc, jreqs, jans, platform, leaked, bounds>>

(***************************************************************************)
(* Settings (6.4, 4.2, 4.3, 5.3), per joined school with its credential.  *)
(* The store or CDN hands any envelope it ever held; a key the computer    *)
(* lacks is asked once by GET key.                                         *)
(***************************************************************************)
Fetch(c, s, e) ==
  /\ e \in seen /\ s \in held[c] /\ ~reset[c]
  /\ LET new == IF e.seal \in KeysOf(c, s) THEN {} ELSE KeyAnswer(c, s)
         K == keys[c] \cup new
     IN /\ keys' = [keys EXCEPT ![c] = K]
        /\ IF Opens(c, s, e, K, mver[c][s]) /\ e.ver # mver[c][s]
             THEN /\ pkg' = [pkg EXCEPT ![c][s] = {e}]
                  /\ mver' = [mver EXCEPT ![c][s] = e.ver]
             ELSE UNCHANGED <<pkg, mver>>
  /\ UNCHANGED <<held, own, sel, first, slots, acked, used, pcr, cred, eorg, reset, gen, jpc, jp, session, esc, newp,
                 scr,
                 adm, rpc, swept, jreqs, jans, platform, leaked, bounds>>

(***************************************************************************)
(* Recovery key (design 6.5, protocol 4.5): one root, one recovery key,   *)
(* escrowed once, kept by the platform for the computer; pcrlock after its *)
(* 204. After a start that used the key, a new one is enrolled and         *)
(* escrowed before the old slot is wiped.                                  *)
(***************************************************************************)
RootVarsButKeys == <<held, own, sel, first, keys, pkg, pcr, cred, eorg>>

\* After the first joining the agent enrols a recovery key (luks.rs enrol; escrow-pending.json on the root).
Enrol(c) ==
  /\ held[c] # {} /\ slots[c] = {} /\ ~reset[c]
  /\ slots' = [slots EXCEPT ![c] = {1}]
  /\ UNCHANGED <<RootVarsButKeys, acked, used, reset, gen, mem, jreqs, jans, platform, leaked, bounds>>

\* The agent sends the newest key the platform has not answered for, with a joined school's credential (EscrowVia).
EscrowSend(c, s) ==
  /\ s \in EscrowVia(c) /\ Newest(c) > acked[c] /\ esc[c].st = "idle" /\ ~reset[c]
  /\ esc' = [esc EXCEPT ![c] = [st |-> "sent", s |-> s, k |-> Newest(c)]]
  /\ UNCHANGED <<root, reset, gen, mver, jpc, jp, session, newp, scr, adm, rpc, swept, jreqs, jans, platform, leaked,
                 bounds>>

\* The platform stores the key durably for the computer, then answers 204; a removed or unknown credential gets 401
\* (P3).
EscrowHandle(c) ==
  /\ esc[c].st = "sent"
  /\ IF LiveRecord(c, esc[c].s) # {}
       THEN /\ escrows' = escrows \cup {<<c, gen[c], esc[c].k>>}
            /\ esc' = [esc EXCEPT ![c].st = "acked"]
       ELSE /\ esc' = [esc EXCEPT ![c] = Idle]
            /\ UNCHANGED escrows
  /\ UNCHANGED <<root, reset, gen, mver, jpc, jp, session, newp, scr, adm, rpc, swept, jreqs, jans, pver, pkey, records,
                 seen, leaked, bounds>>

\* The agent records the 204 on the root (luks state) and drops the pending file.
EscrowAck(c) ==
  /\ esc[c].st = "acked"
  /\ acked' = [acked EXCEPT ![c] = IF esc[c].k > @ THEN esc[c].k ELSE @]
  /\ esc' = [esc EXCEPT ![c] = Idle]
  /\ UNCHANGED <<RootVarsButKeys, slots, used, reset, gen, mver, jpc, jp, session, newp, scr, adm, rpc, swept, jreqs,
                 jans,
                 platform, leaked, bounds>>

\* The request or the 204 is lost; the agent retries.
EscrowLost(c) ==
  /\ esc[c].st # "idle" /\ faults < MaxFaults
  /\ faults' = faults + 1
  /\ esc' = [esc EXCEPT ![c] = Idle]
  /\ UNCHANGED <<root, reset, gen, mver, jpc, jp, session, newp, scr, adm, rpc, swept, jreqs, jans, platform, leaked,
                 drops,
                 rots>>

\* pcrlock is bound only after the platform's 204 (O2).
Bind(c) ==
  /\ acked[c] > 0 /\ ~pcr[c] /\ ~reset[c]
  /\ pcr' = [pcr EXCEPT ![c] = TRUE]
  /\ UNCHANGED <<held, own, sel, first, keys, pkg, slots, acked, used, cred, eorg, reset, gen, mem, jreqs, jans,
                 platform,
                 leaked, bounds>>

\* After such a start the agent enrols a new key (the old one was shown to a person).
Reenrol(c) ==
  /\ used[c] /\ slots[c] = {Newest(c)} /\ ~reset[c]
  /\ slots' = [slots EXCEPT ![c] = @ \cup {Newest(c) + 1}]
  /\ UNCHANGED <<RootVarsButKeys, acked, used, reset, gen, mem, jreqs, jans, platform, leaked, bounds>>

\* The old key's slot is wiped only once the new key has its 204.
WipeOld(c) ==
  /\ used[c] /\ Cardinality(slots[c]) = 2 /\ ~reset[c]
  /\ acked[c] = Newest(c)
  /\ slots' = [slots EXCEPT ![c] = {Newest(c)}]
  /\ used' = [used EXCEPT ![c] = FALSE]
  /\ UNCHANGED <<RootVarsButKeys, acked, reset, gen, mem, jreqs, jans, platform, leaked, bounds>>

(***************************************************************************)
(* Erase (design 6.6, O1) and crashes.                                     *)
(***************************************************************************)
\* Ctrl+Alt+Shift+R on the sign-in screen, at any step of a join; there is no lock that disables it.
Erase(c) ==
  /\ session[c] = None /\ ~reset[c] /\ gen[c] < MaxErase
  /\ reset' = [reset EXCEPT ![c] = TRUE]
  /\ UNCHANGED <<root, gen, mem, jreqs, jans, platform, leaked, bounds>>

\* What the agent, PAM and the screen lose at any boot.
BootMemory(c) ==
  /\ jpc' = [jpc EXCEPT ![c] = "idle"] /\ jp' = [jp EXCEPT ![c] = None]
  /\ session' = [session EXCEPT ![c] = None] /\ esc' = [esc EXCEPT ![c] = Idle]
  \* The marker is under /run, so the first screen after a boot has nothing to clear: ready.
  /\ newp' = [newp EXCEPT ![c] = FALSE] /\ card' = [card EXCEPT ![c] = FALSE] /\ ready' = [ready EXCEPT ![c] = TRUE]
  /\ adm' = [adm EXCEPT ![c] = None] /\ rpc' = [rpc EXCEPT ![c] = None] /\ swept' = [swept EXCEPT ![c] = FALSE]
  /\ jans' = [jans EXCEPT ![c] = {}] /\ jreqs' = Orphan(c)

\* The agent restarts the computer; the boot sees the request and rebuilds the root, every school gone.
Restart(c) ==
  /\ reset[c]
  /\ held' = [held EXCEPT ![c] = {}] /\ own' = [own EXCEPT ![c] = NoRecord] /\ sel' = [sel EXCEPT ![c] = None]
  /\ keys' = [keys EXCEPT ![c] = {}]
  /\ pkg' = [pkg EXCEPT ![c] = [s \in Schools |-> {}]]
  /\ first' = [first EXCEPT ![c] = None]
  /\ slots' = [slots EXCEPT ![c] = {}] /\ acked' = [acked EXCEPT ![c] = 0] /\ used' = [used EXCEPT ![c] = FALSE]
  /\ pcr' = [pcr EXCEPT ![c] = FALSE]
  /\ cred' = [cred EXCEPT ![c] = [s \in Schools |-> @[s] + 1]]
  /\ eorg' = [eorg EXCEPT ![c] = None]
  /\ gen' = [gen EXCEPT ![c] = @ + 1]
  /\ reset' = [reset EXCEPT ![c] = FALSE]
  /\ mver' = [mver EXCEPT ![c] = [s \in Schools |-> 0]]
  /\ BootMemory(c)
  /\ UNCHANGED <<platform, leaked, bounds>>

\* The versions the agent loads from the root at boot.
RecordedVersion(c) == [s \in Schools |-> VerOf(pkg[c][s])]

\* A crash or power loss: memory and connections go, the root stays.
Crash(c) ==
  /\ ~reset[c] /\ faults < MaxFaults
  /\ faults' = faults + 1
  /\ mver' = [mver EXCEPT ![c] = RecordedVersion(c)]
  /\ BootMemory(c)
  /\ UNCHANGED <<root, reset, gen, platform, leaked, drops, rots>>

\* gnome-shell dies on the sign-in screen, at any step of a join: its card goes, the agent's marker stays.
ScreenCrash(c) ==
  /\ session[c] = None /\ ~reset[c] /\ ready[c] /\ faults < MaxFaults
  /\ faults' = faults + 1
  /\ card' = [card EXCEPT ![c] = FALSE] /\ ready' = [ready EXCEPT ![c] = FALSE]
  /\ UNCHANGED <<root, reset, gen, mver, jpc, jp, session, esc, newp, adm, rpc, swept, jreqs, jans, platform, leaked,
                 drops,
                 rots>>

\* The next screen starts and the agent answers its first request (extension.js enable).
ScreenStart(c) ==
  /\ ~ready[c]
  /\ ready' = [ready EXCEPT ![c] = TRUE]
  /\ newp' = [newp EXCEPT ![c] = @ /\ ~ClearsAtStart]
  /\ UNCHANGED <<root, reset, gen, mver, jpc, jp, session, esc, card, adm, rpc, swept, jreqs, jans, platform, leaked,
                 bounds>>

\* The TPM does not unlock at a start (a firmware update, a changed PCR 7): the person types the recovery key the
\* platform's support read out. A boot: memory goes, the root stays.
RecoveryStart(c) ==
  /\ pcr[c] /\ ~used[c] /\ ~reset[c] /\ rots < MaxRot
  /\ rots' = rots + 1
  /\ used' = [used EXCEPT ![c] = TRUE]
  /\ mver' = [mver EXCEPT ![c] = RecordedVersion(c)]
  /\ BootMemory(c)
  /\ UNCHANGED <<RootVarsButKeys, slots, acked, reset, gen, platform, leaked, faults, drops>>

(***************************************************************************)
(* Publish and remove a computer on the platform (7.2, 7.3); adversary.  *)
(***************************************************************************)
Publish(s) ==
  /\ pver[s] < MaxVer
  /\ pver' = [pver EXCEPT ![s] = @ + 1]
  /\ seen' = seen \cup {[school |-> s, ver |-> pver[s] + 1, seal |-> <<s, pkey[s]>>, signed |-> TRUE]}
  /\ UNCHANGED <<root, reset, gen, mem, jreqs, jans, pkey, records, escrows, leaked, bounds>>

\* 7.3: the removal names one record, one computer in one school (P4).
Removes(r, x) == x = r
\* Removal: the credential stops working, the key rotates, the latest version is resealed.
Remove(r) ==
  /\ r \in records /\ ~r.removed /\ pkey[r.school] < MaxKey
  /\ records' = {IF Removes(r, x) THEN [x EXCEPT !.removed = TRUE, !.rkey = pkey[x.school]] ELSE x : x \in records}
  /\ pkey' = [pkey EXCEPT ![r.school] = @ + 1]
  /\ seen' = IF pver[r.school] = 0 THEN seen
             ELSE seen \cup {[Latest(r.school) EXCEPT !.seal = <<r.school, pkey[r.school] + 1>>]}
  /\ UNCHANGED <<root, reset, gen, mem, jreqs, jans, pver, escrows, leaked, bounds>>

\* A computer's content keys leak; the adversary puts unsigned, newest-numbered settings in the store.
LeakKeys(c) ==
  /\ Leak /\ leaked = {} /\ keys[c] # {}
  /\ leaked' = keys[c]
  /\ seen' = seen \cup {[school |-> k[1], ver |-> MaxVer, seal |-> k, signed |-> FALSE] : k \in keys[c]}
  /\ UNCHANGED <<root, reset, gen, mem, jreqs, jans, pver, pkey, records, escrows, bounds>>

Next ==
  \/ \E c \in Computers :
       \/ SignInGuest(c) \/ JoinReceive(c) \/ JoinCommit(c) \/ SessionOpen(c) \/ JoinTimeout(c) \/ SignOut(c)
       \/ SignInNoFacts(c) \/ NewPerson(c) \/ NewCancel(c) \/ RemoveSecond(c) \/ LoginStep(c)
       \/ Enrol(c) \/ EscrowHandle(c) \/ EscrowAck(c) \/ EscrowLost(c) \/ Bind(c)
       \/ RecoveryStart(c) \/ Reenrol(c) \/ WipeOld(c)
       \/ Erase(c) \/ Restart(c) \/ Crash(c) \/ ScreenCrash(c) \/ ScreenStart(c) \/ LeakKeys(c)
  \/ \E c \in Computers, p \in People : SignInHeld(c, p) \/ SignInJoin(c, p) \/ AdmitNoFacts(c, p)
  \/ \E c \in Computers, s \in Schools : Select(c, s) \/ RemoveFirst(c, s) \/ EscrowSend(c, s)
  \/ \E c \in Computers, s \in Schools, e \in Env : Fetch(c, s, e)
  \/ \E q \in jreqs : PlatformJoin(q)
  \/ \E s \in Schools : Publish(s)
  \/ \E r \in records : Remove(r)

Fair ==
  /\ \A c \in Computers :
       /\ WF_vars(JoinReceive(c)) /\ WF_vars(JoinCommit(c)) /\ WF_vars(SessionOpen(c)) /\ WF_vars(SignOut(c))
       /\ WF_vars(Restart(c)) /\ WF_vars(RemoveSecond(c)) /\ WF_vars(LoginStep(c))
       /\ WF_vars(ScreenStart(c)) /\ WF_vars(SignInNoFacts(c))
       /\ WF_vars(Enrol(c)) /\ WF_vars(EscrowHandle(c)) /\ WF_vars(EscrowAck(c)) /\ WF_vars(Bind(c))
       /\ WF_vars(Reenrol(c)) /\ WF_vars(WipeOld(c))
       /\ \A s \in Schools : SF_vars(EscrowSend(c, s))
       /\ SF_vars(NewPerson(c))
       /\ \A p \in Members : SF_vars(SignInHeld(c, p)) /\ SF_vars(SignInJoin(c, p))
  /\ WF_vars(\E q \in jreqs : PlatformJoin(q))

Spec == Init /\ [][Next]_vars /\ Fair

(***************************************************************************)
(* Properties                                                              *)
(***************************************************************************)
\* (1) design 8.5: a school member's session opens only with that school's accepted settings, signed by the platform.
MemberHasSchoolSettings ==
  \A c \in Computers : session[c] \in Members =>
    LET s == Org(session[c]) IN pkg[c][s] # {} /\ Get(pkg[c][s]).signed /\ Get(pkg[c][s]).school = s

\* (2) design 6.3.4, 6.2: a member's session is in the selected school (its settings are the ones that apply).
SessionInSelected == \A c \in Computers : session[c] \in Members => sel[c] = Org(session[c])

\* (3) design 6.2, 6.7: a joined computer has one of its schools selected; a free one none.
SelectedIsJoined == \A c \in Computers : IF held[c] = {} THEN sel[c] = None ELSE sel[c] \in held[c]

\* (4) design 6.4, 8.9: a package is accepted only for the school whose credential fetched it, signed by the platform.
PackageOfItsSchool ==
  \A c \in Computers, s \in Schools : pkg[c][s] # {} => Get(pkg[c][s]).school = s /\ Get(pkg[c][s]).signed

\* (5) design 8.4: the accepted version of a school never goes down, also across reboots, while the school stays
\* joined and the computer is not erased.
VersionNeverDecreases ==
  [][\A c \in Computers, s \in Schools :
       (gen'[c] = gen[c] /\ s \in held[c] /\ s \in held'[c]) => VerOf(pkg'[c][s]) >= VerOf(pkg[c][s])]_vars

\* (6) design 6.4: while a computer's credential for a school is removed it holds no content key of that school made
\* at or after its removal, so it cannot open an envelope sealed after it (the reseal and every later version).
RemovedLearnsNoNewKey ==
  \A c \in Computers, s \in Schools, r \in records :
    (r.cred = Cred(c, s) /\ r.removed) => \A k \in KeysOf(c, s) : k[2] <= r.rkey

\* (7) design 6.5: pcrlock is bound only after the platform stored a recovery key of this root.
EscrowBeforePcrlock == \A c \in Computers : pcr[c] => \E k \in 1..(MaxRot + 1) : <<c, gen[c], k>> \in escrows

\* (7b) design 6.5, protocol 4.5: once pcrlock is bound, a key in the root's slots is always one the platform holds:
\* the new key after a recovery start is escrowed before the old slot is wiped, and no removal of the computer from a
\* school, on the platform or on the computer, undoes the escrow.
KeyAlwaysEscrowed == \A c \in Computers : pcr[c] => \E k \in slots[c] : <<c, gen[c], k>> \in escrows

\* (8) design 6.6, plan review focus 5: an erase wins: the boot after it leaves no school, key, version, pcrlock,
\* escrow mark, credential or expected org, whatever step of a join it interrupted.
EraseWins ==
  [][\A c \in Computers : gen'[c] # gen[c] =>
       /\ held'[c] = {} /\ sel'[c] = None /\ keys'[c] = {} /\ eorg'[c] = None /\ ~pcr'[c] /\ slots'[c] = {}
       /\ \A s \in Schools : pkg'[c][s] = {} /\ mver'[c][s] = 0 /\ cred'[c][s] # cred[c][s]]_vars

\* (9) design 6.2, 6.7, 8.9, protocol 3.1: joining, removing or renewing one school never changes another's: while a
\* school stays joined (and no erase), its credential is the same, its keys only grow and its package stays; and at
\* most one school leaves the computer in a step.
SchoolKeepsItsOwn ==
  [][\A c \in Computers : gen'[c] = gen[c] =>
       /\ Cardinality(held[c] \ held'[c]) <= 1
       /\ \A t \in held[c] \cap held'[c] :
            /\ cred'[c][t] = cred[c][t] /\ KeysOf(c, t) \subseteq KeysIn(keys'[c], t) /\ pkg'[c][t] # {}]_vars

\* (10) protocol 7.3, design 7.5: removing a computer from one school leaves its records in the other schools.
NewlyRemoved == {x \in records : ~x.removed /\ \E y \in records' : y.cred = x.cred /\ y.removed}
RemovalStaysInSchool == [][Cardinality({x.school : x \in NewlyRemoved}) <= 1]_vars

\* (11) plan Task 10, join.rs: the broker never treats a joined computer as free outside a new person's card, also
\* after a crash and before the agent's first login step (O4). Left out: the moment a fresh screen's clear is under
\* way and the marker of the screen before it is still there (Stale).
Stale(c) == ~ready[c] /\ newp[c]
ExpectedOrgNeverFree ==
  \A c \in Computers : (Screen(c) /\ held[c] # {} /\ ~card[c] /\ ~Stale(c)) => BrokerOrg(c) # None

\* (12) plan Task 10: once the agent's login step ran since the boot, the broker's expected org at the screen is the
\* selected school for a known person and none for a new one (none on a free computer).
ExpectedOrgNamesSelected ==
  \A c \in Computers : (Screen(c) /\ swept[c] /\ ~Stale(c)) => BrokerOrg(c) = IF card[c] THEN None ELSE sel[c]

\* (12b) design 6.10, 6.7: a sign-in screen without a new person's card leaves no marker, also after the screen before
\* it crashed with one open: the agent refuses to select or remove a school only while a card is really open.
MarkOnlyWithCard ==
  \A c \in Computers : (Screen(c) /\ ready[c] /\ ~card[c]) => ~newp[c]

\* (12c) a person's record names their own school: a sign-in without facts never moves it to another one.
RecordIsOwnSchool == \A c \in Computers, p \in Members : own[c][p] \in {None, Org(p)}

\* (12d) a sign-in without facts selects no school and joins none, also when it is refused.
NoFactsKeepsSelection ==
  [][\A c \in Computers : (adm[c] # None /\ adm'[c] = None /\ gen'[c] = gen[c]) =>
       sel'[c] = sel[c] /\ held'[c] = held[c] /\ eorg'[c] \in {eorg[c], sel[c]}]_vars

\* (12e) design 6.7: while somebody is signed in, a locked session and the guest's included, no school leaves the
\* computer (a remote reset deletes its people's home folders) and the selected one stays.
SignedInKeepsSchools ==
  [][\A c \in Computers : (session[c] # None /\ gen'[c] = gen[c]) =>
       held[c] \subseteq held'[c] /\ sel'[c] = sel[c]]_vars

\* (13) design 6.3, 4 (2026-12-18): a member who keeps signing in eventually gets a session on any computer, free or
\* joined to other schools, once their school has published.
MemberCanJoin ==
  \A c \in Computers, p \in Members : (pver[Org(p)] > 0) ~> (session[c] = p)

\* (14) design 6.5: after a start that used the recovery key, the old key is eventually replaced, while a joined
\* school's record still works.
RecoveryKeyReplaced ==
  \A c \in Computers : used[c] ~> (~used[c] \/ \A s \in held[c] : LiveRecord(c, s) = {})

\* (15) design 6.5: a joined computer with a school whose record is not removed eventually escrows and binds pcrlock.
EscrowsThenBinds ==
  \A c \in Computers :
    (\E s \in held[c] : LiveRecord(c, s) # {}) ~> (pcr[c] \/ \A s \in held[c] : LiveRecord(c, s) = {})

\* States the properties depend on.
NoFactsSession == \E c \in Computers, p \in Members : adm[c] = p /\ Screen(c) /\ NoFactsOpens(c, p)
NoFactsSchoolRemoved == \E c \in Computers, p \in Members : adm[c] = p /\ Screen(c) /\ held[c] # {}
/\ own[c][p] = None /\ drops > 0
NoFactsOtherSelected == \E c \in Computers, p \in Members : adm[c] = p /\ Screen(c) /\ own[c][p] \in held[c] \ {sel[c]}
MenuOverSession ==
  \E c \in Computers : session[c] # None /\ Menu(c) /\ ~newp[c] /\ held[c] = Schools /\ drops < MaxDrop
MemberSession == \E c \in Computers : session[c] \in Members
TwoSchoolsJoined == \E c \in Computers : held[c] = Schools /\ session[c] \in Members
MarkOutlivesScreen == \E c \in Computers : Screen(c) /\ newp[c] /\ ~card[c]
NewPersonJoins == \E c \in Computers : newp[c] /\ held[c] # {} /\ jpc[c] = "half"
NoSettingsRefused == \E c \in Computers : \E a \in jans[c] : a.code = "no_settings"
EraseMidJoin == \E c \in Computers : reset[c] /\ jpc[c] = "sent"
LowerVersionOffered ==
  \E c \in Computers, s \in Schools, e \in seen : e.signed /\ e.school = s /\ s \in held[c] /\ e.ver < VerOf(pkg[c][s])
ForeignEnvelopeOffered ==
  \E c \in Computers, s \in Schools, e \in seen : s \in held[c] /\ e.school # s /\ e.seal \in keys[c] /\ e.signed
CrashMidCommit == \E c \in Computers : ~swept[c] /\ eorg[c] # None /\ held[c] = {}
CrashMidSecondJoin == \E c \in Computers : ~swept[c] /\ Screen(c) /\ eorg[c] # sel[c] /\ held[c] # {}
DroppedOneOfTwo == \E c \in Computers : drops = 1 /\ held[c] # {} /\ rpc[c] = None /\ \E s \in Schools : cred[c][s] = 1
EscrowedThenFirstRemoved ==
  \E c \in Computers : pcr[c] /\ \E r \in records : r.cred[1] = c /\ r.removed /\ r.school = "A"
RecoveryRotating == \E c \in Computers : used[c] /\ Cardinality(slots[c]) = 2 /\ pcr[c]
PcrlockBound == \E c \in Computers : pcr[c]
RemovedRetriesJoin == \E c \in Computers : jpc[c] = "sent" /\
                        \E r \in records : r.cred = Cred(c, Org(jp[c])) /\ r.removed
CredentialRenewed == \E c \in Computers, s \in Schools : cred[c][s] > gen[c] /\ drops = 0
ForgedOffered == \E c \in Computers, e \in seen : ~e.signed /\ e.seal \in keys[c]
RotatedKeyFetched == \E c \in Computers, s \in Schools : <<s, 2>> \in keys[c] /\ VerOf(pkg[c][s]) >= 1 /\ cred[c][s] = 0
=============================================================================
