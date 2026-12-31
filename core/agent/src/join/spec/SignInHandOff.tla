---------------------------- MODULE SignInHandOff ----------------------------
(***************************************************************************)
(* What one sign-in at the school's page leaves on the disk, against what  *)
(* still runs of an earlier one that was cancelled: a session opens in the *)
(* school its own sign-in was for. Join.tla starts where the hand-off is   *)
(* read and has one school per member; the steps here (the broker's lock,  *)
(* the cancel, one person of two schools) would multiply its states, so    *)
(* they have a model of their own.                                         *)
(*                                                                         *)
(* Transcribes:                                                            *)
(*  - image/patches/authd-oidc/0011-one-grant-at-a-time.patch: finishAuth  *)
(*    With (Lock, Check, Remove, Record, Unlock), arbellaRemoveHandOffs    *)
(*    (Remove), finishCardLogin (Fetch before the lock; the token, the old *)
(*    password and the files in Record);                                   *)
(*  - 0013: the same step refuses another person of the login name before  *)
(*    Remove (as its "refused") or when the name's record cannot be made   *)
(*    after it (NoRecord); whose name it is: SamePerson.tla;               *)
(*  - 0007: arbellaStartProfile (Begin: joined or not), arbellaWriteJoin   *)
(*    (a joined computer writes none); 0009: a new person's card counts as *)
(*    a free computer;                                                     *)
(*  - authd's IsAuthenticated: a cancel answers at once and the last step  *)
(*    runs on behind it (Cancel);                                          *)
(*  - core/agent/src/join.rs join, facts_org, select_held (Open).          *)
(* Source read at: the commit that last changed this file.                 *)
(*                                                                         *)
(* Assumed, not measured:                                                  *)
(*  - A1 a person's next sign-in begins only when the one before was       *)
(*    cancelled, refused or opened: one sign-in screen.                    *)
(*  - A2 a file that is written is written: a hand-off that cannot be      *)
(*    written at all is not modelled. The facts may be missing.            *)
(*  - A3 a rename or an unlink is one step.                                *)
(* Left out: the token's expiry (an expired one of a school the computer   *)
(* holds is used all the same; of another school it refuses), the removal  *)
(* of a school, a restart (it empties /run).                               *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
  Schools,    \* the schools
  People,     \* the people; each may belong to every school
  No,         \* no school, no file
  Max         \* sign-ins

Ids == 1..Max

VARIABLES
  si,         \* si[i]: the sign-in i: its step, person, school, whether the computer had an expected school, cancelled
  lock,       \* the sign-in that holds the grant lock, or 0
  join,       \* join[p]: the join file: [by |-> sign-in, s |-> school]
  facts,      \* facts[p]: the facts file, likewise
  tok,        \* tok[p]: the sign-in whose token is stored, 0 for none
  held,       \* the schools the computer holds
  sel,        \* the selected school, also the broker's expected one
  opened      \* opened[i]: the school the session of sign-in i opened in

vars == <<si, lock, join, facts, tok, held, sel, opened>>

None == [by |-> 0, s |-> No]
File == [by : 0..Max, s : Schools \cup {No}]
Steps == {"new", "page", "fetched", "locked", "clear", "removed", "recorded", "granted", "stopped", "refused", "open"}

TypeOK ==
  /\ si \in [Ids -> [pc : Steps, who : People, s : Schools, joined : BOOLEAN, off : BOOLEAN, got : BOOLEAN]]
  /\ lock \in 0..Max
  /\ join \in [People -> File] /\ facts \in [People -> File] /\ tok \in [People -> 0..Max]
  /\ held \subseteq Schools /\ sel \in Schools \cup {No} /\ opened \in [Ids -> Schools \cup {No}]

Init ==
  /\ si \in [Ids -> {[pc |-> "new", who |-> CHOOSE p \in People : TRUE, s |-> CHOOSE s \in Schools : TRUE,
                      joined |-> FALSE, off |-> FALSE, got |-> FALSE]}]
  /\ lock = 0
  /\ join = [p \in People |-> None] /\ facts = [p \in People |-> None] /\ tok = [p \in People |-> 0]
  /\ held \in SUBSET Schools /\ sel \in (IF held = {} THEN {No} ELSE held)
  /\ opened = [i \in Ids |-> No]

Over(i) == si[i].off \/ si[i].pc \in {"refused", "open"}
To(i, pc) == si' = [si EXCEPT ![i].pc = pc]

(* The page is answered and the token exchanged. joined: the broker expects the selected school; otherwise the computer
   is free, or the card is a new person's. *)
Begin(i, p, s, j) ==
  /\ si[i].pc = "new" /\ \A k \in Ids : k < i => Over(k)
  /\ j => sel # No /\ s = sel
  /\ si' = [si EXCEPT ![i] = [pc |-> "page", who |-> p, s |-> s, joined |-> j, off |-> FALSE, got |-> FALSE]]
  /\ UNCHANGED <<lock, join, facts, tok, held, sel, opened>>

(* The facts from the network, or none. *)
Fetch(i) ==
  /\ si[i].pc = "page"
  /\ \E g \in BOOLEAN : si' = [si EXCEPT ![i].pc = "fetched", ![i].got = g]
  /\ UNCHANGED <<lock, join, facts, tok, held, sel, opened>>

Lock(i) ==
  /\ si[i].pc = "fetched" /\ lock = 0
  /\ lock' = i /\ To(i, "locked")
  /\ UNCHANGED <<join, facts, tok, held, sel, opened>>

Check(i) ==
  /\ si[i].pc = "locked"
  /\ IF si[i].off THEN To(i, "stopped") /\ lock' = 0
     ELSE To(i, "clear") /\ UNCHANGED lock
  /\ UNCHANGED <<join, facts, tok, held, sel, opened>>

(* Removing the person's own earlier files; it may fail, and the sign-in is then refused. *)
Remove(i) ==
  /\ si[i].pc = "clear"
  /\ \/ /\ join' = [join EXCEPT ![si[i].who] = None]
        /\ facts' = [facts EXCEPT ![si[i].who] = None]
        /\ To(i, "removed") /\ UNCHANGED lock
     \/ To(i, "refused") /\ lock' = 0 /\ UNCHANGED <<join, facts>>
  /\ UNCHANGED <<tok, held, sel, opened>>

(* The token (and the old password), then the files. *)
RecordToken(i) ==
  /\ si[i].pc = "removed" /\ tok[si[i].who] # i
  /\ tok' = [tok EXCEPT ![si[i].who] = i]
  /\ UNCHANGED <<si, lock, join, facts, held, sel, opened>>

(* The name's record cannot be made this person's: the earlier files are gone, nothing is written. *)
NoRecord(i) ==
  /\ si[i].pc = "removed" /\ tok[si[i].who] # i
  /\ To(i, "refused") /\ lock' = 0
  /\ UNCHANGED <<join, facts, tok, held, sel, opened>>

RecordFiles(i) ==
  /\ si[i].pc = "removed" /\ tok[si[i].who] = i
  /\ join' = IF si[i].joined THEN join ELSE [join EXCEPT ![si[i].who] = [by |-> i, s |-> si[i].s]]
  /\ facts' = IF si[i].got THEN [facts EXCEPT ![si[i].who] = [by |-> i, s |-> si[i].s]] ELSE facts
  /\ To(i, "recorded")
  /\ UNCHANGED <<lock, tok, held, sel, opened>>

Unlock(i) ==
  /\ si[i].pc = "recorded"
  /\ lock' = 0 /\ To(i, "granted")
  /\ UNCHANGED <<join, facts, tok, held, sel, opened>>

(* Back on the sign-in screen, at any time before the session opens. *)
Cancel(i) ==
  /\ si[i].pc \notin {"new", "stopped", "refused", "open"} /\ ~si[i].off
  /\ si' = [si EXCEPT ![i].off = TRUE]
  /\ UNCHANGED <<lock, join, facts, tok, held, sel, opened>>

(* pam-session: the school of the join file, else of the facts, else the selected one. The join file goes here, the
   facts with the user layer. *)
Open(i) ==
  LET p == si[i].who
      s == IF join[p] # None THEN join[p].s ELSE IF facts[p] # None THEN facts[p].s ELSE sel IN
  /\ si[i].pc = "granted" /\ ~si[i].off /\ s # No
  /\ held' = held \cup {s} /\ sel' = s /\ opened' = [opened EXCEPT ![i] = s]
  /\ join' = [join EXCEPT ![p] = None] /\ facts' = [facts EXCEPT ![p] = None]
  /\ To(i, "open")
  /\ UNCHANGED <<lock, tok>>

Next ==
  \E i \in Ids :
    \/ \E p \in People, s \in Schools, j \in BOOLEAN : Begin(i, p, s, j)
    \/ Fetch(i) \/ Lock(i) \/ Check(i) \/ Remove(i) \/ NoRecord(i) \/ RecordToken(i) \/ RecordFiles(i) \/ Unlock(i)
    \/ Cancel(i) \/ Open(i)
    \/ (\A k \in Ids : Over(k) /\ si[k].pc \in {"stopped", "refused", "open", "granted"}) /\ UNCHANGED vars

Spec == Init /\ [][Next]_vars

(* Invariants *)

(* The reported property: after a sign-in to a school, the computer is not moved to the one of an earlier sign-in. *)
OpensOwnSchool == \A i \in Ids : si[i].pc = "open" => opened[i] = si[i].s

(* A granted sign-in finds nothing of an earlier one, and nothing earlier writes over it afterwards. *)
OnlyOwnRecord ==
  \A i \in Ids : si[i].pc = "granted" /\ ~si[i].off =>
    LET p == si[i].who IN join[p].by \in {0, i} /\ facts[p].by \in {0, i} /\ tok[p] = i

(* A sign-in that was cancelled before the check records nothing (action property). *)
CancelledRecordsNothing ==
  [][\A i \in Ids : si[i].off /\ si[i].pc \in {"page", "fetched", "locked"} =>
       \A p \in People : /\ (join'[p].by = i => join[p].by = i)
                         /\ (facts'[p].by = i => facts[p].by = i)
                         /\ (tok'[p] = i => tok[p] = i)
                         /\ si'[i].pc \notin {"clear", "removed"}]_vars

(* Nobody's files are touched by another person's sign-in (action property). *)
OthersFilesStay ==
  [][\A p \in People : join'[p] # join[p] \/ facts'[p] # facts[p] =>
       \E i \in Ids : si[i].who = p /\ si'[i] # si[i]]_vars

(* Reachability *)
CancelledInTheLock == \E i \in Ids : si[i].off /\ si[i].pc = "removed"
LeftBehind == \E i \in Ids : si[i].off /\ si[i].pc = "granted" /\ join[si[i].who].by = i
StoppedLate == \E i, k \in Ids : i < k /\ si[i].pc = "stopped" /\ si[k].pc = "open"
RunsBesideTheNext == \E i, k \in Ids : i < k /\ si[i].off /\ si[i].pc = "fetched" /\ si[k].pc = "granted"
OtherSchoolAfterCancel ==
  \E i, k \in Ids : i < k /\ si[i].off /\ si[i].who = si[k].who /\ si[k].pc = "open" /\ si[k].joined
                    /\ si[i].s # si[k].s
RefusedStuck == \E i \in Ids : si[i].pc = "refused"
=============================================================================
