----------------------------- MODULE SamePerson -----------------------------
(***************************************************************************)
(* Whose files a session finds under one login name, when the school gives *)
(* the address to another account: only its own person's, whatever the     *)
(* order of the sign-ins, the cancels, the removal of old homes and the    *)
(* removals of the school: on the computer (the files stay) and from the   *)
(* platform (a remote reset: they go).                                     *)
(* SignInHandOff.tla has the hand-off files of the same steps; the owner   *)
(* of a name would multiply its states, so it has a model of its own.      *)
(*                                                                         *)
(* Transcribes (one login name; People are the subs):                      *)
(*  - image/patches/authd-oidc/0013-same-person.patch:                     *)
(*    arbellaSamePerson in getUserInfo (Verify) and in finishAuthWith      *)
(*    (Check), arbellaRecordPerson (Unlink, Record);                       *)
(*  - 0011: finishAuthWith's lock and its look at the cancel (Lock);       *)
(*  - authd 0.6.1: a known name keeps its user id and home; the session    *)
(*    makes the home when there is none (Open);                            *)
(*  - core/agent/src/homes/trash.rs to_trash: a home goes by one rename    *)
(*    (Sweep); homes.rs check_policy and system/login.rs stop_cleanup: no  *)
(*    sweep while the computer has no school;                              *)
(*  - removal.rs remove_locally with Homes::Keep (RemoveLocally, from      *)
(*    school_cmd.rs remove) and Homes::Delete (RemoteReset, from inbox.rs  *)
(*    remove_school), school.rs remove: who is on the school's list. A     *)
(*    remote reset does not know whom an earlier removal on the computer   *)
(*    left (MissedByTheReset).                                             *)
(* Source read at: the commit that last changed this file.                 *)
(*                                                                         *)
(* Assumed, not measured:                                                  *)
(*  - A1 a sign-in begins only when the one before was cancelled, refused  *)
(*    or opened. (A lock screen signs in beside an open session; the home  *)
(*    is there then.)                                                      *)
(*  - A2 a link's removal and its creation are one step each; a crash or a *)
(*    failure can fall between them.                                       *)
(*  - A3 a home is made by a session only.                                 *)
(*  - A4 a session opens only with its school on the computer: when it was *)
(*    removed meanwhile, the sign-in joins it again (join.rs).             *)
(* Left out: a home that cannot be looked up (refused, as one that is      *)
(* there), files outside the home, a person who signs in to another school *)
(* under the same login name later, the remote reset of a computer's only  *)
(* school (it erases the computer).                                        *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
  People,     \* the accounts that have the address, one after the other
  No,         \* nobody
  Max,        \* sign-ins
  MaxDrop     \* removals of the school, of each kind

Ids == 1..Max

VARIABLES
  si,         \* si[i]: the sign-in i: its step, person, cancelled
  lock,       \* the sign-in that holds the grant lock, or 0
  rec,        \* the person recorded for the name, or No
  home,       \* whose files are in the name's home, or No for no home
  met,        \* met[i]: whose files the session of sign-in i found
  school,     \* the school is on the computer
  other,      \* another school is on it too (it stays)
  listed,     \* the name is on the school's list
  drops,      \* removals on the computer so far
  resets      \* remote resets so far

schools == <<school, other, listed, drops, resets>>
vars == <<si, lock, rec, home, met, schools>>

Steps == {"new", "page", "verified", "locked", "checked", "unlinked", "recorded", "granted", "stopped", "refused", "failed",
          "open"}
Whose == People \cup {No}

TypeOK ==
  /\ si \in [Ids -> [pc : Steps, who : People, off : BOOLEAN]]
  /\ lock \in 0..Max /\ rec \in Whose /\ home \in Whose /\ met \in [Ids -> Whose]
  /\ school \in BOOLEAN /\ other \in BOOLEAN /\ listed \in BOOLEAN
  /\ drops \in 0..MaxDrop /\ resets \in 0..MaxDrop

(* A home may be there without a record. Left out: a record of another person beside a home, which an older version could *)
(* leave; the person whose home it is is refused then (image/docs/idp.md).                                               *)
Init ==
  /\ si \in [Ids -> {[pc |-> "new", who |-> CHOOSE p \in People : TRUE, off |-> FALSE]}]
  /\ lock = 0 /\ home \in Whose /\ rec \in {No, home} /\ met = [i \in Ids |-> No]
  /\ school = TRUE /\ other \in BOOLEAN /\ listed = (home # No) /\ drops = 0 /\ resets = 0

Over(i) == si[i].off \/ si[i].pc \in {"refused", "failed", "open"}
To(i, pc) == si' = [si EXCEPT ![i].pc = pc]

(* arbellaSamePerson *)
Same(p) == rec = p \/ home = No

(* The school's page names the person. *)
Begin(i, p) ==
  /\ si[i].pc = "new" /\ \A k \in Ids : k < i => Over(k)
  /\ si' = [si EXCEPT ![i] = [pc |-> "page", who |-> p, off |-> FALSE]]
  /\ UNCHANGED <<lock, rec, home, met, schools>>

Verify(i) ==
  /\ si[i].pc = "page"
  /\ To(i, IF Same(si[i].who) THEN "verified" ELSE "refused")
  /\ UNCHANGED <<lock, rec, home, met, schools>>

Lock(i) ==
  /\ si[i].pc = "verified" /\ lock = 0
  /\ IF si[i].off THEN To(i, "stopped") /\ UNCHANGED lock
     ELSE To(i, "locked") /\ lock' = i
  /\ UNCHANGED <<rec, home, met, schools>>

Check(i) ==
  /\ si[i].pc = "locked"
  /\ IF Same(si[i].who) THEN To(i, "checked") /\ UNCHANGED lock
     ELSE To(i, "refused") /\ lock' = 0
  /\ UNCHANGED <<rec, home, met, schools>>

(* The link to another person's record goes; or it cannot be removed. *)
Unlink(i) ==
  /\ si[i].pc = "checked"
  /\ \/ rec' = (IF rec = si[i].who THEN rec ELSE No) /\ To(i, "unlinked") /\ UNCHANGED lock
     \/ To(i, "failed") /\ lock' = 0 /\ UNCHANGED rec
  /\ UNCHANGED <<home, met, schools>>

(* The link to this person's; or it cannot be made, and the sign-in is refused. *)
Record(i) ==
  /\ si[i].pc = "unlinked"
  /\ \/ rec' = si[i].who /\ To(i, "recorded") /\ UNCHANGED lock
     \/ To(i, "failed") /\ lock' = 0 /\ UNCHANGED rec
  /\ UNCHANGED <<home, met, schools>>

Unlock(i) ==
  /\ si[i].pc = "recorded" /\ lock' = 0 /\ To(i, "granted")
  /\ UNCHANGED <<rec, home, met, schools>>

Cancel(i) ==
  /\ si[i].pc \notin {"new", "stopped", "refused", "failed", "open"} /\ ~si[i].off
  /\ si' = [si EXCEPT ![i].off = TRUE]
  /\ UNCHANGED <<lock, rec, home, met, schools>>

(* authd gives the name its home, or the session makes one. *)
Open(i) ==
  /\ si[i].pc = "granted" /\ ~si[i].off
  /\ met' = [met EXCEPT ![i] = home]
  /\ home' = IF home = No THEN si[i].who ELSE home
  /\ school' = TRUE /\ listed' = TRUE
  /\ To(i, "open") /\ UNCHANGED <<lock, rec, other, drops, resets>>

(* The agent removes the home of somebody who has not signed in for long, at any time. *)
Sweep ==
  /\ school \/ other
  /\ home # No /\ home' = No /\ UNCHANGED <<si, lock, rec, met, schools>>

(* Remove on the sign-in screen: the school goes, the files and the record stay. *)
RemoveLocally ==
  /\ school /\ drops < MaxDrop /\ drops' = drops + 1
  /\ school' = FALSE /\ listed' = FALSE
  /\ UNCHANGED <<si, lock, rec, home, met, other, resets>>

(* Somebody else of the school signs in and joins it again. *)
JoinAgain ==
  /\ ~school /\ school' = TRUE
  /\ UNCHANGED <<si, lock, rec, home, met, other, listed, drops, resets>>

(* A school's remote reset, with another school on the computer: the files of everybody who is on its list now go. *)
RemoteReset ==
  /\ school /\ other /\ resets < MaxDrop /\ resets' = resets + 1
  /\ home' = (IF listed THEN No ELSE home)
  /\ school' = FALSE /\ listed' = FALSE
  /\ UNCHANGED <<si, lock, rec, met, other, drops>>

Next ==
  \/ Sweep \/ RemoveLocally \/ JoinAgain \/ RemoteReset
  \/ \E i \in Ids :
    \/ \E p \in People : Begin(i, p)
    \/ Verify(i) \/ Lock(i) \/ Check(i) \/ Unlink(i) \/ Record(i) \/ Unlock(i) \/ Cancel(i) \/ Open(i)
  \/ (\A k \in Ids : Over(k) /\ si[k].pc \in {"stopped", "refused", "failed", "open", "granted"}) /\ UNCHANGED vars

Spec == Init /\ [][Next]_vars

(* Invariants *)

(* A session finds its own person's files, or none. *)
OwnFilesOnly == \A i \in Ids : met[i] \in {No, si[i].who}

(* While a home is there nobody else is recorded for it: its person can always come back. *)
HomeKeepsItsPerson == home # No => rec \in {No, home}

(* The person whose home and record are there is never refused as somebody else (action property). *)
OwnerIsNotRefused ==
  [][\A i \in Ids : si'[i].pc = "refused" /\ si[i].pc # "refused" => ~(home = si[i].who /\ rec = si[i].who)]_vars

(* A sign-in cancelled before the lock changes no record (action property). *)
CancelledKeepsTheRecord ==
  [][\A i \in Ids : si[i].off /\ si[i].pc \in {"page", "verified"} /\ si'[i] # si[i] =>
       rec' = rec /\ si'[i].pc \in {"verified", "refused", "stopped"}]_vars

(* A refusal changes no record (action property). *)
RefusalKeepsTheRecord ==
  [][\A i \in Ids : si'[i].pc = "refused" /\ si[i].pc # "refused" => rec' = rec]_vars

(* A removal on the computer changes neither the files nor whose they are (action property). *)
RemovalKeepsTheFiles == [][drops' # drops => home' = home /\ rec' = rec]_vars

(* A remote reset leaves no files of the people on the school's list (action property). *)
ResetTakesTheFiles == [][resets' # resets /\ listed => home' = No]_vars

(* While the computer has no school no home is removed (action property). *)
NoSchoolNoSweep == [][home # No /\ home' = No => school \/ other]_vars

(* Reachability *)
RefusedForAnother == \E i \in Ids : si[i].pc = "refused" /\ home # No /\ rec = home /\ home # si[i].who
RefusedWithoutARecord == \E i \in Ids : si[i].pc = "refused" /\ rec = No
TakenOver == \E i, k \in Ids : si[i].pc = "open" /\ si[k].pc = "open" /\ si[i].who # si[k].who
FailedBetween == \E i \in Ids : si[i].pc = "failed" /\ rec = No /\ i > 1
RunsBesideTheNext == \E i, k \in Ids : i < k /\ si[i].off /\ si[i].pc = "verified" /\ si[k].pc = "open"
BackAfterRemoval ==
  \E i, k \in Ids : i < k /\ si[i].pc = "open" /\ drops > 0 /\ ~school /\ si[k].pc = "granted" /\ home = si[k].who /\ si[i].who = si[k].who
OtherAfterRemoval == \E k \in Ids : drops > 0 /\ ~school /\ si[k].pc = "refused" /\ rec = home /\ home \notin {No, si[k].who}
ResetAfterRemoval == drops > 0 /\ resets > 0 /\ school
MissedByTheReset == drops > 0 /\ resets > 0 /\ home # No /\ \A i \in Ids : si[i].pc # "open"
JoinedByAnother == drops > 0 /\ school /\ ~listed /\ home # No
=============================================================================
