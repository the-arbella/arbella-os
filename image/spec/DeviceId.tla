------------------------------ MODULE DeviceId -----------------------------
(***************************************************************************)
(* Whether the broker names the computer (scopes device:<id>) at a sign-in *)
(* or not: its question to logind at the start of an authentication, beside*)
(* sessions that open, close and vanish.                                   *)
(*                                                                         *)
(* Transcribes image/patches/authd-oidc/0012-device-id-at-sign-in.patch    *)
(* (arbellaDeviceScopes, arbellaSignedIn and arbellaAskLogind: Ask, List,  *)
(* Look, Answer), called by the broker's NewSession.                       *)
(* Source read at 72e926f plus the change that added this file.            *)
(*                                                                         *)
(* The rule: the platform may refuse a named computer, so it is named only *)
(* at a new sign-in. An unlock, or any doubt, goes without a name          *)
(* (NamedOnlyWithoutSession). A clean new sign-in names it (NewIsNamed),   *)
(* or no licence would ever count.                                         *)
(*                                                                         *)
(* logind answers in two calls: ListSessions names the sessions and their  *)
(* users at one moment, then the class and the type of each session of     *)
(* this person are read one by one. A session can be gone by then: no name.*)
(*                                                                         *)
(* Assumptions:                                                            *)
(*  A1 ListSessions lists a session from its creation until it is gone,    *)
(*     also while it is closing.                                           *)
(*  A2 the class and the type of a session do not change.                  *)
(*  A3 a session of this person that opens after ListSessions was answered *)
(*     is another sign-in of the same person at the same moment: the       *)
(*     sign-in asked about was a new one when it was asked.                *)
(*  A4 no limit of time is modelled: a question that takes too long ends   *)
(*     in Fail at any step.                                                *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS Sess,     \* session numbers, each used once
          MaxFails  \* errors and timeouts of logind

Kinds == {"person", "greeter", "manager", "background", "tty", "unknown", "other"}
Ignored == {"greeter", "manager", "background", "tty"}

VARIABLES
  kind,   \* each session's class or type; "other": a session of somebody else
  state,  \* new, open, closing, gone
  pc,     \* idle, list, look, named, unnamed
  todo,   \* the sessions of this person still to look at
  had,    \* the person had a session when the question began and has it still (ghost): an unlock
  atlist, \* the person had a session when the list was made (ghost)
  clean,  \* since the question began no session of the person that counts was there, and none went (ghost)
  fails

world == <<kind, state>>
vars  == <<world, pc, todo, had, atlist, clean, fails>>

There(s) == state[s] \in {"open", "closing"}
Counts(s) == There(s) /\ kind[s] # "other" /\ kind[s] \notin Ignored
Mine == {s \in Sess : There(s) /\ kind[s] # "other"}

Init ==
  /\ kind \in [Sess -> Kinds] /\ state \in [Sess -> {"new", "open", "closing"}]
  /\ pc = "idle" /\ todo = {} /\ had = FALSE /\ atlist = FALSE /\ clean = TRUE /\ fails = 0

Open(s) ==
  /\ state[s] = "new"
  /\ state' = [state EXCEPT ![s] = "open"]
  /\ clean' = (clean /\ (kind[s] = "other" \/ kind[s] \in Ignored))
  /\ UNCHANGED <<kind, pc, todo, had, atlist, fails>>

Close(s) ==
  /\ state[s] = "open"
  /\ state' = [state EXCEPT ![s] = "closing"]
  /\ UNCHANGED <<kind, pc, todo, had, atlist, clean, fails>>

Vanish(s) ==
  /\ state[s] = "closing"
  /\ state' = [state EXCEPT ![s] = "gone"]
  /\ had' = (had /\ \E o \in Sess \ {s} : Counts(o))
  /\ clean' = (clean /\ kind[s] = "other")
  /\ UNCHANGED <<kind, pc, todo, atlist, fails>>

Ask ==
  /\ pc = "idle"
  /\ pc' = "list"
  /\ had' = (\E s \in Sess : Counts(s))
  /\ clean' = ~(\E s \in Sess : Counts(s))
  /\ UNCHANGED <<world, todo, atlist, fails>>

List ==
  /\ pc = "list"
  /\ todo' = Mine
  /\ atlist' = (\E s \in Sess : Counts(s))
  /\ pc' = "look"
  /\ UNCHANGED <<world, had, clean, fails>>

Look(s) ==
  /\ pc = "look" /\ s \in todo
  /\ todo' = todo \ {s}
  /\ pc' = IF There(s) /\ kind[s] \in Ignored THEN "look" ELSE "unnamed"
  /\ UNCHANGED <<world, had, atlist, clean, fails>>

Answer ==
  /\ pc = "look" /\ todo = {}
  /\ pc' = "named"
  /\ UNCHANGED <<world, todo, had, atlist, clean, fails>>

\* An error, or no answer in time, at any step.
Fail ==
  /\ pc \in {"list", "look"} /\ fails < MaxFails
  /\ fails' = fails + 1
  /\ pc' = "unnamed"
  /\ UNCHANGED <<world, todo, had, atlist, clean>>

Done ==
  /\ pc \in {"named", "unnamed"}
  /\ UNCHANGED vars

Next ==
  \/ \E s \in Sess : Open(s)
  \/ \E s \in Sess : Close(s)
  \/ \E s \in Sess : Vanish(s)
  \/ Ask
  \/ List
  \/ \E s \in Sess : Look(s)
  \/ Answer
  \/ Fail
  \/ Done

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ pc \in {"idle", "list", "look", "named", "unnamed"} /\ todo \subseteq Sess
  /\ state \in [Sess -> {"new", "open", "closing", "gone"}]

\* An unlock never carries a name, nor does a sign-in beside a session of the same person.
NamedOnlyWithoutSession == pc = "named" => ~had /\ ~atlist

\* A person without a session that counts, and a logind that answers: the computer is named, also beside the greeter.
NewIsNamed == pc = "unnamed" => ~clean \/ fails > 0

NamedAtSignIn == pc = "named" /\ clean
NamedBesideGreeter == pc = "named" /\ \E s \in Sess : kind[s] = "greeter" /\ state[s] = "open"
ClosingCounts == pc = "unnamed" /\ fails = 0 /\ \E s \in Sess : kind[s] = "person" /\ state[s] = "closing"
VanishedMeanwhile == pc = "look" /\ \E s \in todo : state[s] = "gone"
OpenedMeanwhile == pc = "named" /\ \E s \in Sess : Counts(s)
=============================================================================
