------------------------------ MODULE Licence ------------------------------
(***************************************************************************)
(* What the agent keeps of the schools' answers about their licence, and   *)
(* the one flag it derives from them: from_bundle of the login policy, on  *)
(* which the cleanup of old homes runs (homes.rs, check_policy).           *)
(*                                                                         *)
(* Transcribes core/agent/src/licence.rs (take_answer: AnsLock, AnsFile;   *)
(* stops_cleanup: AnyEnded and `joined`), system/login.rs (refresh_policy: *)
(* AnsRead, AnsWrite; the login step, sync_school: LogStart, LogLock,      *)
(* LogNoLock), run.rs (Agent::start: Start, StartNoLock; take_schools,     *)
(* woken: `due`), school.rs (commit_join: Join) and school_cmd.rs (remove: *)
(* RemoveSchool). Source read at d9f5a20 plus the change that made a       *)
(* failed removal wake the agent too.                                      *)
(*                                                                         *)
(* The rule: from_bundle is true exactly when the computer has a school    *)
(* and no joined school's last answer is `ended`. In doubt it is false.    *)
(*                                                                         *)
(* The answers are kept by device id, in one file, replaced whole. An id   *)
(* is made for one join: a school removed and joined again starts clean.   *)
(* The file and the policy are written under the school lock. Two writes   *)
(* are not: a login step (LogNoLock) or a start (StartNoLock) that waited  *)
(* in vain for the lock writes the policy with from_bundle false, and the  *)
(* policy a refresh is about to write back may be older than that. The     *)
(* step runs again (`due`), at the next wake or start.                     *)
(*                                                                         *)
(* Assumptions:                                                            *)
(*  A1 what was fsynced survives a power cut; a file is the old or the new *)
(*     one.                                                                *)
(*  A2 an answer dropped because the lock was not free, or lost on the     *)
(*     way, is no answer: the next report brings another. `last` is the    *)
(*     last answer the agent took up.                                      *)
(*  A3 a failed write of the policy is only logged (`missed`): the policy  *)
(*     may stay as it was until the next answer or login step writes it.   *)
(*  A4 after a failed write of the answers (`unsaved`), that answer's own  *)
(*     refresh still goes by it; whoever writes the policy next goes by    *)
(*     the old file (`lost`), until that school answers again.             *)
(*  A5 the file missing altogether is not told from no answer yet; the     *)
(*     agent never removes it.                                             *)
(*  A6 check_policy may read the policy right before it changes: one home  *)
(*     move under way is not stopped (HomeCleanup.tla, A9).                *)
(*  A7 a list of schools that cannot be read is not modelled: the start,   *)
(*     the login step, also the free computer's, and an answer then only   *)
(*     turn from_bundle off (tests in run.rs, system/login.rs and          *)
(*     licence/tests.rs).                                                  *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS Schools, MaxIds, MaxAnswers, MaxGen, MaxCuts, MaxCorrupt, MaxFails, MaxNoLock

None == "none"
Ids == 1..MaxIds

VARIABLES
  next,    \* the next device id
  sch,     \* the school each id was made for
  joined,  \* on disk: the ids of the joined schools
  file,    \* on disk: the ids whose last answer is `ended`
  corrupt, \* on disk: the file cannot be read
  pol,     \* on disk: the policy (fb: from_bundle; layer: user_layer; gen: the settings its other fields come from)
  gen,     \* the settings in force
  running, \* the agent is past its start: the jobs may read the policy
  due,     \* a login step is asked for
  lock,    \* who holds the school lock
  apc, ans, lic, any, buf, \* the answer under way: step, id, answer, any school ended, the policy it read
  lpc, lfree, lgen,        \* the login step under way: step, whether it is the free computer's, its settings
  last,    \* each id's last answer (ghost)
  doubt,   \* ids put down as ended after a damaged file, until they answer (ghost)
  missed, unsaved, \* A3, A4 (ghosts)
  answers, cuts, corrupts, fails, nolocks

files  == <<joined, file, corrupt, pol>>
answer == <<apc, ans, lic, any, buf>>
login  == <<lpc, lfree, lgen>>
ghosts == <<last, doubt, missed, unsaved>>
spent  == <<answers, cuts, corrupts, fails, nolocks>>
vars   == <<next, sch, files, gen, running, due, lock, answer, login, ghosts, spent>>

Free == [fb |-> FALSE, layer |-> FALSE, gen |-> 0]
Key(d) == d
Keys(s) == {Key(d) : d \in s}
AnyEnded == corrupt \/ file \cap Keys(joined) # {}

Init ==
  /\ next = 1 /\ sch = [d \in Ids |-> None]
  /\ joined = {} /\ file = {} /\ corrupt = FALSE /\ pol = Free
  /\ gen = 1 /\ running = TRUE /\ due = FALSE /\ lock = "free"
  /\ apc = "idle" /\ ans = 0 /\ lic = None /\ any = FALSE /\ buf = Free
  /\ lpc = "idle" /\ lfree = FALSE /\ lgen = 0
  /\ last = [d \in Ids |-> None] /\ doubt = {} /\ missed = FALSE /\ unsaved = [d \in Ids |-> "no"]
  /\ answers = 0 /\ cuts = 0 /\ corrupts = 0 /\ fails = 0 /\ nolocks = 0

(* ------------------------------------------------- the schools (locked) *)

Join(s) ==
  /\ lock = "free" /\ next \in Ids /\ \A d \in joined : sch[d] # s
  /\ sch' = [sch EXCEPT ![next] = s] /\ joined' = joined \cup {next} /\ next' = next + 1
  /\ due' = TRUE
  /\ UNCHANGED <<file, corrupt, pol, gen, running, lock, answer, login, ghosts, spent>>

\* With the last school the removal itself stops the cleanup, under the same lock. That write may fail, or a power cut
\* may come between the list and the policy.
RemoveSchool(d) ==
  /\ lock = "free" /\ d \in joined
  /\ joined' = joined \ {d}
  /\ due' = TRUE
  /\ \/ /\ pol' = [pol EXCEPT !.fb = pol.fb /\ joined' # {}]
        /\ UNCHANGED <<running, answer, login, missed, cuts, fails>>
     \/ /\ joined' = {} /\ fails < MaxFails /\ fails' = fails + 1
        /\ missed' = TRUE
        /\ UNCHANGED <<pol, running, answer, login, cuts>>
     \/ /\ joined' = {} /\ cuts < MaxCuts /\ cuts' = cuts + 1
        /\ running' = FALSE /\ apc' = "idle" /\ lpc' = "idle"
        /\ UNCHANGED <<pol, ans, lic, any, buf, lfree, lgen, missed, fails>>
  /\ UNCHANGED <<next, sch, file, corrupt, gen, lock, last, doubt, unsaved, answers, corrupts, nolocks>>

NewSettings ==
  /\ gen < MaxGen /\ joined # {}
  /\ gen' = gen + 1 /\ due' = TRUE
  /\ UNCHANGED <<next, sch, files, running, lock, answer, login, ghosts, spent>>

(* -------------------------------------------- an answer: 200, ok or ended *)

\* An answer to a credential that is no longer joined is dropped under the lock.
AnsLock(d, l) ==
  /\ running /\ apc = "idle" /\ lock = "free" /\ answers < MaxAnswers
  /\ d \in joined
  /\ answers' = answers + 1
  /\ lock' = "answer" /\ apc' = "file" /\ ans' = d /\ lic' = l
  /\ UNCHANGED <<next, sch, files, gen, running, due, any, buf, login, ghosts, cuts, corrupts, fails, nolocks>>

\* After a damaged file every other joined school is written down as ended.
Base == IF corrupt THEN Keys(joined) ELSE file \cap Keys(joined)
Now == IF lic = "ended" THEN Base \cup {Key(ans)} ELSE Base \ {Key(ans)}

\* Whoever goes by the file does not know the answers that could not be written.
Lost == [d \in Ids |-> IF unsaved[d] = "yes" THEN "lost" ELSE unsaved[d]]

AnsFile ==
  /\ apc = "file"
  /\ last' = [last EXCEPT ![ans] = lic]
  /\ any' = (Now # {})
  /\ \/ /\ file' = Now /\ corrupt' = FALSE
        /\ doubt' = (IF corrupt THEN joined ELSE doubt) \ {ans}
        /\ unsaved' = [Lost EXCEPT ![ans] = "no"]
        /\ UNCHANGED fails
     \/ /\ fails < MaxFails /\ fails' = fails + 1
        /\ unsaved' = [Lost EXCEPT ![ans] = "yes"]
        /\ UNCHANGED <<file, corrupt, doubt>>
  /\ apc' = "read"
  /\ UNCHANGED <<next, sch, joined, pol, gen, running, due, lock, ans, lic, buf, login, missed, answers, cuts, corrupts, nolocks>>

AnsRead ==
  /\ apc = "read"
  /\ buf' = pol
  /\ apc' = "write"
  /\ UNCHANGED <<next, sch, files, gen, running, due, lock, ans, lic, any, login, ghosts, spent>>

AnsWrite ==
  /\ apc = "write"
  /\ \/ /\ pol' = [buf EXCEPT !.fb = buf.layer /\ ~any]
        /\ missed' = FALSE
        /\ UNCHANGED fails
     \/ /\ fails < MaxFails /\ fails' = fails + 1
        /\ missed' = TRUE
        /\ UNCHANGED pol
  /\ apc' = "idle" /\ lock' = "free"
  /\ UNCHANGED <<next, sch, joined, file, corrupt, gen, running, due, ans, lic, any, buf, login, last, doubt, unsaved, answers, cuts, corrupts, nolocks>>

(* --------------------------------------------------------- the login step *)

LogStart ==
  /\ running /\ due /\ lpc = "idle"
  /\ due' = FALSE
  /\ lpc' = "lock" /\ lfree' = (joined = {}) /\ lgen' = gen
  /\ UNCHANGED <<next, sch, files, gen, running, lock, answer, ghosts, spent>>

\* Under the lock the schools are read again. The free computer's step leaves the policy when a school has joined;
\* a school's step that finds no school left writes from_bundle false.
LogLock ==
  /\ lpc = "lock" /\ lock = "free"
  /\ IF lfree
     THEN /\ pol' = IF joined = {} THEN Free ELSE pol
          /\ missed' = IF joined = {} THEN FALSE ELSE missed
          /\ UNCHANGED unsaved
     ELSE /\ pol' = [fb |-> joined # {} /\ ~AnyEnded, layer |-> TRUE, gen |-> lgen]
          /\ missed' = FALSE
          /\ unsaved' = Lost
  /\ lpc' = "idle"
  /\ UNCHANGED <<next, sch, joined, file, corrupt, gen, running, due, lock, answer, lfree, lgen, last, doubt, spent>>

\* The lock was not free in time. The step reports a problem and runs again; the free computer's writes nothing. Whoever
\* held it may be an answer under way here, or somebody who then changes nothing (a join that fails): `lock` is not asked.
LogNoLock ==
  /\ lpc = "lock" /\ nolocks < MaxNoLock
  /\ nolocks' = nolocks + 1
  /\ pol' = IF lfree THEN pol ELSE [fb |-> FALSE, layer |-> TRUE, gen |-> lgen]
  /\ due' = TRUE
  /\ lpc' = "idle"
  /\ UNCHANGED <<next, sch, joined, file, corrupt, gen, running, lock, answer, lfree, lgen, ghosts, answers, cuts, corrupts, fails>>

(* ------------------------------------------------------------- the world *)

PowerCut ==
  /\ cuts < MaxCuts /\ cuts' = cuts + 1
  /\ running' = FALSE /\ lock' = "free" /\ apc' = "idle" /\ lpc' = "idle"
  /\ UNCHANGED <<next, sch, files, gen, due, ans, lic, any, buf, lfree, lgen, ghosts, answers, corrupts, fails, nolocks>>

\* Before the jobs start: the policy again from the answers on disk. A login step is asked for at every start.
Start ==
  /\ ~running /\ lock = "free"
  /\ pol' = [pol EXCEPT !.fb = pol.layer /\ joined # {} /\ ~AnyEnded]
  /\ running' = TRUE /\ due' = TRUE /\ missed' = FALSE /\ unsaved' = Lost
  /\ UNCHANGED <<next, sch, joined, file, corrupt, gen, lock, answer, login, last, doubt, spent>>

StartNoLock ==
  /\ ~running /\ nolocks < MaxNoLock
  /\ nolocks' = nolocks + 1
  /\ pol' = [pol EXCEPT !.fb = FALSE]
  /\ running' = TRUE /\ due' = TRUE /\ missed' = FALSE
  /\ UNCHANGED <<next, sch, joined, file, corrupt, gen, lock, answer, login, last, doubt, unsaved, answers, cuts, corrupts, fails>>

Damage ==
  /\ corrupts < MaxCorrupt /\ ~corrupt /\ file # {} /\ apc = "idle"
  /\ corrupts' = corrupts + 1 /\ corrupt' = TRUE /\ file' = {}
  /\ doubt' = joined
  /\ UNCHANGED <<next, sch, joined, pol, gen, running, due, lock, answer, login, last, missed, unsaved, answers, cuts, fails, nolocks>>

\* Nothing is asked for: the agent waits. Keeps the end of a bounded run from looking like a deadlock.
Rest ==
  /\ running /\ apc = "idle" /\ lpc = "idle" /\ ~due
  /\ UNCHANGED vars

Licences == {"ok", "ended"}
Next ==
  \/ \E s \in Schools : Join(s)
  \/ \E d \in Ids : RemoveSchool(d)
  \/ NewSettings
  \/ \E d \in Ids, l \in Licences : AnsLock(d, l)
  \/ AnsFile
  \/ AnsRead
  \/ AnsWrite
  \/ LogStart
  \/ LogLock
  \/ LogNoLock
  \/ PowerCut
  \/ Start
  \/ StartNoLock
  \/ Damage
  \/ Rest

Spec == Init /\ [][Next]_vars

(* ---------------------------------------------------------- properties *)

TypeOK ==
  /\ next \in 1..(MaxIds + 1) /\ joined \subseteq Ids
  /\ \A d, e \in joined : sch[d] = sch[e] => d = e
  /\ pol \in [fb : BOOLEAN, layer : BOOLEAN, gen : 0..MaxGen]
  /\ lock \in {"free", "answer"} /\ (lock = "free") = (apc = "idle")
  /\ apc \in {"idle", "file", "read", "write"} /\ lpc \in {"idle", "lock"}
  /\ unsaved \in [Ids -> {"no", "yes", "lost"}]

Quiet == running /\ apc = "idle"
Settled == Quiet /\ lpc = "idle" /\ ~due /\ ~missed

\* Between two answers the cleanup never runs while a joined school's last answer is `ended`.
EndedStops == Quiet /\ ~missed /\ (\E d \in joined : last[d] = "ended" /\ unsaved[d] # "lost") => ~pol.fb

\* It runs again once no joined school is ended: after `ok`, after the ended school was removed, after a new join.
RunsAgain ==
  Settled /\ ~corrupt /\ joined # {} /\ (\A d \in joined : last[d] # "ended" /\ d \notin doubt /\ unsaved[d] = "no") => pol.fb

\* The cleanup never runs by a policy without a user layer, not for a moment either.
LayerFirst == pol.fb => pol.layer

\* No answer changes what a computer without a school allows.
FreeStaysFree == Settled /\ joined = {} => pol = Free

\* A computer without a school does not clean, from the removal of the last one on.
NoSchoolStops == running /\ joined = {} /\ ~missed => ~pol.fb

\* Nothing turns the cleanup on for a computer without a school, also when the removal could not turn it off.
OnOnlyWithASchool == [][~pol.fb /\ pol'.fb => joined # {}]_vars

\* The other fields are the newest settings', whoever wrote last.
SettingsStay == Settled /\ joined # {} => pol.layer /\ pol.gen = gen

(* ------------------------------------------------- states that must be met *)

TwoOneEnded == Quiet /\ Cardinality(joined) = 2 /\ Cardinality(file) = 1 /\ ~pol.fb /\ ~due
Rejoined == Settled /\ \E d \in joined, e \in Ids \ joined : sch[d] = sch[e] /\ last[e] = "ended" /\ pol.fb
OldPolicyWrittenBack == apc = "write" /\ buf.gen < pol.gen
CutBeforePolicy == ~running /\ pol.fb /\ \E d \in joined : last[d] = "ended"
AnsweredAfterDamage == Quiet /\ corrupts = 1 /\ ~corrupt /\ doubt \cap joined # {}
FullDisk == Quiet /\ (\E d \in joined : unsaved[d] = "yes") /\ ~pol.fb /\ ~missed /\ AnyEnded = FALSE /\ joined # {} /\ ~due /\ lpc = "idle"
=============================================================================
