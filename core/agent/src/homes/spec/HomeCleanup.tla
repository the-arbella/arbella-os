---------------------------- MODULE HomeCleanup ----------------------------
(***************************************************************************)
(* Which home directories the agent removes when the disk is short of     *)
(* space, and who is safe from it: the sign-in record, the count of days, *)
(* the hourly round, sign-ins beside it, power cuts, the clock.           *)
(*                                                                         *)
(* Transcribes core/agent/src/homes.rs (count_round: RoundLook and         *)
(* RoundSave; cleanup's loop: Check, Remove; drain_and_record: Drain),     *)
(* homes/sign_ins.rs (with_record: Known; begin: SignInStart; finish:      *)
(* SignInOpen) and their calls in system/guest.rs (pam-session, before     *)
(* pam_mkhomedir).                                                         *)
(* Source read at 72e926f plus the change that stops the cleanup while a   *)
(* licence is ended.                                                       *)
(*                                                                         *)
(* The rule (owner, 2026-12-30): the files of a person who signed in in    *)
(* the last 30 days are never removed automatically (NeverEarly).          *)
(*                                                                         *)
(* How the code keeps it. The computer counts days: a round that sees the  *)
(* kernel say the clock is synchronized, on another UTC date than the last *)
(* one counted, adds one. The record holds the count at each person's last *)
(* sign-in. Only a difference above Keep+1 makes a home removable: the day *)
(* of the sign-in can be counted after it. No two clock readings are       *)
(* compared. The record is one file, replaced whole (fsync, rename, fsync),*)
(* read and written under one flock by the agent and by pam-session.       *)
(* pam-session writes the record first (SignInStart). Only when it cannot, *)
(* it leaves its marker in the login queue at once; otherwise the marker   *)
(* comes at the end (SignInOpen), after steps that take a while. The agent *)
(* takes a marker (Drain) only once the record is written.                 *)
(* An image from before this change keeps its own record, last-login.json, *)
(* and not this one. Whoever finds that file under the lock puts everyone  *)
(* at today's count first (Known), then removes it.                        *)
(* Counting stops together with the cleanup where the policy's             *)
(* from_bundle is false (`stopped`), or everyone would be old on the day it*)
(* is back. Two kinds of stop. On a computer without a school (`free`)     *)
(* nobody signs in with a school account. While a joined school's last     *)
(* answer is that its licence ended, sessions stay and sign-ins go on:     *)
(* pam-session records them the same (guest.rs calls begin and finish      *)
(* whatever the policy says), and so does the agent's Drain. No day is     *)
(* counted then, so a stop makes nobody older; a home may come back while  *)
(* stopped (a new sign-in), and none goes (StoppedStandsStill). The rounds *)
(* go on and renew the entries of the people with a session, no more: else *)
(* somebody who signed in before the stop and out during it would lose a   *)
(* day of the promise, the day of the sign-in and the day of the sign-out  *)
(* both being counted after the entry.                                     *)
(*                                                                         *)
(* The world, as measured on 2026-12-30 (Ubuntu 26.04 image, systemd       *)
(* 259, kernel 7.0): the kernel's flag (timedatectl NTPSynchronized) is no *)
(* after a start without network, yes seconds after the network is back,   *)
(* and no at once when the clock is set by hand; the file                  *)
(* /run/systemd/timesync/synchronized stays after that, so it is not used. *)
(*                                                                         *)
(* Assumptions:                                                            *)
(*  A1 a time server's wrong answer is the only way the flag can be yes on *)
(*     a wrong date (LyingSync). Each can add two days to the count, one  *)
(*     on the wrong date and one back on the right one, and NeverEarly     *)
(*     states the promise shorter by that. With none it is exact.          *)
(*     Not measured: a server that gives a wrong time.                     *)
(*  A2 what was fsynced survives a power cut.                              *)
(*  A3 a disk that stops taking the record does so for good (WriteFails):  *)
(*     sign-ins go on, their markers stay in the login queue (/run), and   *)
(*     the rounds remove nobody. A sign-in can also fail to write once     *)
(*     (`misses`: the lock was held too long). Not covered: that, and a    *)
(*     power cut that takes the marker before the agent can write it; no   *)
(*     run has MaxMisses and MaxFaults both above 0.                       *)
(*  A4 while somebody has a session, a round ends at least every half day *)
(*     (`fresh`; the code runs one an hour, and holds it only while an    *)
(*     exam app's own account is signed in).                               *)
(*  A5 pam-session ends within the half day it began in.                   *)
(*  A6 the older image's own cleanup is not modelled: it follows the older *)
(*     rule.                                                               *)
(*  A7 Remove is one step. In the code the marker queue is read last under *)
(*     the lock, right before the rename. pam-session can give up waiting  *)
(*     for that lock (3 s) and put its marker between the two: the rename  *)
(*     then takes the home of somebody signing in, who had been away for   *)
(*     more than 30 days. pam_mkhomedir gives them a new one.              *)
(*  A8 the date is read after the flag, both in one step (CountsToday).    *)
(*     That order is a unit test, not the model's.                         *)
(*  A9 a stop or its end does not come between RoundLook and RoundSave. In *)
(*     the code it can: that one round still goes by the policy it read,   *)
(*     and a day it counts was a real one.                                 *)
(*     The next policy write after check_policy and before the rename is   *)
(*     the same small window as A7's.                                      *)
(*                                                                         *)
(* Time: Half half-days make a day; Keep stands for 30.                    *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS People,    \* the school accounts with a home
          Keep,      \* the days of the promise
          MaxDay,    \* real days explored
          MaxJumps,  \* clock changes the kernel's flag shows
          MaxLies,   \* clock changes it does not show (A1)
          MaxFaults, \* power cuts, lost records, failed writes
          MaxMisses, \* sign-ins that cannot write the record this once
          MaxBacks,  \* sign-ins under an image from before this change
          MaxStops   \* times the cleanup is stopped as a whole, of either kind

Half == 2
None == -99

VARIABLES
  now,      \* real time, in half-days
  off,      \* what the clock shows is this many days beside the truth
  synced,   \* the kernel's flag
  last,     \* the real time of each person's last sign-in (ghost)
  pam,      \* pam-session of each person: no, recorded, marked (the record could not be written)
  on,       \* who has a session
  queue,    \* the markers of pam-session in /run
  days,     \* on disk: the count
  date,     \* on disk: the date counted last
  seen,     \* on disk: the count at each person's last sign-in (None: no entry)
  earlier,  \* on disk: the older image's record is there
  home,     \* who has their files
  low,      \* the disk is short of space
  stopped,  \* the policy's from_bundle is false
  free,     \* stopped because the computer has no school
  long,     \* half-days, up to a day, that somebody had a session while stopped (ghost)
  during,   \* whose last sign-in was while stopped (ghost)
  readonly, \* the record cannot be written
  pc,       \* the round: idle, save, check, remove
  act,      \* the round's list of sessions
  who,      \* the round's candidate
  fresh,    \* a round ended its save in this half day (A4)
  early,    \* somebody's files went too early (ghost)
  jumps, lies, faults, misses, backs, stops

disk  == <<days, date, seen, earlier>>
clock == <<now, off, synced>>
round == <<pc, act, who, fresh>>
ghost == <<last, early, long, during>>
spent == <<jumps, lies, faults, misses, backs, stops>>
world == <<pam, on, queue, home, low, stopped, free, readonly>>
vars  == <<disk, clock, round, ghost, spent, world>>

Date == (now \div Half) + off
\* The record as whoever holds the lock takes it
Known == IF earlier THEN [p \in People |-> IF seen[p] = None THEN None ELSE days] ELSE seen
Removable(p, d, s) == s[p] # None /\ d - s[p] > Keep + 1

Init ==
  /\ now = 0 /\ off = 0 /\ synced = TRUE
  /\ last = [p \in People |-> 0] /\ early = FALSE /\ long = 0 /\ during = {}
  /\ pam = [p \in People |-> "no"] /\ earlier = FALSE
  /\ on = {} /\ queue = {} /\ home = People /\ low \in BOOLEAN /\ stopped = FALSE /\ free = FALSE /\ readonly = FALSE
  /\ days = 0 /\ date = None /\ seen = [p \in People |-> 0]
  /\ pc = "idle" /\ act = {} /\ who = None /\ fresh = FALSE
  /\ jumps = 0 /\ lies = 0 /\ faults = 0 /\ misses = 0 /\ backs = 0 /\ stops = 0

(* ------------------------------------------------------------- people *)

\* pam-session: under the lock, one read and one replacement of the file. The lock is free between any two steps of the round.
SignInStart(p) ==
  /\ p \notin on /\ pam[p] = "no" /\ ~free
  /\ during' = IF stopped THEN during \cup {p} ELSE during \ {p}
  /\ last' = [last EXCEPT ![p] = now]
  /\ \/ /\ ~readonly
        /\ pam' = [pam EXCEPT ![p] = "recorded"]
        /\ seen' = [Known EXCEPT ![p] = days]
        /\ earlier' = FALSE
        /\ UNCHANGED <<queue, misses>>
     \/ /\ readonly \/ misses < MaxMisses
        /\ misses' = IF readonly THEN misses ELSE misses + 1
        /\ pam' = [pam EXCEPT ![p] = "marked"]
        /\ queue' = queue \cup {p}
        /\ UNCHANGED <<seen, earlier>>
  /\ UNCHANGED <<days, date, clock, round, early, long, jumps, lies, faults, backs, stops, on, home, low, stopped, free, readonly>>

\* The marker, then pam_mkhomedir and the session. One marker for one sign-in: its scripts run once.
SignInOpen(p) ==
  /\ pam[p] # "no"
  /\ pam' = [pam EXCEPT ![p] = "no"]
  /\ queue' = IF pam[p] = "recorded" THEN queue \cup {p} ELSE queue
  /\ on' = on \cup {p} /\ home' = home \cup {p}
  /\ last' = [last EXCEPT ![p] = now]
  /\ UNCHANGED <<disk, clock, round, early, long, during, spent, low, stopped, free, readonly>>

Drain ==
  /\ queue # {} /\ ~readonly
  /\ queue' = {}
  /\ seen' = [p \in People |-> IF p \in queue THEN days ELSE Known[p]]
  /\ earlier' = FALSE
  /\ UNCHANGED <<days, date, clock, round, ghost, spent, pam, on, home, low, stopped, free, readonly>>

\* The computer starts the older image, `p` signs in and out there, and it starts this one again.
OlderImage(p) ==
  /\ backs < MaxBacks /\ on = {} /\ pc = "idle" /\ \A q \in People : pam[q] = "no"
  /\ backs' = backs + 1
  /\ earlier' = TRUE /\ queue' = {} /\ home' = home \cup {p}
  /\ last' = [last EXCEPT ![p] = now]
  /\ UNCHANGED <<days, date, seen, clock, round, early, long, during, jumps, lies, faults, misses, stops, pam, on, low, stopped, free, readonly>>

SignOut(p) ==
  /\ p \in on
  /\ on' = on \ {p}
  /\ last' = [last EXCEPT ![p] = now]
  /\ UNCHANGED <<pam, queue, home, low, stopped, free, readonly, disk, clock, round, early, long, during, spent>>

(* -------------------------------------------------------- the agent's round *)

RoundLook ==
  /\ pc = "idle"
  /\ act' = on
  /\ pc' = "save"
  /\ UNCHANGED <<who, fresh, disk, clock, ghost, spent, world>>

CountsToday == synced /\ Date # date

\* One locked step: count the day, put the people with a session and those without an entry at today's count, save.
\* While stopped: only the people with a session and an entry.
RoundSave ==
  /\ pc = "save"
  /\ IF readonly
     THEN /\ pc' = "idle"
          /\ UNCHANGED disk
     ELSE IF stopped
     THEN /\ seen' = [p \in People |-> IF p \in act /\ seen[p] # None THEN days ELSE Known[p]]
          /\ earlier' = FALSE
          /\ pc' = "idle"
          /\ UNCHANGED <<days, date>>
     ELSE LET d == IF CountsToday THEN days + 1 ELSE days IN
          /\ days' = d
          /\ date' = IF CountsToday THEN Date ELSE date
          /\ seen' = [p \in People |-> IF p \in act \/ seen[p] = None THEN d ELSE Known[p]]
          /\ earlier' = FALSE
          /\ pc' = IF low THEN "check" ELSE "idle"
  /\ fresh' = TRUE
  /\ UNCHANGED <<act, who, clock, ghost, spent, world>>

\* loginctl and the slice, outside the lock
Check(p) ==
  /\ pc = "check"
  /\ p \in home /\ p \notin on /\ Removable(p, days, seen)
  /\ who' = p
  /\ pc' = "remove"
  /\ UNCHANGED <<act, fresh, disk, clock, ghost, spent, world>>

NoneLeft ==
  /\ pc = "check"
  /\ ~ \E p \in home \ on : Removable(p, days, seen)
  /\ pc' = "idle"
  /\ UNCHANGED <<act, who, fresh, disk, clock, ghost, spent, world>>

\* Under the lock: the policy again, or the round ends; the record again, then the rename into the trash.
Remove ==
  /\ pc = "remove" /\ ~stopped
  /\ IF who \notin queue /\ Removable(who, days, seen)
     THEN /\ home' = home \ {who}
          /\ early' = (early \/ now - last[who] < (Keep - 2 * lies) * Half \/ who \in on \/ pam[who] # "no")
     ELSE UNCHANGED <<home, early>>
  /\ who' = None
  /\ pc' = "check"
  /\ UNCHANGED <<act, fresh, disk, clock, last, long, during, spent, pam, on, queue, low, stopped, free, readonly>>

RoundStops ==
  /\ pc = "remove" /\ stopped
  /\ who' = None
  /\ pc' = "idle"
  /\ UNCHANGED <<act, fresh, disk, clock, ghost, spent, world>>

(* ------------------------------------------------------------ the world *)

\* A round ends within its half day; people with a session keep it on record through the rounds of the day (RoundSave).
Tick ==
  /\ pc = "idle"
  /\ now < MaxDay * Half
  /\ on = {} \/ fresh
  /\ \A p \in People : pam[p] = "no"
  /\ fresh' = FALSE
  /\ now' = now + 1
  /\ long' = IF stopped /\ on # {} /\ long < Half THEN long + 1 ELSE long
  /\ last' = [p \in People |-> IF p \in on THEN now + 1 ELSE last[p]]
  /\ UNCHANGED <<off, synced, disk, pc, act, who, early, during, spent, world>>

\* The clock is set, or starts wrong: the flag is no.
ClockJump(o) ==
  /\ jumps < MaxJumps /\ o # off
  /\ jumps' = jumps + 1
  /\ off' = o /\ synced' = FALSE
  /\ UNCHANGED <<now, disk, round, ghost, lies, faults, misses, backs, stops, world>>

Resync ==
  /\ ~synced
  /\ off' = 0 /\ synced' = TRUE
  /\ UNCHANGED <<now, disk, round, ghost, spent, world>>

LyingSync(o) ==
  /\ lies < MaxLies /\ o # off
  /\ lies' = lies + 1
  /\ off' = o /\ synced' = TRUE
  /\ UNCHANGED <<now, disk, round, ghost, jumps, faults, misses, backs, stops, world>>

\* The sessions and the round are gone; the disk stays (A2). The flag is no until the network is back.
PowerCut ==
  /\ faults < MaxFaults
  /\ faults' = faults + 1
  /\ pam' = [p \in People |-> "no"] /\ on' = {} /\ queue' = {} /\ pc' = "idle" /\ act' = {} /\ who' = None
  /\ synced' = FALSE
  /\ UNCHANGED <<now, off, fresh, disk, ghost, jumps, lies, misses, backs, stops, home, low, stopped, free, readonly>>

\* The file is gone or cannot be read as a record: everyone counts from the next round.
RecordLost ==
  /\ faults < MaxFaults /\ pc = "idle"
  /\ faults' = faults + 1
  /\ days' = 0 /\ date' = None /\ seen' = [p \in People |-> None]
  /\ UNCHANGED <<earlier, clock, round, ghost, jumps, lies, misses, backs, stops, world>>

WriteFails ==
  /\ faults < MaxFaults /\ ~readonly
  /\ faults' = faults + 1
  /\ readonly' = TRUE
  /\ UNCHANGED <<pam, on, queue, home, low, stopped, free, disk, clock, round, ghost, jumps, lies, misses, backs, stops>>

\* The computer has no school whose accounts may sign in; later it has one again. In the middle of a round too (A9).
Stop ==
  /\ stops < MaxStops /\ ~free /\ pc # "save"
  /\ stops' = stops + 1
  /\ stopped' = TRUE /\ free' = TRUE /\ on' = {} /\ pam' = [p \in People |-> "no"]
  /\ UNCHANGED <<queue, home, low, readonly, disk, clock, round, ghost, jumps, lies, faults, misses, backs>>

\* A joined school's last answer is that its licence ended: only the policy changes.
StopEnded ==
  /\ stops < MaxStops /\ ~stopped /\ pc # "save"
  /\ stops' = stops + 1
  /\ stopped' = TRUE
  /\ UNCHANGED <<free, pam, on, queue, home, low, readonly, disk, clock, round, ghost, jumps, lies, faults, misses, backs>>

Resume ==
  /\ stopped /\ pc # "save"
  /\ stopped' = FALSE /\ free' = FALSE
  /\ UNCHANGED <<pam, on, queue, home, low, readonly, disk, clock, round, ghost, spent>>

Offs == {-1, 0, 1}
Next ==
  \/ \E p \in People : SignInStart(p)
  \/ \E p \in People : SignInOpen(p)
  \/ \E p \in People : OlderImage(p)
  \/ \E p \in People : SignOut(p)
  \/ Drain
  \/ RoundLook
  \/ RoundSave
  \/ \E p \in People : Check(p)
  \/ NoneLeft
  \/ Remove
  \/ RoundStops
  \/ Tick
  \/ \E o \in Offs : ClockJump(o)
  \/ Resync
  \/ \E o \in Offs : LyingSync(o)
  \/ PowerCut
  \/ RecordLost
  \/ WriteFails
  \/ Stop
  \/ StopEnded
  \/ Resume

Spec == Init /\ [][Next]_vars

(* ---------------------------------------------------------- properties *)

TypeOK ==
  /\ now \in 0..(MaxDay * Half) /\ off \in Offs /\ synced \in BOOLEAN
  /\ pam \in [People -> {"no", "recorded", "marked"}] /\ earlier \in BOOLEAN
  /\ on \subseteq People /\ queue \subseteq People /\ home \subseteq People
  /\ long \in 0..Half /\ during \subseteq People /\ free \in BOOLEAN /\ (free => stopped)
  /\ days \in 0..(MaxDay + 1 + 2 * MaxLies)
  /\ \A p \in People : seen[p] = None \/ seen[p] \in 0..days
  /\ pc \in {"idle", "save", "check", "remove"}

\* The rule: nobody's files go within Keep days (real time) of their last session, less two days for each lie of the
\* time server; and never while they have a session.
NeverEarly == ~early

\* While the cleanup is stopped as a whole, no day is counted and nobody's files go (a sign-in may bring a home).
StoppedStandsStill == [][stopped /\ stopped' => (days' = days /\ home \subseteq home') \/ faults' > faults]_vars

(* ------------------------------------------------- states that must be met *)

SomebodyRemoved == home # People
UnwrittenSignInDuringRemoval == pc = "remove" /\ who \in queue /\ pam[who] = "marked"
SignInDuringRemoval == pc = "remove" /\ pam[who] = "recorded"
CutAfterSignIn == faults = 1 /\ on = {} /\ \E p \in People : last[p] = now /\ now > 0
StopDuringRemoval == pc = "remove" /\ stopped
SessionThroughStop == stopped /\ long = Half /\ on # {}
RemovedAfterStoppedSignIn == ~stopped /\ \E p \in during : p \notin home
BackAfterStop == stops = 1 /\ ~stopped /\ now > (Keep + 1) * Half
RemovedAfterOlderImage == backs > 0 /\ home # People
RemovedAfterLie == lies > 0 /\ home # People
=============================================================================
