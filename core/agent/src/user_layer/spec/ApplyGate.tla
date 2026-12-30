------------------------------ MODULE ApplyGate ------------------------------
(***************************************************************************)
(* A sign-in against the apply round of the computer's school: a session   *)
(* opens only with the settings of the selected school in force (#52).     *)
(* join/spec/Join.tla ends where the join is stored; this model starts     *)
(* there. It holds which school the login policy, the user layer's index   *)
(* and the rendered files are of, and the session's config.                *)
(*                                                                         *)
(* Transcribes (core/agent/src/):                                          *)
(*  - user_layer/ready.rs in_force, before_open, opens_anyway (Look,       *)
(*    GiveUp), opens_under, index_in_force (Check); user_layer/mod.rs      *)
(*    user_layer_on (LayerOn);                                             *)
(*  - system/guest.rs pam_session_main (SignIn, Join, Look, Plain) and     *)
(*    user_layer_decision;                                                 *)
(*  - user_layer/switch.rs on_open_at (Check, Switch: both under the       *)
(*    marker's lock), lock_active;                                         *)
(*  - user_layer/render.rs render_all (Drop, Render1, Render2, WriteIndex),*)
(*    follow_session (Follow), run_free and clear (Clear1, Clear2);        *)
(*  - system/login.rs apply and run_free (Policy); run.rs woken and        *)
(*    schools_changed, take_schools (due, RoundStart).                     *)
(* Source read at: the commit that last changed this file.                 *)
(*                                                                         *)
(*  - placed.rs begin, clear, give_back (Clean, Record), also at boot in   *)
(*    run.rs apply_direct; files.json (rec); apply_worker.rs apply_once    *)
(*    (Place, Report, Fetch, Cut); run.rs merge and mark_applied and       *)
(*    school_cmd.rs select (app).                                          *)
(* Assumed, not measured:                                                  *)
(*  - A1 one round at a time (the agent's apply worker), its steps in the  *)
(*    order login, user-layer. The Quick pass is the same steps earlier.   *)
(*  - A2 a rename or an unlink is one step and survives a crash in order.  *)
(*  - A3 /run (the marker) is empty after a crash; the agent applies at    *)
(*    every boot.                                                          *)
(*  - A4 the list of schools and the login policy can be read. The code    *)
(*    refuses the guest when the list cannot (ready/tests.rs), and that is *)
(*    not modelled.                                                        *)
(*  - A5 the round of a failed item comes back (last_had_failures).        *)
(*  - A6 a sign-in ends early only when PAM's worker does (Cancel). Esc    *)
(*    does not end it here: seen on GNOME Shell 50.1, 2026-12-29.          *)
(*  - A7 only the guest's view may fail to switch in, in any round: the    *)
(*    guest is refused then, as the code refuses anybody.                  *)
(* Left out: which view of a school a person gets, capabilities, kiosk     *)
(* accounts, a sign-in while another person's session is open (refused as  *)
(* busy), a second session of the same person, the 45 s as a number        *)
(* (GiveUp may come at any look that is not in force).                     *)
(* A view that disappears while its session is open: the session gets      *)
(* neutral's files and nothing lifted, but keeps the Chrome policy it had, *)
(* since neutral has no web filter (Follow's second branch; ses.lost; cfg  *)
(* is whose Chrome policy the session has). It may so be the one of the    *)
(* school before. lost is not the marker's `held`: a next round that finds *)
(* the view again clears lost, while held stays until the next sign-in.    *)
(* A sign-in of the same person during such a session is not modelled:     *)
(* switch/tests.rs only.                                                   *)
(* Known limit, in the code too: right after a direct switch from one      *)
(* school to another, a look may still see the first one's policy          *)
(* (policy.json names no school).                                          *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
  Schools,        \* the schools
  No,             \* no school
  Kinds,          \* who signs in: subset of {"member", "guest", "local"}
  MaxSignIn,      \* sign-ins
  MaxChange,      \* changes of the selected school from outside a sign-in: a select, a removal
  MaxCrash,       \* power cuts
  Stuck,          \* schools with a file nobody can remove, in a folder only the administrator can write to
  Loose,          \* schools with a file a student keeps from being removed, in a folder the student can write to
  Broken          \* the user-layer step of a school never succeeds

VARIABLES
  sel,            \* the selected school (schools.json), or No
  pol,            \* whose login policy is installed; No: the free one
  idx,            \* whose index is on disk; "nobody": an emptied one
  files,          \* whose files the shared config dirs hold; "mixed": of two schools
  holes,          \* some of these files are missing: a clear was cut short
  due,            \* an apply is asked for
  rnd,            \* the agent's round: [pc, s]
  sgn,            \* pam-session: [pc, who, s (the member's school), p (the policy it read), t (its target), live]
  ses,            \* the session: [on, who, cfg, ghost (opened for nobody), wrong (a member's, of another school),
                  \* lost (its view is gone, the Chrome policy kept)]
  lock,           \* the marker's lock: "free", "sign", "round"
  placed,         \* schools whose files (`files` of the settings) are on disk, in whole or in part
  rec,            \* schools whose files the record on disk names
  big,            \* schools whose downloaded file is in place
  told,           \* schools whose last result says that the download is in place
  app,            \* applied-school: the school reported as switched to, or No
  refused,        \* the last sign-in, if it was refused: [who, why (switch.rs Refusal: "notready", "unavailable")]
  left            \* what is left of the bounds: [signin, change, crash]

vars == <<sel, pol, idx, files, holes, due, rnd, sgn, ses, lock, refused, left, placed, rec, big, told, app>>
fvars == <<placed, rec, big, told, app>>      \* what only the steps about files change

None == [on |-> FALSE, who |-> "member", cfg |-> "plain", ghost |-> FALSE, wrong |-> FALSE, lost |-> FALSE]
IdleSign == [pc |-> "idle", who |-> "guest", s |-> No, p |-> No, t |-> No, live |-> FALSE]
IdleRound == [pc |-> "idle", s |-> No]
Nobody == [who |-> "none", why |-> "none"]

RoundPcs == {"idle", "clean", "record", "place", "report", "fetch", "scripts", "late", "policy", "drop", "render1", "render2", "index", "follow", "clear1", "clear2"}
SignPcs == {"idle", "join", "look", "check", "switch"}
Configs == Schools \cup {"neutral", "plain", "mixed"}

TypeOK ==
  /\ sel \in Schools \cup {No}
  /\ pol \in Schools \cup {No}
  /\ idx \in Schools \cup {No, "nobody"}
  /\ files \in Schools \cup {No, "mixed"}
  /\ due \in BOOLEAN /\ holes \in BOOLEAN
  /\ rnd \in [pc: RoundPcs, s: Schools \cup {No}]
  /\ sgn \in [pc: SignPcs, who: {"member", "guest", "local"}, s: Schools \cup {No}, p: Schools \cup {No},
              t: Schools \cup {No}, live: BOOLEAN]
  /\ ses \in [on: BOOLEAN, who: {"member", "guest", "local"}, cfg: Configs, ghost: BOOLEAN, wrong: BOOLEAN,
              lost: BOOLEAN]
  /\ lock \in {"free", "sign", "round"}
  /\ placed \subseteq Schools /\ rec \subseteq Schools /\ big \subseteq Schools /\ told \subseteq Schools
  /\ app \in Schools \cup {No}
  /\ refused \in [who: {"none", "member", "guest", "local"}, why: {"none", "notready", "unavailable"}]

Init ==
  /\ \/ sel = No /\ pol = No /\ idx = No /\ files = No
     \/ \E s \in Schools : sel = s /\ pol = s /\ idx = s /\ files = s
     \* an upgraded computer: a removed school's files are still there
     \/ \E s \in Schools : sel = No /\ pol = No /\ idx = s /\ files = s
  /\ due = TRUE /\ holes = FALSE
  /\ placed = Schools \cap {files} /\ rec = placed /\ big = placed /\ told = {} /\ app = No
  /\ rnd = IdleRound /\ sgn = IdleSign /\ ses = None /\ lock = "free" /\ refused = Nobody
  /\ left = [signin |-> MaxSignIn, change |-> MaxChange, crash |-> MaxCrash]

-----------------------------------------------------------------------------
(* The agent's round *)

Round(pc) == rnd.pc = pc
Goto(pc) == rnd' = [rnd EXCEPT !.pc = pc]

RoundStart ==
  /\ Round("idle") /\ due
  /\ due' = FALSE
  /\ rnd' = [pc |-> "clean", s |-> sel]
  /\ UNCHANGED <<holes, sel, pol, idx, files, sgn, ses, lock, refused, left, fvars>>

(* The files of the school before go first, under the marker's lock: not while somebody's session of that school is
   open. One that cannot be removed (Stuck) ends the round: the school before is selected again if its settings are still
   there, so that its people and the guest go on. A free computer has nobody to keep out and goes on. *)
CleansFirst == TRUE
SparesSession == TRUE
StopsAtStuck == TRUE
GivesBack == TRUE
MarkerOn == ses.on /\ ses.cfg # "plain"           \* a session without a user layer has no marker

Others == rec \ {rnd.s}
Clean ==
  /\ Round("clean")
  /\ IF ~CleansFirst THEN Goto("record") /\ UNCHANGED <<sel, due, placed, big, told>>
     ELSE /\ lock = "free"
          /\ IF MarkerOn /\ idx # rnd.s /\ SparesSession
             THEN rnd' = IdleRound /\ due' = TRUE /\ UNCHANGED <<sel, placed, big, told>>
             ELSE /\ placed' = placed \ (Others \ (Stuck \cup Loose))
                  /\ big' = big \ (Others \ (Stuck \cup Loose))
                  /\ told' = told \cap {rnd.s}
                  /\ IF Others \cap placed \cap Stuck = {} \/ rnd.s = No \/ ~StopsAtStuck
                     THEN Goto("record") /\ UNCHANGED <<sel, due>>
                     ELSE /\ rnd' = IdleRound /\ due' = TRUE
                          /\ sel' = IF sel = rnd.s /\ idx \in Schools /\ GivesBack THEN idx ELSE sel
  /\ UNCHANGED <<holes, pol, idx, files, sgn, ses, lock, refused, left, rec, app>>

(* The record names this school's files before the first of them is written, and forgets only what is gone. *)
Record ==
  /\ Round("record")
  /\ rec' = (rec \cap placed) \cup (Schools \cap {rnd.s})
  /\ Goto("policy")
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, sgn, ses, lock, refused, left, placed, big, told, app>>

Policy ==
  /\ Round("policy")
  /\ pol' = rnd.s
  /\ Goto(IF rnd.s = No THEN "clear1" ELSE "drop")
  /\ UNCHANGED <<holes, sel, idx, files, due, sgn, ses, lock, refused, left, fvars>>

DropsFirst == TRUE                      \* render_all removes another school's index before it renders,
DropLocks == TRUE                       \* and not while a sign-in switches in the files that index names

Drop ==
  /\ Round("drop") /\ (idx = rnd.s \/ lock = "free" \/ ~DropLocks)
  /\ idx' = IF idx # rnd.s /\ DropsFirst THEN No ELSE idx
  /\ Goto("render1")
  /\ UNCHANGED <<holes, sel, pol, files, due, sgn, ses, lock, refused, left, fvars>>

Render1 ==
  /\ Round("render1")
  /\ files' = IF files = rnd.s THEN files ELSE "mixed"   \* the same school's files are replaced one by one, each whole
  /\ Goto("render2")
  /\ UNCHANGED <<holes, sel, pol, idx, due, sgn, ses, lock, refused, left, fvars>>

Render2 ==
  /\ Round("render2")
  /\ IF Broken
     THEN /\ rnd' = IdleRound /\ due' = TRUE /\ UNCHANGED files
     ELSE /\ files' = rnd.s /\ Goto("index") /\ UNCHANGED due
  /\ holes' = (holes /\ Broken)
  /\ UNCHANGED <<sel, pol, idx, sgn, ses, lock, refused, left, fvars>>

WriteIndex ==
  /\ Round("index")
  /\ idx' = rnd.s
  /\ Goto("follow")
  /\ UNCHANGED <<holes, sel, pol, files, due, sgn, ses, lock, refused, left, fvars>>

HasRules(x) == x.on /\ x.cfg \notin {"plain", "neutral"}      \* x: a session with a school's Chrome policy

(* The open session follows: its view in the new settings, or, when they have none, the Chrome policy it has. *)
Follow ==
  /\ Round("follow") /\ lock = "free"
  /\ \/ ses' = [ses EXCEPT !.cfg = IF HasRules(ses) THEN rnd.s ELSE @, !.lost = FALSE]
     \/ HasRules(ses) /\ ses' = [ses EXCEPT !.lost = TRUE]
  /\ Goto("place")
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, sgn, lock, refused, left, fvars>>

(* The files that come with the settings, then the report that the school is switched to, then the downloads. With a
   script that has to run (either may be so in any round) the downloads and the script come first: "scripts", "late". *)
Place ==
  /\ Round("place")
  /\ placed' = placed \cup {rnd.s}
  /\ Goto("report") \/ Goto("scripts")
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, sgn, ses, lock, refused, left, rec, big, told, app>>

Report ==
  /\ rnd.pc \in {"report", "late"}
  /\ app' = IF sel = rnd.s THEN rnd.s ELSE app
  /\ IF Round("report") THEN Goto("fetch") ELSE rnd' = IdleRound
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, sgn, ses, lock, refused, left, placed, rec, big, told>>

Fetches == rnd.pc \in {"fetch", "scripts"}
Fetch ==
  /\ Fetches
  /\ big' = big \cup {rnd.s} /\ told' = told \cup {rnd.s}
  /\ IF Round("fetch") THEN rnd' = IdleRound ELSE Goto("late")
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, sgn, ses, lock, refused, left, placed, rec, app>>

CutsOnlyForSchool == TRUE                         \* a newer version of the same school's settings waits
Cut ==
  /\ Fetches /\ due /\ (sel # rnd.s \/ ~CutsOnlyForSchool)
  /\ rnd' = IdleRound
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, sgn, ses, lock, refused, left, fvars>>

LooksForSessions == TRUE                          \* run_free leaves an open session alone

(* The free round: the school lock (nobody joins or selects until it is done), then the marker's lock. *)
Clear1 ==
  /\ Round("clear1")
  /\ \/ sel # No /\ rnd' = IdleRound /\ UNCHANGED <<holes, idx, due, lock>>
     \/ /\ sel = No /\ lock = "free"
        /\ IF MarkerOn /\ LooksForSessions
           THEN rnd' = IdleRound /\ due' = TRUE /\ UNCHANGED <<holes, idx, lock>>
           ELSE /\ holes' = (files # No)
                /\ idx' = IF idx = No THEN No ELSE "nobody"     \* disown_index: before any file goes
                /\ lock' = "round" /\ Goto("clear2") /\ UNCHANGED due
  /\ UNCHANGED <<sel, pol, files, sgn, ses, refused, left, fvars>>

Clear2 ==
  /\ Round("clear2")
  /\ files' = No /\ holes' = FALSE /\ idx' = No /\ lock' = "free" /\ rnd' = IdleRound
  /\ UNCHANGED <<sel, pol, due, sgn, ses, refused, left, fvars>>

(* A newer request supersedes the round between two steps. *)
Supersede ==
  /\ due /\ rnd.pc \in {"clean", "record", "policy", "drop"}
  /\ rnd' = IdleRound
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, sgn, ses, lock, refused, left, fvars>>

Agent == RoundStart \/ Clean \/ Record \/ Place \/ Report \/ Fetch \/ Policy \/ Drop \/ Render1 \/ Render2 \/ WriteIndex \/ Follow \/ Clear1 \/ Clear2

-----------------------------------------------------------------------------
(* pam-session *)

SchoolLocked == Round("clear2")                   \* run_free holds the school lock while it clears

SignIn(k, s) ==
  /\ sgn.pc = "idle" /\ ~ses.on /\ left.signin > 0
  /\ k \in Kinds /\ (k = "member") = (s # No)
  /\ sgn' = [IdleSign EXCEPT !.pc = IF k = "member" THEN "join" ELSE "look", !.who = k, !.s = s, !.live = TRUE]
  /\ left' = [left EXCEPT !.signin = @ - 1]
  /\ refused' = Nobody
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, rnd, ses, lock, fvars>>

(* The member's school is the selected one from here on: joined now, or selected before the sign-in began. *)
Join ==
  /\ sgn.pc = "join" /\ ~SchoolLocked
  /\ sel' = sgn.s
  /\ due' = (due \/ sel # sgn.s)
  /\ sgn' = [sgn EXCEPT !.pc = "look"]
  /\ UNCHANGED <<holes, pol, idx, files, rnd, ses, lock, refused, left, fvars>>

InForce(p) ==
  IF sel # No THEN p # No /\ idx = sel
              ELSE p = No /\ idx = No
LayerOn(p) == p # No \/ idx # No \/ MarkerOn
ChecksFree == TRUE                                \* a school account never opens where no school is selected,
ChecksOwn == TRUE                                 \* nor where another school than its own is: asked at the look
ChecksAgain == TRUE                               \* and under the marker's lock

(* opens_under: the selected school is the member's own; the others take the computer as it is *)
OpensUnder(asks) == sgn.who # "member" \/ sel = sgn.s \/ ~asks

Refuse(why) == refused' = [who |-> sgn.who, why |-> why] /\ sgn' = IdleSign

OpenPlain ==
  /\ ses' = [on |-> TRUE, who |-> sgn.who, cfg |-> "plain", ghost |-> ~sgn.live, wrong |-> FALSE,
             lost |-> FALSE]
  /\ sgn' = IdleSign

(* One look of before_open, of the policy and the index as they are now; the policy read here is the one it opens with. *)
Look ==
  /\ sgn.pc = "look"
  /\ InForce(pol)
  /\ IF ~sgn.live THEN sgn' = IdleSign /\ UNCHANGED <<ses, refused>>
     ELSE IF sel = No
          THEN IF sgn.who = "member" /\ ChecksFree THEN Refuse("notready") /\ UNCHANGED ses
               ELSE OpenPlain /\ UNCHANGED refused
          ELSE IF ~OpensUnder(ChecksOwn) THEN Refuse("notready") /\ UNCHANGED ses
          ELSE IF pol = No THEN OpenPlain /\ UNCHANGED refused       \* on_open_at: NotUserLayer
          ELSE sgn' = [sgn EXCEPT !.pc = "check", !.p = pol] /\ UNCHANGED <<ses, refused>>
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, rnd, lock, left, fvars>>

FreeForGuest == sel = No                          \* a school that never applied has a web filter the guest would miss

(* The limit passed: only with a round that never succeeds (Broken, or a file that cannot be removed), so that SignInEnds says that nobody needs the limit else.
   With no school selected and no user layer the settings are in force (InForce), so the guest never opens here: the
   code's way in is for a login policy that cannot be read (A4). *)
GiveUp ==
  /\ sgn.pc = "look" /\ (Broken \/ Stuck # {})
  /\ ~InForce(pol)
  /\ IF ~sgn.live THEN sgn' = IdleSign /\ UNCHANGED <<ses, refused>>
     ELSE IF sgn.who = "member" THEN Refuse("notready") /\ UNCHANGED ses
     ELSE IF ~LayerOn(pol) /\ (sgn.who = "guest" => FreeForGuest) THEN OpenPlain /\ UNCHANGED refused
     ELSE Refuse("notready") /\ UNCHANGED ses
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, rnd, lock, left, fvars>>

(* PAM's worker ends: pam-session sees it at its next look, or once it has the marker's lock. *)
Cancel ==
  /\ sgn.pc \in {"look", "check"} /\ sgn.live
  /\ sgn' = [sgn EXCEPT !.live = FALSE]
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, rnd, ses, lock, refused, left, fvars>>

IndexSchool == IF sel # No /\ idx = sel /\ OpensUnder(ChecksAgain) THEN idx ELSE No     \* index_in_force

(* on_open_at up to the target, the marker's lock taken. Without an index in force everybody is refused. The guest's
   view may be broken in every round: a refusal too. *)
Check ==
  /\ sgn.pc = "check" /\ sgn.p # No /\ lock = "free"
  /\ IF ~sgn.live THEN sgn' = IdleSign /\ UNCHANGED <<ses, lock, refused>>
     ELSE IF IndexSchool # No
     THEN \/ sgn' = [sgn EXCEPT !.pc = "switch", !.t = IndexSchool] /\ lock' = "sign" /\ UNCHANGED <<ses, refused>>
          \/ sgn.who = "guest" /\ Refuse("unavailable") /\ UNCHANGED <<ses, lock>>
     ELSE Refuse("notready") /\ UNCHANGED <<ses, lock>>
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, rnd, left, fvars>>

(* The files are switched in as they are now, and the marker is written. *)
Switch ==
  /\ sgn.pc = "switch"
  /\ ses' = [on |-> TRUE, who |-> sgn.who, ghost |-> ~sgn.live, lost |-> FALSE,
             wrong |-> sgn.who = "member" /\ files # sgn.s,
             cfg |-> files]
  /\ sgn' = IdleSign /\ lock' = "free"
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, rnd, refused, left, fvars>>

Logout ==
  /\ ses.on
  /\ ses' = None
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, rnd, sgn, lock, refused, left, fvars>>

-----------------------------------------------------------------------------
(* The rest of the world *)

(* A select or a removal, from the screen or the console. The agent refuses neither for a sign-in under way. *)
Change(s) ==
  /\ left.change > 0 /\ s # sel /\ ~SchoolLocked
  /\ sel' = s /\ due' = TRUE
  /\ left' = [left EXCEPT !.change = @ - 1]
  /\ app' = IF app = s THEN No ELSE app              \* select takes away a report from before
  /\ UNCHANGED <<holes, pol, idx, files, rnd, sgn, ses, lock, refused, placed, rec, big, told>>

(* The same school publishes: a round is asked for, the school stays. *)
Publish ==
  /\ left.change > 0 /\ sel # No /\ ~due
  /\ due' = TRUE
  /\ left' = [left EXCEPT !.change = @ - 1]
  /\ UNCHANGED <<holes, sel, pol, idx, files, rnd, sgn, ses, lock, refused, fvars>>

Crash ==
  /\ left.crash > 0
  /\ left' = [left EXCEPT !.crash = @ - 1]
  /\ rnd' = IdleRound /\ sgn' = IdleSign /\ ses' = None /\ lock' = "free" /\ due' = TRUE
  /\ refused' = Nobody /\ app' = No                  \* /run is empty
  /\ UNCHANGED <<holes, sel, pol, idx, files, placed, rec, big, told>>

(* The bounds are used up and nothing is on its way: the end, not a deadlock. *)
Done == ~due /\ rnd.pc = "idle" /\ sgn.pc = "idle" /\ ~ses.on /\ left.signin = 0 /\ UNCHANGED vars

Next ==
  \/ Agent \/ Supersede \/ Cut
  \/ \E k \in Kinds, s \in Schools \cup {No} : SignIn(k, s)
  \/ Join \/ Look \/ GiveUp \/ Cancel \/ Check \/ Switch \/ Logout
  \/ \E s \in Schools \cup {No} : Change(s)
  \/ Publish
  \/ Crash
  \/ Done

PamSession == Join \/ Look \/ GiveUp \/ Check \/ Switch

Spec == Init /\ [][Next]_vars /\ WF_vars(Agent) /\ WF_vars(PamSession)

-----------------------------------------------------------------------------
Settled == ~due /\ Round("idle") /\ sgn.pc = "idle"

(* While nothing is on its way, whoever is in a session with a school's rules has those of the selected school, except
   a session whose view is gone: it keeps the ones it had. *)
SessionOfSelected == Settled /\ HasRules(ses) /\ ~ses.lost => ses.cfg = sel

(* An open session never loses a school's web filter. *)
SessionKeepsRules == [][HasRules(ses) /\ ses'.on => HasRules(ses')]_vars

(* A school account is never in a session without a school's rules. *)
MemberHasRules == ses.on /\ ses.who = "member" => ses.cfg # "plain"

(* A school's index names files of that school only, and all of them. *)
IndexNamesItsFiles == idx \in Schools => files = idx /\ ~holes

(* The sign-in switches in what it checked, unless the school was changed from outside in that moment. *)
OpensWhatItChecked == [][Switch => files = sgn.t]_vars

(* A member's session opens with their own school's settings, whatever is selected or removed meanwhile. *)
MemberOwnSchool == ~ses.wrong

(* A sign-in that is over opens nothing. *)
CancelledOpensNothing == ~ses.ghost

(* A computer without a school keeps nothing of the last one. *)
FreeIsClean == Settled /\ sel = No => idx = No /\ files = No /\ pol = No

(* With a school selected, a guest's session opens only with that school's settings; without rules only where no school
   is selected. Of the moment of opening: the school may change afterwards. A change from outside between Check and
   Switch is the one exception, so the school is asked at Check, under the marker's lock, and Switch opens that one. *)
PassesCheck == sgn.pc # "switch" /\ sgn'.pc = "switch"
Opens == ~ses.on /\ ses'.on
GuestHasSchoolRules == [][
  /\ sgn.who = "guest" /\ PassesCheck => sel # No /\ sgn'.t = sel
  /\ Opens /\ ses'.who = "guest" => IF sgn.pc = "switch" THEN ses'.cfg = sgn.t
                                    ELSE sel = No /\ ses'.cfg = "plain"]_vars

(* Nobody is told to try again when a round that works is on its way: whoever joins waits for it (#52). Of the first
   sign-in only, and while nobody else changes the school: later ones may meet the round of the school before. A view
   that cannot be switched in is another refusal ("unavailable"): waiting for the round does not mend it. *)
NobodyInVain ==
  ~Broken /\ Stuck = {} /\ left.change = MaxChange /\ left.signin = MaxSignIn - 1 => refused.why # "notready"

(* Every sign-in ends; without a broken round nobody needs the limit for it. *)
SignInEnds == (sgn.pc # "idle") ~> (sgn.pc = "idle")

(* The report that the school is switched to: it is still the selected one, its login policy and its web filter are in force, and nothing of another
   school is left where only the administrator could have kept it. *)
Reports == app' # app /\ app' # No
ReportsWhatHolds == [][Reports => sel = app' /\ pol = app' /\ idx = app' /\ placed \ Loose \subseteq {app'}]_vars

(* A school account's session never opens beside files of another school, those a student keeps apart. *)
OpensBesideNothing == [][
  Opens /\ ses'.who = "member" => placed \ Loose \subseteq {ses'.cfg}]_vars

(* What is on disk is in the record, whatever a power cut interrupts: so it is removed at the next switch. *)
RecordNamesFiles == placed \subseteq rec

(* A download that is not in place is never reported as done. *)
ToldIsThere == told \subseteq big

(* Only another school (or a power cut) ends a download before it is in place. *)
CutForSchoolOnly == [][
  Fetches /\ rnd'.pc = "idle" => rnd.s \in big' \/ sel # rnd.s \/ left'.crash < left.crash]_vars

(* Nobody's session loses its school's files. *)
SessionKeepsFiles == [][
  ses.on /\ ses'.on /\ HasRules(ses) /\ ses.cfg \in placed => ses.cfg \in placed']_vars

(* A file that cannot be removed keeps the next school out, not the one whose file it is: its settings are in force
   again. Without them (a school that was removed) an administrator is needed. *)
Recovers == (idx \in Schools) ~> (InForce(pol) \/ ses.on)

(* Reachability *)
CutShort == due /\ rnd.pc = "idle" /\ sel \in Schools /\ placed \ big # {}
HeldBack == Stuck # {} /\ rnd.pc = "idle" /\ due /\ sel \in Stuck /\ sgn.who = "member" /\ sgn.s # sel /\ sgn.pc = "look"
ReportedLate == Round("late") /\ sel = rnd.s /\ app = No
KeptByStudent == app # No /\ (placed \cap Loose) \ {app} # {}
JoinedAndOpen == ses.on /\ ses.who = "member" /\ ses.cfg \in Schools /\ ses.cfg = sel
GuestAndOpen == ses.on /\ ses.who = "guest" /\ ses.cfg \in Schools /\ ses.cfg = sel
GuestNotReady == refused.who = "guest" /\ refused.why = "notready" /\ sel # No
GuestViewBroken == refused.who = "guest" /\ refused.why = "unavailable"
WaitsOnOldIndex == sgn.pc = "look" /\ sel # No /\ idx \notin {No, sel}
LostItsView == ses.on /\ ses.lost /\ Settled
HalfCleared == holes /\ rnd.pc # "clear2"
=============================================================================
