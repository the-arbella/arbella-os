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
(*    GiveUp), opens_under, index_in_force (Check); user_layer/mod.rs user_layer_on (LayerOn);                  *)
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
(* Assumed, not measured:                                                  *)
(*  - A1 one round at a time (the agent's apply worker), its steps in the  *)
(*    order login, user-layer. The Quick pass is the same steps earlier.   *)
(*  - A2 a rename or an unlink is one step and survives a crash in order.  *)
(*  - A3 /run (the marker) is empty after a crash; the agent applies at    *)
(*    every boot.                                                          *)
(*  - A4 the neutral files are there whenever the policy is a school's     *)
(*    (can_switch_to is tested in ready/tests.rs, not modelled).           *)
(*  - A5 the round of a failed item comes back (last_had_failures).        *)
(*  - A6 a sign-in ends early only when PAM's worker does (Cancel). Esc    *)
(*    does not end it here: seen on GNOME Shell 50.1, 2026-12-29.          *)
(*  - A7 any view of a person but the guest's can be switched in.          *)
(* Left out: which view of a school a person gets, capabilities, kiosk     *)
(* accounts, a sign-in while another person's session is open (refused as  *)
(* busy), the 45 s as a number (GiveUp may come at any look that is not in *)
(* force). Known limit, in the code too: right after a direct switch from  *)
(* one school to another, a look may still see the first one's policy      *)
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
  ses,            \* the session: [on, who, cfg, ghost (opened for nobody), wrong (a member's, of another school)]
  lock,           \* the marker's lock: "free", "sign", "round"
  refused,        \* the last sign-in, if it was refused: [who, pol (the policy installed then)]
  left            \* what is left of the bounds: [signin, change, crash]

vars == <<sel, pol, idx, files, holes, due, rnd, sgn, ses, lock, refused, left>>

None == [on |-> FALSE, who |-> "member", cfg |-> "plain", ghost |-> FALSE, wrong |-> FALSE]
IdleSign == [pc |-> "idle", who |-> "guest", s |-> No, p |-> No, t |-> No, live |-> FALSE]
IdleRound == [pc |-> "idle", s |-> No]
Nobody == [who |-> "none", pol |-> No]

RoundPcs == {"idle", "policy", "drop", "render1", "render2", "index", "follow", "clear1", "clear2"}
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
              t: Schools \cup {No, "neutral"}, live: BOOLEAN]
  /\ ses \in [on: BOOLEAN, who: {"member", "guest", "local"}, cfg: Configs, ghost: BOOLEAN, wrong: BOOLEAN]
  /\ lock \in {"free", "sign", "round"}
  /\ refused \in [who: {"none", "member", "guest", "local"}, pol: Schools \cup {No}]

Init ==
  /\ \/ sel = No /\ pol = No /\ idx = No /\ files = No
     \/ \E s \in Schools : sel = s /\ pol = s /\ idx = s /\ files = s
     \* an upgraded computer: a removed school's files are still there
     \/ \E s \in Schools : sel = No /\ pol = No /\ idx = s /\ files = s
  /\ due = TRUE /\ holes = FALSE
  /\ rnd = IdleRound /\ sgn = IdleSign /\ ses = None /\ lock = "free" /\ refused = Nobody
  /\ left = [signin |-> MaxSignIn, change |-> MaxChange, crash |-> MaxCrash]

-----------------------------------------------------------------------------
(* The agent's round *)

Round(pc) == rnd.pc = pc
Goto(pc) == rnd' = [rnd EXCEPT !.pc = pc]

RoundStart ==
  /\ Round("idle") /\ due
  /\ due' = FALSE
  /\ rnd' = [pc |-> "policy", s |-> sel]
  /\ UNCHANGED <<holes, sel, pol, idx, files, sgn, ses, lock, refused, left>>

Policy ==
  /\ Round("policy")
  /\ pol' = rnd.s
  /\ Goto(IF rnd.s = No THEN "clear1" ELSE "drop")
  /\ UNCHANGED <<holes, sel, idx, files, due, sgn, ses, lock, refused, left>>

DropsFirst == TRUE                      \* render_all removes another school's index before it renders,
DropLocks == TRUE                       \* and not while a sign-in switches in the files that index names

Drop ==
  /\ Round("drop") /\ (idx = rnd.s \/ lock = "free" \/ ~DropLocks)
  /\ idx' = IF idx # rnd.s /\ DropsFirst THEN No ELSE idx
  /\ Goto("render1")
  /\ UNCHANGED <<holes, sel, pol, files, due, sgn, ses, lock, refused, left>>

Render1 ==
  /\ Round("render1")
  /\ files' = IF files = rnd.s THEN files ELSE "mixed"   \* the same school's files are replaced one by one, each whole
  /\ Goto("render2")
  /\ UNCHANGED <<holes, sel, pol, idx, due, sgn, ses, lock, refused, left>>

Render2 ==
  /\ Round("render2")
  /\ IF Broken
     THEN /\ rnd' = IdleRound /\ due' = TRUE /\ UNCHANGED files
     ELSE /\ files' = rnd.s /\ Goto("index") /\ UNCHANGED due
  /\ holes' = (holes /\ Broken)
  /\ UNCHANGED <<sel, pol, idx, sgn, ses, lock, refused, left>>

WriteIndex ==
  /\ Round("index")
  /\ idx' = rnd.s
  /\ Goto("follow")
  /\ UNCHANGED <<holes, sel, pol, files, due, sgn, ses, lock, refused, left>>

(* The open session follows: its view in the new settings, or neutral when they have none. *)
Follow ==
  /\ Round("follow") /\ lock = "free"
  /\ \/ ses' = [ses EXCEPT !.cfg = IF ses.on /\ ses.cfg \notin {"plain", "neutral"} THEN rnd.s ELSE ses.cfg]
     \/ ses.on /\ ses.cfg \notin {"plain", "neutral"} /\ ses' = [ses EXCEPT !.cfg = "neutral"]
  /\ rnd' = IdleRound
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, sgn, lock, refused, left>>

MarkerOn == ses.on /\ ses.cfg # "plain"           \* a session without a user layer has no marker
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
  /\ UNCHANGED <<sel, pol, files, sgn, ses, refused, left>>

Clear2 ==
  /\ Round("clear2")
  /\ files' = No /\ holes' = FALSE /\ idx' = No /\ lock' = "free" /\ rnd' = IdleRound
  /\ UNCHANGED <<sel, pol, due, sgn, ses, refused, left>>

(* A newer request supersedes the round between two steps. *)
Supersede ==
  /\ due /\ rnd.pc \in {"policy", "drop"}
  /\ rnd' = IdleRound
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, sgn, ses, lock, refused, left>>

Agent == RoundStart \/ Policy \/ Drop \/ Render1 \/ Render2 \/ WriteIndex \/ Follow \/ Clear1 \/ Clear2

-----------------------------------------------------------------------------
(* pam-session *)

SchoolLocked == Round("clear2")                   \* run_free holds the school lock while it clears

SignIn(k, s) ==
  /\ sgn.pc = "idle" /\ ~ses.on /\ left.signin > 0
  /\ k \in Kinds /\ (k = "member") = (s # No)
  /\ sgn' = [IdleSign EXCEPT !.pc = IF k = "member" THEN "join" ELSE "look", !.who = k, !.s = s, !.live = TRUE]
  /\ left' = [left EXCEPT !.signin = @ - 1]
  /\ refused' = Nobody
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, rnd, ses, lock>>

(* The member's school is the selected one from here on: joined now, or selected before the sign-in began. *)
Join ==
  /\ sgn.pc = "join" /\ ~SchoolLocked
  /\ sel' = sgn.s
  /\ due' = (due \/ sel # sgn.s)
  /\ sgn' = [sgn EXCEPT !.pc = "look"]
  /\ UNCHANGED <<holes, pol, idx, files, rnd, ses, lock, refused, left>>

InForce(p) ==
  IF sel # No THEN p # No /\ idx = sel
              ELSE p = No /\ idx = No
LayerOn(p) == p # No \/ idx # No \/ MarkerOn
ChecksFree == TRUE                                \* a school account never opens where no school is selected,
ChecksOwn == TRUE                                 \* nor where another school than its own is: asked at the look
ChecksAgain == TRUE                               \* and under the marker's lock

(* opens_under: the selected school is the member's own; the others take the computer as it is *)
OpensUnder(asks) == sgn.who # "member" \/ sel = sgn.s \/ ~asks

Refuse == refused' = [who |-> sgn.who, pol |-> pol] /\ sgn' = IdleSign

OpenPlain ==
  /\ ses' = [on |-> TRUE, who |-> sgn.who, cfg |-> "plain", ghost |-> ~sgn.live, wrong |-> FALSE]
  /\ sgn' = IdleSign

(* One look of before_open, of the policy and the index as they are now; the policy read here is the one it opens with. *)
Look ==
  /\ sgn.pc = "look"
  /\ InForce(pol)
  /\ IF ~sgn.live THEN sgn' = IdleSign /\ UNCHANGED <<ses, refused>>
     ELSE IF sel = No
          THEN IF sgn.who = "member" /\ ChecksFree THEN Refuse /\ UNCHANGED ses
               ELSE OpenPlain /\ UNCHANGED refused
          ELSE IF ~OpensUnder(ChecksOwn) THEN Refuse /\ UNCHANGED ses
          ELSE IF pol = No THEN OpenPlain /\ UNCHANGED refused       \* on_open_at: NotUserLayer
          ELSE sgn' = [sgn EXCEPT !.pc = "check", !.p = pol] /\ UNCHANGED <<ses, refused>>
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, rnd, lock, left>>

(* The limit passed: only with a round that never succeeds, so that SignInEnds says that nobody needs the limit else. *)
GiveUp ==
  /\ sgn.pc = "look" /\ Broken
  /\ ~InForce(pol)
  /\ IF ~sgn.live THEN sgn' = IdleSign /\ UNCHANGED <<ses, refused>>
     ELSE IF sgn.who = "member" THEN Refuse /\ UNCHANGED ses
     ELSE IF ~LayerOn(pol) THEN OpenPlain /\ UNCHANGED refused
     ELSE IF sgn.who = "guest" /\ pol # No
          THEN sgn' = [sgn EXCEPT !.pc = "check", !.p = pol] /\ UNCHANGED <<ses, refused>>
     ELSE Refuse /\ UNCHANGED ses
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, rnd, lock, left>>

(* PAM's worker ends: pam-session sees it at its next look, or once it has the marker's lock. *)
Cancel ==
  /\ sgn.pc \in {"look", "check"} /\ sgn.live
  /\ sgn' = [sgn EXCEPT !.live = FALSE]
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, rnd, ses, lock, refused, left>>

IndexSchool == IF sel # No /\ idx = sel /\ OpensUnder(ChecksAgain) THEN idx ELSE No     \* index_in_force

(* on_open_at up to the target, the marker's lock taken. The guest's view may be broken in every round. *)
Check ==
  /\ sgn.pc = "check" /\ sgn.p # No /\ lock = "free"
  /\ IF ~sgn.live THEN sgn' = IdleSign /\ UNCHANGED <<lock, refused>>
     ELSE IF IndexSchool # No
     THEN \/ /\ sgn' = [sgn EXCEPT !.pc = "switch", !.t = IndexSchool] /\ lock' = "sign" /\ UNCHANGED refused
          \/ /\ sgn.who = "guest"
             /\ sgn' = [sgn EXCEPT !.pc = "switch", !.t = "neutral"] /\ lock' = "sign" /\ UNCHANGED refused
     ELSE IF sgn.who = "guest"
          THEN /\ sgn' = [sgn EXCEPT !.pc = "switch", !.t = "neutral"] /\ lock' = "sign" /\ UNCHANGED refused
          ELSE Refuse /\ UNCHANGED lock
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, rnd, ses, left>>

(* The files are switched in as they are now, and the marker is written. *)
Switch ==
  /\ sgn.pc = "switch"
  /\ ses' = [on |-> TRUE, who |-> sgn.who, ghost |-> ~sgn.live,
             wrong |-> sgn.who = "member" /\ files # sgn.s,
             cfg |-> IF sgn.t = "neutral" THEN "neutral" ELSE files]
  /\ sgn' = IdleSign /\ lock' = "free"
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, rnd, refused, left>>

Logout ==
  /\ ses.on
  /\ ses' = None
  /\ UNCHANGED <<holes, sel, pol, idx, files, due, rnd, sgn, lock, refused, left>>

-----------------------------------------------------------------------------
(* The rest of the world *)

(* A select or a removal, from the screen or the console. The agent refuses neither for a sign-in under way. *)
Change(s) ==
  /\ left.change > 0 /\ s # sel /\ ~SchoolLocked
  /\ sel' = s /\ due' = TRUE
  /\ left' = [left EXCEPT !.change = @ - 1]
  /\ UNCHANGED <<holes, pol, idx, files, rnd, sgn, ses, lock, refused>>

Crash ==
  /\ left.crash > 0
  /\ left' = [left EXCEPT !.crash = @ - 1]
  /\ rnd' = IdleRound /\ sgn' = IdleSign /\ ses' = None /\ lock' = "free" /\ due' = TRUE
  /\ refused' = Nobody
  /\ UNCHANGED <<holes, sel, pol, idx, files>>

(* The bounds are used up and nothing is on its way: the end, not a deadlock. *)
Done == ~due /\ rnd.pc = "idle" /\ sgn.pc = "idle" /\ ~ses.on /\ left.signin = 0 /\ UNCHANGED vars

Next ==
  \/ Agent \/ Supersede
  \/ \E k \in Kinds, s \in Schools \cup {No} : SignIn(k, s)
  \/ Join \/ Look \/ GiveUp \/ Cancel \/ Check \/ Switch \/ Logout
  \/ \E s \in Schools \cup {No} : Change(s)
  \/ Crash
  \/ Done

PamSession == Join \/ Look \/ GiveUp \/ Check \/ Switch

Spec == Init /\ [][Next]_vars /\ WF_vars(Agent) /\ WF_vars(PamSession)

-----------------------------------------------------------------------------
Settled == ~due /\ Round("idle") /\ sgn.pc = "idle"

(* While nothing is on its way, whoever is in a session with a school's rules has those of the selected school. *)
SessionOfSelected == Settled /\ ses.on /\ ses.cfg \notin {"plain", "neutral"} => ses.cfg = sel

(* A school account is never in a session without a school's rules. *)
MemberHasRules == ses.on /\ ses.who = "member" => ses.cfg # "plain"

(* A school's index names files of that school only, and all of them. *)
IndexNamesItsFiles == idx \in Schools => files = idx /\ ~holes

(* The sign-in switches in what it checked, unless the school was changed from outside in that moment. *)
OpensWhatItChecked == [][Switch /\ sgn.t # "neutral" => files = sgn.t]_vars

(* A member's session opens with their own school's settings, whatever is selected or removed meanwhile. *)
MemberOwnSchool == ~ses.wrong

(* A sign-in that is over opens nothing. *)
CancelledOpensNothing == ~ses.ghost

(* A computer without a school keeps nothing of the last one. *)
FreeIsClean == Settled /\ sel = No => idx = No /\ files = No /\ pol = No

(* The guest is turned away only when the wait runs out on a computer whose login policy is not a school's and that
   still has files of the last one. With a school's policy the guest always gets in, at worst in the neutral config. *)
GuestGetsIn == refused.who = "guest" => refused.pol = No

(* Nobody is told to try again when a round that works is on its way: whoever joins waits for it (#52). Of the first
   sign-in only, and while nobody else changes the school: later ones may meet the round of the school before. *)
NobodyInVain ==
  ~Broken /\ left.change = MaxChange /\ left.signin = MaxSignIn - 1 => refused.who = "none"

(* Every sign-in ends; without a broken round nobody needs the limit for it. *)
SignInEnds == (sgn.pc # "idle") ~> (sgn.pc = "idle")

(* Reachability *)
JoinedAndOpen == ses.on /\ ses.who = "member" /\ ses.cfg \in Schools /\ ses.cfg = sel
GuestNeutral == ses.on /\ ses.who = "guest" /\ ses.cfg = "neutral"
WaitsOnOldIndex == sgn.pc = "look" /\ sel # No /\ idx \notin {No, sel}
HalfCleared == holes /\ rnd.pc # "clear2"
=============================================================================
