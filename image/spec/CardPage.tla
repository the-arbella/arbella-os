------------------------------ MODULE CardPage ------------------------------
(* Which sign-in page the login screen's browser card shows, and which one the broker still listens for.

   Source: image/patches/authd-oidc/ on authd-oidc 0.5.2, after all patches, in authd-oidc-brokers/internal/broker/:
     the file with authCodeFlow: startAuthCodeFlow (Start), handleCallback (SignIn, Refuse), endLocked, expire (Fire),
       endAuthCodeFlow (EndFlow), token (Look, CtxDone, Take, Ended, PutBack, Check, Finish, Exchanged)
     broker.go: SelectAuthenticationMode (Read, Start, Write), IsAuthenticated (Call, Return, DeferRead, DeferWrite),
       CancelIsAuthenticated (Cancel, DeferWrite), EndSession (EndCancel, EndFlow, EndDelete)
   Covers: authCodeCurrent, authCodeFlow.used/expires/results/ended, session.authCode, currentSessions.
   Source read at: the patch set of the commit that last changed this file.

   As observed of authd 0.6.1 (source and D-Bus log, 2026-12-28): one sign-in usually selects the mode twice, because
   GDM echoes the selection back (canonical/authd#1121); the two answers reach the screen in either order; a new
   IsAuthenticated goes out only after the last one answered; a cancel is answered before the wait behind it unwound.
   After a cancelled call it may select again or only call again. A failed call ends the sign-in (patch 0010). The model
   still lets authd select again after one: more than the code does, so the invariants hold for the code too, but no
   proof that the person gets in after a failure. SignsIn is therefore checked only where nothing fails; the runs with a
   cancel, a refusal or a time-out check SignInEnds. One such end is a sign-in cancelled during the token exchange and
   then only called again, without a selection: it is denied, and the person starts again from the email.

   Assumptions. A session is kept by value: every write of it stores the whole copy, so an old page can come back; only
   its page is modelled. One session "A" in full; "B" is another one that only selects, once. The person signs in on the
   page the card shows whenever the broker listens for it. The timer's length, and the exchange's own time limit, are
   not modelled: the exchange ends or is cancelled. The echo and both answers take milliseconds, a person needs seconds and
   the page's time is ten minutes, so the liveness runs have EchoCrosses=FALSE: no selection is under way, nor its answer,
   when the person uses the page or its time is over. With TRUE the invariants still hold, but the card can be left on an
   ended page when an echo's answer arrives after the next page's. A selection under way when its session ends can still open a page
   (late); no card shows it, and the timer or the next session's selection takes the port back. *)
EXTENDS Integers

CONSTANTS Pages, Calls, Echoes, Cancels, Refusals, Expiries, Other, End,
  EchoCrosses               \* a selection or its answer may still be under way when the person uses the page or its time ends

F == 1..Pages
W == 1..Calls
Sel == 0..Echoes            \* 0 is authd's own selection, the others are GDM's echoes

VARIABLES
  cur, n, sess, used, buf, why, due, fired,   \* the pages; why: what ended it; due: its time is over
  rec, cw, over, late,                        \* the stored session's page; a copy about to be stored; EndSession's step
  need, sst, sf, card,                        \* authd must select; the selections, with their page; the card's page
  k, st, copy, tgt, got, canc, win,           \* the IsAuthenticated calls
  cancels, refusals, expiries, other

page == <<cur, n, sess, used, buf, why, due, fired>>
sessn == <<rec, cw, over, late>>
sels == <<need, sst, sf, card>>
calls == <<k, st, copy, tgt, got, canc, win>>
env == <<cancels, refusals, expiries, other>>
vars == <<page, sessn, sels, calls, env>>

Init ==
  /\ cur = 0 /\ n = 0 /\ sess = [f \in F |-> "none"] /\ used = [f \in F |-> FALSE] /\ buf = [f \in F |-> "none"]
  /\ why = [f \in F |-> "none"] /\ due = [f \in F |-> FALSE] /\ fired = [f \in F |-> FALSE]
  /\ rec = 0 /\ cw = -1 /\ over = "no" /\ late = FALSE
  /\ need = TRUE /\ sst = [p \in Sel |-> "idle"] /\ sf = [p \in Sel |-> 0] /\ card = 0
  /\ k = 0 /\ st = [w \in W |-> "idle"] /\ copy = [w \in W |-> 0] /\ tgt = [w \in W |-> 0]
  /\ got = [w \in W |-> "none"] /\ canc = [w \in W |-> FALSE] /\ win = FALSE
  /\ cancels = 0 /\ refusals = 0 /\ expiries = 0 /\ other = FALSE

Answered(w) == canc[w] \/ st[w] = "done"
Idle == IF k = 0 THEN TRUE ELSE Answered(k)   \* IF, because TLC evaluates both sides of an \/ in an action
Live(f) == f # 0 /\ cur = f
Settled == IF EchoCrosses THEN TRUE ELSE \A p \in Sel : sst[p] \notin {"read", "started", "sent"}

\* endLocked: the port is free, the wait on the page wakes.
CloseCur(reason) == why' = IF cur = 0 THEN why ELSE [why EXCEPT ![cur] = reason]

(* ---- SelectAuthenticationMode ---- *)
ReadOwn == /\ need /\ sst[0] = "idle" /\ Idle /\ ~win /\ over = "no"
           /\ sst' = [sst EXCEPT ![0] = "read"]
           /\ UNCHANGED <<page, sessn, need, sf, card, calls, env>>
\* The echo follows a selection of authd's own.
ReadEcho(p) == /\ p # 0 /\ sst[p] = "idle" /\ n > 0 /\ ~win /\ over # "yes"
               /\ (IF EchoCrosses THEN TRUE ELSE ~used[n])
               /\ sst' = [sst EXCEPT ![p] = "read"]
               /\ UNCHANGED <<page, sessn, need, sf, card, calls, env>>
Start(p) ==
  /\ sst[p] = "read"
  /\ sst' = [sst EXCEPT ![p] = "started"]
  /\ late' = (late \/ over \in {"flow", "yes"})
  /\ IF cur # 0 /\ sess[cur] = "A" /\ ~used[cur]
     THEN /\ sf' = [sf EXCEPT ![p] = cur]
          /\ due' = [due EXCEPT ![cur] = FALSE]
          /\ UNCHANGED <<cur, n, sess, used, buf, why, fired>>
     ELSE /\ n < Pages
          /\ CloseCur(IF cur # 0 /\ sess[cur] = "A" THEN "self" ELSE "taken")
          /\ n' = n + 1 /\ cur' = n + 1 /\ sess' = [sess EXCEPT ![n + 1] = "A"]
          /\ sf' = [sf EXCEPT ![p] = n + 1]
          /\ UNCHANGED <<used, buf, due, fired>>
  /\ UNCHANGED <<rec, cw, over, need, card, calls, env>>
\* updateSession, then the answer goes out; a session that has ended gives an error instead.
Write(p) ==
  /\ sst[p] = "started"
  /\ IF over = "yes"
     THEN sst' = [sst EXCEPT ![p] = "over"] /\ UNCHANGED <<rec, need>>
     ELSE /\ sst' = [sst EXCEPT ![p] = "sent"] /\ rec' = sf[p]
          /\ need' = IF p = 0 THEN FALSE ELSE need
  /\ UNCHANGED <<page, cw, over, late, sf, card, calls, env>>
Deliver(p) ==
  /\ sst[p] = "sent" /\ card' = sf[p]
  /\ sst' = [sst EXCEPT ![p] = IF p = 0 THEN "idle" ELSE "over"]
  /\ UNCHANGED <<page, sessn, need, sf, calls, env>>

(* ---- the person ---- *)
Redirect(r) == /\ Live(card) /\ ~used[card]
               /\ Settled
               /\ used' = [used EXCEPT ![card] = TRUE]
               /\ buf' = [buf EXCEPT ![card] = r]
               /\ UNCHANGED <<cur, n, sess, why, due, fired, sessn, sels, calls>>
SignIn == Redirect("code") /\ UNCHANGED env
Refuse == /\ refusals < Refusals /\ refusals' = refusals + 1
          /\ Redirect("error") /\ UNCHANGED <<cancels, expiries, other>>

(* ---- the page's timer ---- *)
TimeUp == /\ expiries < Expiries /\ cur # 0 /\ ~due[cur] /\ Settled
          /\ due' = [due EXCEPT ![cur] = TRUE] /\ fired' = [fired EXCEPT ![cur] = TRUE]
          /\ expiries' = expiries + 1
          /\ UNCHANGED <<cur, n, sess, used, buf, why, sessn, sels, calls, cancels, refusals, other>>
Fire(f) == /\ fired[f] /\ fired' = [fired EXCEPT ![f] = FALSE]
           /\ IF cur = f /\ due[f]
              THEN CloseCur("expired") /\ cur' = 0
              ELSE UNCHANGED <<why, cur>>
           /\ UNCHANGED <<n, sess, used, buf, due, sessn, sels, calls, env>>

(* ---- IsAuthenticated ---- *)
Call == /\ ~need /\ rec # 0 /\ k < Calls /\ Idle /\ ~win /\ over = "no"
        /\ k' = k + 1 /\ st' = [st EXCEPT ![k + 1] = "look"] /\ copy' = [copy EXCEPT ![k + 1] = rec]
        /\ UNCHANGED <<page, sessn, sels, tgt, got, canc, win, env>>
Look(w) == /\ st[w] = "look" /\ st' = [st EXCEPT ![w] = "wait"]
           /\ tgt' = [tgt EXCEPT ![w] = IF cur # 0 /\ sess[cur] = "A" THEN cur ELSE copy[w]]
           /\ UNCHANGED <<page, sessn, sels, k, copy, got, canc, win, env>>
Step(w, from, to) == st[w] = from /\ st' = [st EXCEPT ![w] = to]
CtxDone(w) == /\ canc[w] /\ Step(w, "wait", "gone")
              /\ UNCHANGED <<page, sessn, sels, k, copy, tgt, got, canc, win, env>>
Take(w) == /\ Step(w, "wait", "took") /\ buf[tgt[w]] # "none"
           /\ got' = [got EXCEPT ![w] = buf[tgt[w]]] /\ buf' = [buf EXCEPT ![tgt[w]] = "none"]
           /\ UNCHANGED <<cur, n, sess, used, why, due, fired, sessn, sels, k, copy, tgt, canc, win, env>>
Ended(w) == /\ Step(w, "wait", "fail") /\ why[tgt[w]] # "none" /\ buf[tgt[w]] = "none"
            /\ UNCHANGED <<page, sessn, sels, k, copy, tgt, got, canc, win, env>>
PutBack(w) == /\ canc[w] /\ Step(w, "took", "gone")
              /\ buf' = [buf EXCEPT ![tgt[w]] = got[w]]
              /\ UNCHANGED <<cur, n, sess, used, why, due, fired, sessn, sels, k, copy, tgt, got, canc, win, env>>
Check(w) == /\ ~canc[w] /\ Step(w, "took", "hold")
            /\ UNCHANGED <<page, sessn, sels, k, copy, tgt, got, canc, win, env>>
Finish(w) == /\ Step(w, "hold", IF got[w] = "code" THEN "exchange" ELSE "fail")
             /\ IF cur = tgt[w] THEN CloseCur("done") /\ cur' = 0 ELSE UNCHANGED <<why, cur>>
             /\ UNCHANGED <<n, sess, used, buf, due, fired, sessn, sels, k, copy, tgt, got, canc, win, env>>
Exchanged(w) == /\ Step(w, "exchange", IF canc[w] THEN "gone" ELSE "ok")
                /\ UNCHANGED <<page, sessn, sels, k, copy, tgt, got, canc, win, env>>
\* The whole copy is stored, then the deferred CancelIsAuthenticated reads and stores the session once more.
Return(w) == /\ st[w] \in {"ok", "fail"} /\ ~canc[w] /\ over # "yes"
             /\ rec' = copy[w] /\ st' = [st EXCEPT ![w] = "defer"]
             /\ win' = (win \/ st[w] = "ok") /\ need' = (need \/ st[w] = "fail")
             /\ UNCHANGED <<page, cw, over, late, sst, sf, card, k, copy, tgt, got, canc, env>>
DeferRead(w) == /\ st[w] = "defer" /\ cw = -1 /\ cw' = rec /\ st' = [st EXCEPT ![w] = "done"]
                /\ UNCHANGED <<page, rec, over, late, sels, k, copy, tgt, got, canc, win, env>>
DeferWrite == /\ cw # -1 /\ rec' = cw /\ cw' = -1
              /\ UNCHANGED <<page, over, late, sels, calls, env>>
Cancel == /\ cancels < Cancels /\ k > 0 /\ ~Answered(k) /\ st[k] # "defer" /\ cw = -1 /\ over = "no"
          /\ canc' = [canc EXCEPT ![k] = TRUE] /\ cw' = rec /\ cancels' = cancels + 1
          /\ need' \in {need, TRUE}
          /\ UNCHANGED <<page, rec, over, late, sst, sf, card, k, st, copy, tgt, got, win, refusals, expiries, other>>

(* ---- EndSession, and another session ---- *)
EndCancel == /\ End /\ over = "no" /\ n > 0 /\ over' = "cancel"
             /\ canc' = IF k = 0 THEN canc ELSE [canc EXCEPT ![k] = TRUE]
             /\ UNCHANGED <<page, rec, cw, late, sels, k, st, copy, tgt, got, win, env>>
EndFlow == /\ over = "cancel" /\ over' = "flow"
           /\ IF cur # 0 /\ sess[cur] = "A" THEN CloseCur("session") /\ cur' = 0 ELSE UNCHANGED <<why, cur>>
           /\ UNCHANGED <<n, sess, used, buf, due, fired, rec, cw, late, sels, calls, env>>
EndDelete == /\ over = "flow" /\ over' = "yes" /\ UNCHANGED <<page, rec, cw, late, sels, calls, env>>
OtherSelects == /\ Other /\ ~other /\ other' = TRUE /\ n < Pages
                /\ CloseCur("taken") /\ n' = n + 1 /\ cur' = n + 1 /\ sess' = [sess EXCEPT ![n + 1] = "B"]
                /\ UNCHANGED <<used, buf, due, fired, sessn, sels, calls, cancels, refusals, expiries>>

\* A run may stop anywhere, so TLC reports no deadlock: SignsIn and WaitReturns say what must not get stuck.
Rest == UNCHANGED vars

Next ==
  \/ ReadOwn
  \/ \E p \in Sel : ReadEcho(p)
  \/ \E p \in Sel : Start(p)
  \/ \E p \in Sel : Write(p)
  \/ \E p \in Sel : Deliver(p)
  \/ SignIn
  \/ Refuse
  \/ TimeUp
  \/ \E f \in F : Fire(f)
  \/ Call
  \/ \E w \in W : Look(w)
  \/ \E w \in W : CtxDone(w)
  \/ \E w \in W : Take(w)
  \/ \E w \in W : Ended(w)
  \/ \E w \in W : PutBack(w)
  \/ \E w \in W : Check(w)
  \/ \E w \in W : Finish(w)
  \/ \E w \in W : Exchanged(w)
  \/ \E w \in W : Return(w)
  \/ \E w \in W : DeferRead(w)
  \/ DeferWrite
  \/ Cancel
  \/ EndCancel
  \/ EndFlow
  \/ EndDelete
  \/ OtherSelects
  \/ Rest

\* The echo, the cancel, the refusal, the clock, the end of the session and the other session may never come.
Fair ==
  /\ WF_vars(ReadOwn) /\ WF_vars(SignIn) /\ WF_vars(Call) /\ WF_vars(DeferWrite) /\ WF_vars(EndFlow) /\ WF_vars(EndDelete)
  /\ \A p \in Sel : WF_vars(Start(p)) /\ WF_vars(Write(p)) /\ WF_vars(Deliver(p))
  /\ \A f \in F : WF_vars(Fire(f))
  /\ \A w \in W : /\ WF_vars(Look(w)) /\ WF_vars(CtxDone(w) \/ Take(w) \/ Ended(w)) /\ WF_vars(PutBack(w) \/ Check(w))
                  /\ WF_vars(Finish(w)) /\ WF_vars(Exchanged(w)) /\ WF_vars(Return(w)) /\ WF_vars(DeferRead(w))
Spec == Init /\ [][Next]_vars /\ Fair

(* ---- properties ---- *)
TypeOK ==
  /\ cur \in 0..Pages /\ n \in 0..Pages /\ card \in 0..Pages /\ rec \in 0..Pages /\ cw \in -1..Pages
  /\ sess \in [F -> {"none", "A", "B"}] /\ used \in [F -> BOOLEAN] /\ buf \in [F -> {"none", "code", "error"}]
  /\ why \in [F -> {"none", "self", "taken", "done", "expired", "session"}]
  /\ st \in [W -> {"idle", "look", "wait", "took", "hold", "exchange", "ok", "fail", "gone", "defer", "done"}]
\* The one that has the port is the page that has not ended.
OnePage == \A f \in 1..n : (why[f] = "none") = (cur = f)
\* A page handed out and not used stays open until its time is over, its session ends or another session signs in.
HandedOutStaysOpen == \A f \in 1..n : why[f] # "none" /\ ~used[f] =>
  \/ why[f] = "expired" /\ due[f]
  \/ why[f] = "taken"
  \/ why[f] = "session" /\ sess[f] = "A" /\ over # "no"
\* A selection never gets a page that has been used, nor another session's.
GetsFreshPage == [][\A p \in Sel : sst[p] = "read" /\ sst'[p] = "started" => ~used[sf'[p]] /\ sess'[sf'[p]] = "A"]_vars
\* While a page is open, the person's answer is there for the next wait: a cancelled wait did not lose it.
AnswerKept == \A f \in 1..n : cur = f /\ used[f] =>
  buf[f] # "none" \/ \E w \in W : tgt[w] = f /\ st[w] \in {"took", "hold"}
\* A session that has ended has no page open, unless a selection was under way then.
EndFreesPort == over = "yes" /\ cur # 0 => sess[cur] = "B" \/ late
\* A wait on a page that has ended returns.
WaitReturns == \A w \in W : (st[w] = "wait" /\ why[tgt[w]] # "none") ~> st[w] # "wait"
\* A person who signs in on the page the card shows gets in, whatever order the answers came in.
SignsIn == <>win
\* Whatever is cancelled, refused or too late, the sign-in ends: the person is in, or a call fails (which denies it).
SignInEnds == <>(win \/ \E w \in W : st[w] = "fail")

(* ---- states the properties depend on ---- *)
BothAnswersOut == \E p, q \in Sel : p # q /\ sst[p] = "sent" /\ sst[q] = "sent"
SamePageTwice == \E p, q \in Sel : p # q /\ sf[p] # 0 /\ sf[p] = sf[q]
CancelledTookAnswer == \E w \in W : canc[w] /\ st[w] = "took"
OldCopyStored == rec # 0 /\ cur # 0 /\ sess[cur] = "A" /\ rec # cur /\ \A p \in Sel : sst[p] # "started"
GivenOutAgainAsTimerFired == \E f \in F : fired[f] /\ ~due[f] /\ cur = f
WaitReplaced == \E w \in W : st[w] = "wait" /\ why[tgt[w]] = "taken"
=============================================================================
