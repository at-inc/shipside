----------------------------- MODULE KeyForward -----------------------------
(***************************************************************************)
(* Handing secrets to a release (DESIGN.md D14; FORMAT.md §6               *)
(* `predecessors`, `sequence`, `custom`). Ports invariants E1-E3 and L5    *)
(* of the vault design, generalised from that enclave to any product:      *)
(*   E2  an enclave forwards its service keys only to a successor that is  *)
(*       threshold-signed, logged under a counted signer, lists the giver  *)
(*       as predecessor, has a greater sequence, and attests (fresh        *)
(*       attestation bound to the statement) to the statement's            *)
(*       measurements;                                                     *)
(*   L5  a client seals (or installs) only after the same test, with its   *)
(*       floor in place of the predecessor and sequence checks;            *)
(*   E1  secrets reach no code the signers did not approve for now, and    *)
(*   E3  when two colluding signers approve bad code, it is in public view.*)
(*                                                                         *)
(* The giver runs release "cur", sequence 1; the client has accepted it    *)
(* (floor 1). The operator (the adversary) boots instances of any image:   *)
(*   new  the next reviewed build;                                         *)
(*   old  an earlier release (sequence 0, no predecessors), signed and     *)
(*        logged long ago, since found vulnerable;                         *)
(*   bad  the adversary's own code.                                        *)
(* and presents any statement [img, pred, seq]: pred = lists the giver.    *)
(* Honest signers approve a statement exactly when its image is "new":     *)
(* CI drafts `predecessors` and `sequence`, and this model deliberately    *)
(* does not credit the signer tools' own order checks (FORMAT §8.2 item   *)
(* 2), so the giver's checks must hold on their own. The adversary         *)
(* holds one signer key (COMPROMISED = 1) or two. It chooses whether a log *)
(* entry under a counted signer exists ("up"); the old release's does.     *)
(* Attestation is honest: it reports the image the instance really runs.   *)
(*                                                                         *)
(* Design switches (the recommended value first):                          *)
(*   PRED      the giver checks the statement lists it as predecessor.     *)
(*   SEQ       the giver checks the sequence is greater than its own.      *)
(*   BIND      giver and client check the attestation is bound to the      *)
(*             statement and its measurements equal the statement's.       *)
(*   LOGCHECK  giver and client require the log entry.                     *)
(*   FLOOR     the client requires sequence >= its floor.                  *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS PRED, SEQ, BIND, LOGCHECK, FLOOR, COMPROMISED

Imgs == {"new", "old", "bad"}
GiverSeq == 1
ClientFloor == 1
Stmt == [img : Imgs, pred : BOOLEAN, seq : 0..2]
OldStmt == [img |-> "old", pred |-> FALSE, seq |-> 0]

Signed(s) == s = OldStmt \/ s.img = "new" \/ COMPROMISED >= 2
Logged(s, up) == Signed(s) /\ (up \/ s = OldStmt)

VARIABLES f   \* history flags
vars == <<f>>

Flags == [fwdNew : BOOLEAN, sealNew : BOOLEAN, e2 : BOOLEAN, l5 : BOOLEAN,
          secret : BOOLEAN, silent : BOOLEAN]
TypeOK == f \in Flags

Init == f = [fwdNew |-> FALSE, sealNew |-> FALSE, e2 |-> FALSE, l5 |-> FALSE,
             secret |-> FALSE, silent |-> FALSE]

(* Secrets reached image i under statement s. *)
Reached(s, i, up) ==
  [secret |-> i \in {"old", "bad"},
   silent |-> i = "bad" /\ ~(Logged(s, up) /\ s.img = "bad")]

(* The giver (an enclave of release cur) forwards its keys to instance i.  *)
Forward(s, i, up) ==
  /\ Signed(s)
  /\ LOGCHECK => Logged(s, up)
  /\ PRED => s.pred
  /\ SEQ => s.seq > GiverSeq
  /\ BIND => i = s.img
  /\ LET r == Reached(s, i, up) IN
     f' = [f EXCEPT !.fwdNew = @ \/ i = "new",
                    !.e2 = @ \/ ~(Logged(s, up) /\ s.pred /\ s.seq > GiverSeq /\ i = s.img),
                    !.secret = @ \/ r.secret, !.silent = @ \/ r.silent]

(* A client seals its secrets to (or installs) instance i.                 *)
Seal(s, i, up) ==
  /\ Signed(s)
  /\ LOGCHECK => Logged(s, up)
  /\ BIND => i = s.img
  /\ FLOOR => s.seq >= ClientFloor
  /\ LET r == Reached(s, i, up) IN
     f' = [f EXCEPT !.sealNew = @ \/ i = "new",
                    !.l5 = @ \/ ~(Logged(s, up) /\ i = s.img /\ s.seq >= ClientFloor),
                    !.secret = @ \/ r.secret, !.silent = @ \/ r.silent]

Next == \E s \in Stmt, i \in Imgs, up \in BOOLEAN : Forward(s, i, up) \/ Seal(s, i, up)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* E2: keys go only to a proper successor.                                 *)
ForwardOnlyToSuccessor == ~f.e2
(* L5: a client seals only after the release test and its floor.           *)
SealOnlyAfterReleaseTest == ~f.l5
(* E1: no secret reaches the adversary's code or a superseded release      *)
(* (fails if two signers collude).                                         *)
SecretsOnlyInCurrentCode == ~f.secret
(* E1/E3: if the adversary's code gets secrets, a statement for exactly    *)
(* that code is in the log under a counted signer: the monitor sees it.    *)
BadCodeOnlyInPublic == ~f.silent

(* Non-vacuity: check.py expects each to be violated. *)
WitnessNeverForwarded == ~f.fwdNew
WitnessNeverSealed == ~f.sealNew
=============================================================================
