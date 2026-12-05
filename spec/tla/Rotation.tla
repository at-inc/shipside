------------------------------ MODULE Rotation ------------------------------
(***************************************************************************)
(* Root rotation (DESIGN.md D13; FORMAT.md §7.3 step 2).                   *)
(*                                                                         *)
(* The client trusts root R1 = {a, b, c}, threshold 2. Candidate version-2 *)
(* roots:                                                                  *)
(*   R2  {a, b, d}, threshold 2: the intended rotation (c replaced by d).  *)
(*       a and b sign it, and so does d's holder.                          *)
(*   RL  {a, u, v}, threshold 2: the intended rotation with keys nobody    *)
(*       holds (copied wrong, or the hardware was lost before the root     *)
(*       was signed). a and b sign it, not noticing; u, v cannot sign.     *)
(*   RA  {x}, threshold 1: the adversary's own key.                        *)
(* The adversary holds c and x (COMPROMISED = 1), or b, c and x            *)
(* (COMPROMISED = 2), and uploads the log entry under a key it chooses     *)
(* among those the verifier would accept. The monitor watches the keys of  *)
(* the roots it knows, starting from R1: a rotation is visible when its    *)
(* entry is under an R1 key.                                               *)
(*                                                                         *)
(* Design switches (the recommended value first):                          *)
(*   NEED    "Both": old root's threshold and the new root's own (TUF      *)
(*           5.3.4, 5.3.5). "Old": old only. "New": new only.              *)
(*   LOGKEY  "Old": the entry must be under a key counted by the old-root  *)
(*           check (FORMAT §7.3 step 2.5). "Any": under any counted key    *)
(*           of either check, including one only the new root lists.       *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS NEED, LOGKEY, COMPROMISED

Roots == {"R1", "R2", "RL", "RA"}
Keys(r) == CASE r = "R1" -> {"a", "b", "c"} [] r = "R2" -> {"a", "b", "d"}
             [] r = "RL" -> {"a", "u", "v"} [] r = "RA" -> {"x"}
Thr(r) == IF r = "RA" THEN 1 ELSE 2
AllKeys == {"a", "b", "c", "d", "u", "v", "x"}
Held == {"a", "b", "c", "d", "x"}
Atk == IF COMPROMISED = 1 THEN {"c", "x"} ELSE {"b", "c", "x"}
Signs(k, r) == k \in Atk \/ (k \in {"a", "b"} /\ r \in {"R2", "RL"}) \/ (k = "d" /\ r = "R2")

Counted(by, r) == {k \in Keys(by) : Signs(k, r)}
OldOK(r) == Cardinality(Counted("R1", r)) >= Thr("R1")
NewOK(r) == Cardinality(Counted(r, r)) >= Thr(r)
CountedOld(r) == IF NEED \in {"Both", "Old"} THEN Counted("R1", r) ELSE {}
CountedNew(r) == IF NEED \in {"Both", "New"} THEN Counted(r, r) ELSE {}
EntryKeys(r) == IF LOGKEY = "Old" THEN CountedOld(r) ELSE CountedOld(r) \cup CountedNew(r)

VARIABLES
  root,   \* the client's trusted root
  entry   \* the key of the log entry for the root it rotated to

vars == <<root, entry>>

TypeOK == root \in Roots /\ entry \in AllKeys \cup {"none"}

Init == root = "R1" /\ entry = "none"

Rotate(r, k) ==
  /\ root = "R1" /\ r # "R1"
  /\ NEED \in {"Both", "Old"} => OldOK(r)
  /\ NEED \in {"Both", "New"} => NewOK(r)
  /\ k \in EntryKeys(r)
  /\ root' = r /\ entry' = k

Next == \E r \in Roots, k \in AllKeys : Rotate(r, k)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* The adversary never controls the trusted root (fails if two collude).   *)
NoRootTakeover == root # "RA"
(* The trusted root's keys can still meet its threshold, so later roots    *)
(* and targets can be signed (no permanent lockout).                       *)
NoLockout == Cardinality(Keys(root) \cap Held) >= Thr(root)
(* Every rotation is in the log under a key the monitor already watches.   *)
RootChangesVisible == root # "R1" => entry \in Keys("R1")

(* Non-vacuity: check.py expects it to be violated. *)
WitnessNeverRotated == root # "R2"
=============================================================================
