------------------------------ MODULE Freshness ------------------------------
(***************************************************************************)
(* Freshness without online keys (DESIGN.md D3, D10, D11; FORMAT.md §7.2,  *)
(* §7.3 steps 2-4).                                                        *)
(*                                                                         *)
(* One client, one product. Trust metadata (standing for root and targets, *)
(* which follow the same rules) has two versions:                          *)
(*   v1  keys {a, b, c}, threshold 2, expires at time 2 (compiled in)      *)
(*   v2  keys {a, c, d}, threshold 2: b was compromised and is revoked     *)
(* The adversary kept b and has since compromised c (one current key);     *)
(* it controls the update server, so it serves any bundle at any time,     *)
(* including one that never shows v2 (a freeze). Releases:                 *)
(*   old  sequence 1, floor 0, signed by a and c (honest, vulnerable)      *)
(*   fix  sequence 2, floor 2, signed by a and d (the security fix)        *)
(*   bad  sequence 3, signed by b and c (the adversary)                    *)
(* The client's clock is trusted. Time is discrete, 0..T.                  *)
(*                                                                         *)
(* Design switches (the recommended value first):                          *)
(*   EXPIRY     the verifier refuses metadata at or after its expiry.      *)
(*   STORE      the verifier stores the highest metadata version it        *)
(*              accepted and refuses older ones.                           *)
(*   FLOOR      the verifier stores the highest release floor and refuses  *)
(*              a lower sequence.                                          *)
(*   TIMESTAMP  FALSE: no online key. TRUE: the verifier also requires a   *)
(*              fresh timestamp signed by an online key, which the         *)
(*              operator (the adversary) holds and may stop signing.       *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS EXPIRY, STORE, FLOOR, TIMESTAMP, T

Versions == {1, 2}
Keys(v) == IF v = 1 THEN {"a", "b", "c"} ELSE {"a", "c", "d"}
Exp(v) == IF v = 1 THEN 2 ELSE T + 1
Revoked == {"b"}
Stmts == {"old", "fix", "bad"}
Honest == {"old", "fix"}
Seq(s) == CASE s = "old" -> 1 [] s = "fix" -> 2 [] s = "bad" -> 3
Floor(s) == IF s = "fix" THEN 2 ELSE 0
Signers(s) == CASE s = "old" -> {"a", "c"} [] s = "fix" -> {"a", "d"} [] s = "bad" -> {"b", "c"}
Max(x, y) == IF x > y THEN x ELSE y

VARIABLES
  now,    \* time
  seen,   \* highest metadata version accepted (FORMAT §7.2 state)
  floor,  \* highest release floor accepted (FORMAT §7.2 state)
  veto,   \* the operator stopped signing timestamps
  f       \* history: [fixed, frozenBad, belowFloor, rollback, revokedLate]

vars == <<now, seen, floor, veto, f>>

TypeOK ==
  /\ now \in 0..T /\ seen \in Versions /\ floor \in 0..2 /\ veto \in BOOLEAN
  /\ f \in [fixed : BOOLEAN, frozenBad : BOOLEAN, belowFloor : BOOLEAN,
            rollback : BOOLEAN, revokedLate : BOOLEAN]

Init ==
  /\ now = 0 /\ seen = 1 /\ floor = 0 /\ veto = FALSE
  /\ f = [fixed |-> FALSE, frozenBad |-> FALSE, belowFloor |-> FALSE,
          rollback |-> FALSE, revokedLate |-> FALSE]

(* What the signers' keys, the client's own state and its clock decide.    *)
HumanOK(s, v) ==
  /\ EXPIRY => now < Exp(v)
  /\ STORE => v >= seen
  /\ FLOOR => Seq(s) >= floor
  /\ Cardinality(Signers(s) \cap Keys(v)) >= 2
Verify(s, v) == HumanOK(s, v) /\ (TIMESTAMP => ~veto)

Accept(s, v) ==
  /\ Verify(s, v)
  /\ seen' = Max(seen, v) /\ floor' = Max(floor, Floor(s))
  /\ f' = [f EXCEPT !.fixed = @ \/ s = "fix",
                    !.frozenBad = @ \/ s = "bad",
                    !.belowFloor = @ \/ Seq(s) < floor,
                    !.rollback = @ \/ v < seen,
                    !.revokedLate = @ \/ (Revoked \cap Signers(s) \cap Keys(v) # {} /\ now >= Exp(1))]
  /\ UNCHANGED <<now, veto>>

Veto ==
  /\ TIMESTAMP /\ ~veto /\ veto' = TRUE
  /\ UNCHANGED <<now, seen, floor, f>>

Tick ==
  /\ now < T /\ now' = now + 1
  /\ UNCHANGED <<seen, floor, veto, f>>

Next == (\E s \in Stmts, v \in Versions : Accept(s, v)) \/ Veto \/ Tick

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* D11: never below the highest floor accepted before.                     *)
NoRollbackBelowFloor == ~f.belowFloor
(* Never under older trust metadata than accepted before.                  *)
NoTrustRollback == ~f.rollback
(* A revoked key counts, for a client that never saw the revocation, only  *)
(* until the metadata that listed it expires.                              *)
RevocationBounded == ~f.revokedLate
(* D3: whatever the signers signed and the client's own state and clock    *)
(* allow is accepted; no key held by the operator can veto it.             *)
SignersSuffice == \A s \in Honest, v \in Versions : HumanOK(s, v) => Verify(s, v)

(* Non-vacuity and the residual window: check.py expects each violated.    *)
WitnessNeverFixed == ~f.fixed
\* A frozen client does accept the adversary's release (b and c under v1)
\* before v1 expires: expiry bounds the window, it does not close it.
WitnessFrozenClientWindow == ~f.frozenBad
=============================================================================
