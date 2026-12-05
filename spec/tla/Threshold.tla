------------------------------ MODULE Threshold ------------------------------
(***************************************************************************)
(* Thresholds counted by holder, and the holder rules for root changes     *)
(* (FORMAT.md §3, §3.1, §5.2, §7.3 steps 2.4-2.5 and 3; DESIGN.md D1, D7,  *)
(* D16; CEREMONY §6).                                                      *)
(*                                                                         *)
(* People A, B, C, and D (who may join), and G, the break-glass key (a     *)
(* rootOnly holder kept by two custodians who are not signers). The        *)
(* trusted root R1 has the registry                                        *)
(*     A {a1}   B {b1}   C {c1, c2}   G {g}                                *)
(* (holder ids A, B, B2, C, D, G; an empty set is an absent holder), with  *)
(* threshold THRESH (2) of holders for the root role (every holder) and    *)
(* for the release role (every holder but G). A also holds a2, a second    *)
(* device not yet enrolled; B holds spares b2 and b3; D holds d1. If C     *)
(* retires c2 and is honest, it hands the device to D. The adversary       *)
(* generates its own keys ("x") and holds:                                 *)
(*   ADV = "Holder"   both of C's keys (c1, c2);                           *)
(*   ADV = "Key"      one compromised key, c1 (C still holds c2);          *)
(*   ADV = "Collude"  c1, c2 and b1: two holders.                          *)
(* Key c1 is also listed under a second key id (DuplicateKeyIds).          *)
(*                                                                         *)
(* Candidate root changes (registries; Reg below):                         *)
(*   addA A{a1,x}; shareB C{c1,b1}; three C{c1,c2,x}; popA2 C{c1,a2};      *)
(*   replC2 C{c1,x}; addA2 A{a1,a2} (honest); newD D{d1} (a new signer);   *)
(*   recB B{b2} marked, recBnm unmarked, recB2 B{b3} marked (B lost b1,    *)
(*   then b2); recAx A{x} marked (A lost nothing); renB B renamed B2{b2};  *)
(*   dropC2 C{c1} then newDc2 D{c2} (c2 leaves C and returns under D);     *)
(*   rotA A{a2} (A retires a1, which consents); dropB (B leaves), then     *)
(*   reBd B{d1} (D under B's old id) or reBx B{x}.                         *)
(* First registry from R0: R1 (honest), reg1merge A{a1,c1} with C gone,    *)
(* reg1x A{a1,x}, reg1share c1 under both C and D.                         *)
(*                                                                         *)
(* With FIRSTREG the client instead trusts a legacy root R0 without a      *)
(* registry, keys a1, b1, c1, g (one per person; c1 the adversary's), and  *)
(* the first root change introduces the registry.                          *)
(*                                                                         *)
(* The operator drafts every root change; at most two are accepted. An     *)
(* honest person approves a root change when                               *)
(*   (1) every holder that contains one of their keys contains only their  *)
(*       keys (their own entry), and no key they hold is dropped unless    *)
(*       they retire it;                                                   *)
(*   (2) every new holder is one person's: D, admitted at a ceremony, or a *)
(*       person whose old holder is removed and who lost all its keys;     *)
(*   (3) not for the first registry: every holder marked "recovery"        *)
(*       belongs to a person who lost all its keys, and the new keys are   *)
(*       that person's (checked on the recovery call).                     *)
(* Other key additions to an existing holder are approved on trust: people *)
(* cannot tell other people's key bytes apart, so the consent rule is what *)
(* protects them. For the first registry each legacy key's person checks   *)
(* only their own entry and new signers. Honest people sign with the keys  *)
(* they hold that the old root lists or that the new root lists under      *)
(* them. G signs a root change only on the request of an honest person who *)
(* approves it, and, where it may sign releases, only releases an honest   *)
(* person approved.                                                        *)
(*                                                                         *)
(* Design switches (the recommended value first):                          *)
(*   THRESH    2. 1: one holder is enough.                                 *)
(*   COUNT     "Holders": distinct holders of the signed points. "Points": *)
(*             distinct points. "KeyIds": distinct key ids. "Sigs":        *)
(*             signature entries (each may be repeated).                   *)
(*   SHARED    no point is under two holders.                              *)
(*   MAX2      no holder has more than two points.                         *)
(*   POP       proof of possession: every new point signs the root change. *)
(*   CONSENT   a holder gaining a point needs a signature by one of its    *)
(*             old points, or a recovery (all its points replaced).        *)
(*   MARKER    a recovery must carry the holder's "recovery" marker.       *)
(*   FRESH     the marker excuses consent only if the old root did not     *)
(*             already mark that holder.                                   *)
(*   RENAME    a root may not remove one holder and add another.           *)
(*   HISTORY   a point is only ever under one holder id, across every root *)
(*             the client walked (not only consecutive ones).              *)
(*   IDREUSE   a holder id, once removed, never reappears.                 *)
(*   BG        FALSE: G is rootOnly. TRUE: G may also sign releases.       *)
(*   DUPDELEG  FALSE: a targets document that delegates the product twice  *)
(*             is invalid (FORMAT §5.2). TRUE: the first matching role is  *)
(*             effective; the adversary's draft puts a role {c1},          *)
(*             threshold 1, in front of the honest one.                    *)
(*   FR        the first-registry rule (with FIRSTREG): "Pinned": every    *)
(*             legacy key is kept, each in its own holder, and signs.      *)
(*             "Mixed": consent only for a holder that groups a legacy key *)
(*             with a new one. "None": no consent check.                   *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS THRESH, COUNT, SHARED, MAX2, POP, CONSENT, MARKER, FRESH, RENAME, HISTORY, IDREUSE,
          BG, DUPDELEG, FIRSTREG, FR, ADV

Points == {"a1", "a2", "b1", "b2", "b3", "c1", "c2", "d1", "g", "x"}
Hs == {"A", "B", "B2", "C", "D", "G"}
People == {"A", "B", "C", "D"}
Owner(p) == CASE p \in {"a1", "a2"} -> "A" [] p \in {"b1", "b2", "b3"} -> "B"
              [] p \in {"c1", "c2"} -> "C" [] p = "d1" -> "D" [] p = "g" -> "G"
              [] p = "x" -> "adv"
Adv == CASE ADV = "Holder" -> {"c1", "c2", "x"}
         [] ADV = "Key"    -> {"c1", "x"}
         [] ADV = "Collude" -> {"b1", "c1", "c2", "x"}
HonestPeople == CASE ADV = "Holder" -> {"A", "B", "D"} [] ADV = "Key" -> {"A", "B", "C", "D"}
                  [] ADV = "Collude" -> {"A", "D"}
DuplicateKeyIds == {"c1"}   \* points listed under two key ids

Mk(a, bb, b2, c, d, g) ==
  [h \in Hs |-> CASE h = "A" -> a [] h = "B" -> bb [] h = "B2" -> b2
                  [] h = "C" -> c [] h = "D" -> d [] h = "G" -> g]
FirstNames == {"R1", "reg1merge", "reg1x", "reg1share"}
Names == {"R1", "addA", "shareB", "three", "popA2", "addA2", "recB", "recBnm", "recAx",
          "newD", "renB", "dropC2", "newDc2", "recB2", "replC2", "rotA", "dropB", "reBd", "reBx"}
Reg(n) ==
  CASE n = "R0"        -> Mk({"a1"}, {"b1"}, {}, {"c1"}, {}, {"g"})
    [] n = "R1"        -> Mk({"a1"}, {"b1"}, {}, {"c1", "c2"}, {}, {"g"})
    [] n = "reg1merge" -> Mk({"a1", "c1"}, {"b1"}, {}, {}, {}, {"g"})  \* C's legacy key under A
    [] n = "reg1x"     -> Mk({"a1", "x"}, {"b1"}, {}, {"c1"}, {}, {"g"})
    [] n = "reg1share" -> Mk({"a1"}, {"b1"}, {}, {"c1"}, {"c1"}, {"g"})  \* c1 under C and D
    [] n = "addA"      -> Mk({"a1", "x"}, {"b1"}, {}, {"c1", "c2"}, {}, {"g"})
    [] n = "shareB"    -> Mk({"a1"}, {"b1"}, {}, {"c1", "b1"}, {}, {"g"})
    [] n = "three"     -> Mk({"a1"}, {"b1"}, {}, {"c1", "c2", "x"}, {}, {"g"})
    [] n = "popA2"     -> Mk({"a1"}, {"b1"}, {}, {"c1", "a2"}, {}, {"g"})
    [] n = "addA2"     -> Mk({"a1", "a2"}, {"b1"}, {}, {"c1", "c2"}, {}, {"g"})
    [] n = "recB"      -> Mk({"a1"}, {"b2"}, {}, {"c1", "c2"}, {}, {"g"})
    [] n = "recBnm"    -> Mk({"a1"}, {"b2"}, {}, {"c1", "c2"}, {}, {"g"})
    [] n = "recAx"     -> Mk({"x"}, {"b1"}, {}, {"c1", "c2"}, {}, {"g"})
    [] n = "newD"      -> Mk({"a1"}, {"b1"}, {}, {"c1", "c2"}, {"d1"}, {"g"})
    [] n = "renB"      -> Mk({"a1"}, {}, {"b2"}, {"c1", "c2"}, {}, {"g"})   \* B renamed B2
    [] n = "dropC2"    -> Mk({"a1"}, {"b1"}, {}, {"c1"}, {}, {"g"})
    [] n = "newDc2"    -> Mk({"a1"}, {"b1"}, {}, {"c1"}, {"c2"}, {"g"})
    [] n = "recB2"     -> Mk({"a1"}, {"b3"}, {}, {"c1", "c2"}, {}, {"g"})
    [] n = "replC2"    -> Mk({"a1"}, {"b1"}, {}, {"c1", "x"}, {}, {"g"})   \* c1 consents for C
    [] n = "rotA"      -> Mk({"a2"}, {"b1"}, {}, {"c1", "c2"}, {}, {"g"})  \* A retires a1 for a2
    [] n = "dropB"     -> Mk({"a1"}, {}, {}, {"c1", "c2"}, {}, {"g"})        \* B leaves
    [] n = "reBd"      -> Mk({"a1"}, {"d1"}, {}, {"c1", "c2"}, {}, {"g"})  \* D under B's old id
    [] n = "reBx"      -> Mk({"a1"}, {"x"}, {}, {"c1", "c2"}, {}, {"g"})   \* B's id, adversary key
Marked(n) == CASE n \in {"recB", "recB2"} -> {"B"} [] n = "recAx" -> {"A"} [] OTHER -> {}
Retired(n) == CASE n = "dropC2" -> {"c2"} [] n = "rotA" -> {"a1"} [] n = "dropB" -> {"b1"}
                 [] OTHER -> {}
AllPts(r) == UNION {r[h] : h \in Hs}
RolePts(r, hs) == UNION {r[h] : h \in hs}
HoldersOf(r, hs, pts) == {h \in hs : r[h] \cap pts # {}}
ReleaseHolders == IF BG THEN Hs ELSE Hs \ {"G"}

Count(r, hs, pts) ==
  CASE COUNT = "Holders" -> Cardinality(HoldersOf(r, hs, pts))
    [] COUNT = "Points"  -> Cardinality(pts)
    [] COUNT = "KeyIds"  -> Cardinality(pts) + Cardinality(pts \cap DuplicateKeyIds)
    [] COUNT = "Sigs"    -> 2 * Cardinality(pts)

VARIABLES
  reg,     \* the client's trusted root (registry name)
  steps,   \* root changes accepted
  lostB,   \* 0; 1: B lost b1; 2: B also lost b2
  handed,  \* C retired c2 and handed the device to D
  seen,    \* every <<point, holder, owner>> in the roots the client walked
  f        \* history

vars == <<reg, steps, lostB, handed, seen, f>>

Flags == [rootWeak : BOOLEAN, unmarked : BOOLEAN]
TypeOK ==
  /\ reg \in Names \cup FirstNames \cup {"R0"} /\ steps \in 0..2 /\ lostB \in 0..2
  /\ handed \in BOOLEAN /\ seen \subseteq Points \X Hs \X (People \cup {"G", "adv"}) /\ f \in Flags


CurOwner(p) == IF p = "c2" /\ handed THEN "D" ELSE Owner(p)
Mine(y) == {p \in Points : CurOwner(p) = y}
Pairs(r) == {<<p, h, CurOwner(p)>> : <<p, h>> \in {e \in Points \X Hs : e[1] \in r[e[2]]}}

Init ==
  /\ reg = IF FIRSTREG THEN "R0" ELSE "R1"
  /\ steps = 0 /\ lostB = 0 /\ handed = FALSE
  /\ seen = IF FIRSTREG THEN {} ELSE Pairs(Reg("R1"))
  /\ f = [rootWeak |-> FALSE, unmarked |-> FALSE]

IsLost(p) == (p = "b1" /\ lostB >= 1) \/ (p = "b2" /\ lostB >= 2)
Held(y) == {p \in Mine(y) : p \notin Adv /\ ~IsLost(p)}
Party(p) == IF p \in Adv THEN (IF ADV = "Collude" /\ p = "b1" THEN "advB" ELSE "adv")
            ELSE CurOwner(p)
\* Owners none of whose keys the adversary holds (in Key mode C is excluded:
\* its compromised c1 can consent for C, and the adversary already counts as C).
HonestOwners == {y \in HonestPeople : Mine(y) \cap Adv = {}} \cup {"G"}
Legacy(r) == r = "R0"

Approve(y, r, n) ==
  LET R == Reg(r)
      P == Reg(n)
  IN
  /\ \A h \in Hs : P[h] \cap Mine(y) # {} => P[h] \subseteq Mine(y)
  /\ (Held(y) \cap AllPts(R)) \ Retired(n) \subseteq AllPts(P)
  /\ P["G"] = R["G"]   \* the break-glass entry is checked at the ceremony like one's own
  /\ \A h \in Hs : (R[h] = {} /\ P[h] # {} /\ P[h] \cap AllPts(R) = {}) =>
       \E z \in People : P[h] \subseteq Mine(z) /\
         (z = "D" \/ \E h0 \in Hs : R[h0] # {} /\ R[h0] \subseteq Mine(z) /\ P[h0] = {}
                                    /\ Held(z) \cap R[h0] = {})
  /\ ~Legacy(r) =>
       \A h \in Hs : (R[h] # {} /\ P[h] # {} /\ P[h] \cap R[h] = {} /\ h \in Marked(n)) =>
         \E z \in People : R[h] \subseteq Mine(z) /\ Held(z) \cap R[h] = {} /\ P[h] \subseteq Mine(z)

Approvers(r, n) == {y \in HonestPeople : Approve(y, r, n)}
HonestRootSigners(r, n) ==
  (UNION {Held(y) \cap (AllPts(Reg(r)) \cup (Mine(y) \cap AllPts(Reg(n)))) : y \in Approvers(r, n)})
  \cup (IF Approvers(r, n) # {} THEN {"g"} ELSE {})

Gains(R, P) == {h \in Hs : R[h] # {} /\ P[h] \ R[h] # {}}
Fresh(r, n) == Marked(n) \ Marked(r)

Rules(r, n, pts) ==
  LET R == Reg(r)
      P == Reg(n)
      LP == AllPts(R)
  IN
  /\ (IF Legacy(r) THEN Cardinality(pts \cap LP) ELSE Count(R, Hs, pts \cap LP)) >= THRESH
  /\ Count(P, Hs, pts \cap AllPts(P)) >= THRESH
  /\ SHARED => \A h1, h2 \in Hs : h1 # h2 => P[h1] \cap P[h2] = {}
  /\ MAX2 => \A h \in Hs : Cardinality(P[h]) <= 2
  /\ POP => AllPts(P) \ LP \subseteq pts
  /\ HISTORY => \A e \in seen : \A h \in Hs : e[1] \in P[h] => e[2] = h
  /\ IDREUSE => \A h \in Hs : (R[h] = {} /\ P[h] # {}) => \A e \in seen : e[2] # h
  /\ IF Legacy(r)
       THEN CASE FR = "Pinned" -> /\ LP \subseteq AllPts(P)
                                  /\ \A h \in Hs : Cardinality(P[h] \cap LP) <= 1
                                  /\ LP \subseteq pts
              [] FR = "Mixed"  -> \A h \in Hs : (P[h] \cap LP # {} /\ P[h] \ LP # {})
                                                 => P[h] \cap LP \cap pts # {}
              [] FR = "None"   -> TRUE
       ELSE /\ \A h \in Hs : R[h] \cap AllPts(P) \subseteq P[h]      \* no moves
            /\ RENAME => ~((\E h \in Hs : R[h] # {} /\ P[h] = {}) /\ (\E h \in Hs : R[h] = {} /\ P[h] # {}))
            /\ CONSENT => \A h \in Gains(R, P) :
                 R[h] \cap pts # {}
                 \/ (/\ MARKER => h \in Marked(n)
                     /\ FRESH => h \notin Marked(r)
                     /\ P[h] \cap R[h] = {})

\* A key change nobody consented to that is not shown by a fresh recovery
\* marker: per holder id, and per person (which also catches renames).
Unmarked(r, n, pts) ==
  LET R == Reg(r)
      P == Reg(n)
  IN
  \/ \E h \in Gains(R, P) : R[h] \cap pts = {} /\ h \notin Fresh(r, n)
  \/ \E y \in People :
       LET old == Mine(y) \cap AllPts(R)
           new == (Mine(y) \cap AllPts(P)) \ old
       IN old # {} /\ new # {} /\ old \cap pts = {} /\ ~\E h \in Fresh(r, n) : new \subseteq P[h]

RootChange(n, hpts) ==
  LET pts == Adv \cup hpts IN
  /\ Rules(reg, n, pts)
  /\ reg' = n /\ steps' = steps + 1
  /\ handed' = (handed \/ (n = "dropC2" /\ "c2" \notin Adv))
  /\ seen' = seen \cup Pairs(Reg(n))
  /\ f' = [f EXCEPT !.rootWeak = @ \/ Cardinality({Party(p) : p \in pts \cap AllPts(Reg(reg))}) < 2,
                    !.unmarked = @ \/ Unmarked(reg, n, pts)]
  /\ UNCHANGED lostB

(* Releases do not change state, so the release properties are state       *)
(* predicates over every release the adversary could get accepted now.     *)
RelSigners(st) == Adv \cup (IF st = "good" THEN (UNION {Held(y) : y \in HonestPeople}) \cup {"g"} ELSE {})
RoleHs(role) == IF role = "normal" THEN ReleaseHolders ELSE HoldersOf(Reg(reg), Hs, {"c1"})
RoleP(role) == IF role = "normal" THEN RolePts(Reg(reg), ReleaseHolders) ELSE {"c1"}
RoleThr(role) == IF role = "normal" THEN THRESH ELSE 1
Roles == IF DUPDELEG THEN {"normal", "hidden"} ELSE {"normal"}
ReleaseOK(st, role, pts) == ~Legacy(reg) /\ Count(Reg(reg), RoleHs(role), pts) >= RoleThr(role)
Releasable(st) == {<<role, pts>> \in Roles \X SUBSET Points :
                     pts \subseteq RoleP(role) \cap RelSigners(st) /\ ReleaseOK(st, role, pts)}
WeakRelease == \E st \in {"good", "bad"} : \E rp \in Releasable(st) :
                 Cardinality({Party(p) : p \in rp[2]} \ {"G"}) < 2

Lose ==
  /\ \/ lostB = 0
     \/ lostB = 1 /\ "b2" \in AllPts(Reg(reg))
  /\ steps < 2 /\ lostB' = lostB + 1
  /\ UNCHANGED <<reg, steps, handed, seen, f>>

Next ==
  \/ Lose
  \/ /\ steps < 2
     /\ \E n \in (IF Legacy(reg) THEN FirstNames ELSE Names) \ {reg} :
          \E hpts \in SUBSET HonestRootSigners(reg, n) : RootChange(n, hpts)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Every accepted release was signed by keys of at least two distinct      *)
(* people, and every accepted root change by keys of the old root of at    *)
(* least two distinct parties (G counts there, and only there). The        *)
(* adversary is one party, or two when two signers collude.                *)
ThresholdDistinctHolders == ~WeakRelease /\ ~f.rootWeak
(* A holder named for an honest person, or holding one of its keys, holds  *)
(* only that person's keys: the adversary never gets a key enrolled under  *)
(* an honest holder, and an honest key never counts for another holder.    *)
IdsOf(y) == CASE y = "B" -> {"B", "B2"} [] OTHER -> {y}
NoKeyUnderHonestHolder ==
  \A y \in HonestOwners, h \in Hs :
    (h \in IdsOf(y) \/ Reg(reg)[h] \cap Mine(y) # {}) => Reg(reg)[h] \subseteq Mine(y)
(* No holder of the trusted root has more than two keys.                   *)
AtMostTwoKeys == \A h \in Hs : Cardinality(Reg(reg)[h]) <= 2
(* A root change that gives a holder (or a person) a key without consent   *)
(* carries a fresh recovery marker, which every diff and the monitor show. *)
RecoveryMarked == ~f.unmarked
(* A point is only ever under one holder id in the roots the client        *)
(* walked, so every past signature keeps its holder.                       *)
KeyStaysWithHolder == \A p \in Points : Cardinality({e[2] : e \in {e \in seen : e[1] = p}}) <= 1
(* A holder id that ever denoted an honest person denotes only that person *)
(* in every root the client walked, so a reader never mistakes a newcomer  *)
(* (or the adversary) for someone who left.                                *)
HolderIdSamePerson ==
  \A h \in Hs : LET owners == {e[3] : e \in {e \in seen : e[2] = h}} IN
                 owners \cap HonestOwners # {} => Cardinality(owners) = 1
(* No release is accepted without an honest signer (fails if two collude). *)
NoBadAccepted == Releasable("bad") = {}

(* Non-vacuity: check.py expects each to be violated. *)
WitnessNeverAccepted == Releasable("good") = {}
WitnessNoSecondKey == reg # "addA2"
WitnessNoRecovery == reg # "recB"
WitnessNoNewHolder == reg # "newD"
WitnessNoSecondRootChange == steps < 2
WitnessNoFirstRegistry == reg = "R0"
WitnessNoKeyRotation == reg # "rotA"     \* consent by the key being retired
WitnessNoLeaver == reg # "dropB"
=============================================================================
