---------------------------- MODULE ReleaseChain ----------------------------
(***************************************************************************)
(* Who counts toward a release, and whether every accepted release is in   *)
(* public view (DESIGN.md D4, D8; FORMAT.md §4.1, §7.5, §9 monitor).       *)
(*                                                                         *)
(* The adversary controls CI, the workflows, the update server, the deploy *)
(* role, the ledger, the chat workspace and the bot token, holds its own   *)
(* CI signing key "ci", and holds signer key k3 (COMPROMISED = 1) or keys  *)
(* k2 and k3 (COMPROMISED = 2). Honest signers sign only the reviewed      *)
(* release "good". Signatures are files anyone can copy.                   *)
(*                                                                         *)
(* Trust: the root's keys k1..k3 hold the targets role (2-of-3). Targets   *)
(* v1 delegates the product to k1..k3 (2-of-3). Targets v2, which only     *)
(* two colluding signers would sign, delegates it to a new key "K" (1-of-1,*)
(* the adversary's). A client accepts a release under v1 or, if it exists, *)
(* under v2; the bundle carries both envelopes.                            *)
(*                                                                         *)
(* The log is append-only and honest: an entry under key k for a digest    *)
(* exists only if k signed it, but anyone may upload it, so the adversary  *)
(* chooses which entries exist. It also chooses where (if anywhere) each   *)
(* envelope is put in the ledger: at its own path ("path"), inside the     *)
(* attachments of some tagged bundle ("attach"), or nowhere ("none").      *)
(*                                                                         *)
(* The monitor raises a finding for an entry under a watched key that it   *)
(* cannot explain. An accepted release is SEEN when the monitor raises a   *)
(* finding, or the release's entry is under a watched key and the release  *)
(* is in the ledger at its own path (the public release record).           *)
(*                                                                         *)
(* Design switches (the recommended value first):                          *)
(*   LOG      "Counted": the verifier requires each envelope's entry under *)
(*            a key that counted toward its threshold. "Any": under any    *)
(*            key (e.g. the CI key). "None": no log check.                 *)
(*   SLACK    FALSE: a chat approval is never a signature. TRUE: an        *)
(*            "Approve" in the workspace counts as one signature.          *)
(*   WATCH    "Chain": the monitor walks the verified chain from the       *)
(*            ledger's paths and watches every delegated key. "Root": it   *)
(*            watches only the root's keys.                                *)
(*   EXPLAIN  "Path": an entry is explained only by a verified envelope at *)
(*            its own ledger path. "AnyTag": by any envelope under a tag,  *)
(*            attachments included.                                        *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS LOG, SLACK, WATCH, EXPLAIN, COMPROMISED

Humans == {"k1", "k2", "k3"}
Atk == IF COMPROMISED = 1 THEN {"k3", "K"} ELSE {"k2", "k3", "K"}
Stmts == {"good", "bad"}
CanSign(k, st) == k \in Atk \/ st = "good"
Places == {"path", "attach", "none"}
\* Targets v2 exists only if two root keys sign a delegation to K.
V2 == Cardinality(Atk \cap Humans) >= 2
RoleKeys(tv) == IF tv = 1 THEN Humans ELSE {"K"}
RoleThr(tv) == IF tv = 1 THEN 2 ELSE 1

VARIABLES f   \* history: [any, viaK, weak, unseen, bad]
vars == <<f>>

TypeOK == f \in [any : BOOLEAN, viaK : BOOLEAN, weak : BOOLEAN, unseen : BOOLEAN, bad : BOOLEAN]

Init == f = [any |-> FALSE, viaK |-> FALSE, weak |-> FALSE, unseen |-> FALSE, bad |-> FALSE]

LogOK(ks, e) == CASE LOG = "Counted" -> e \in ks
                  [] LOG = "Any"     -> e \in ks \cup {"ci"}
                  [] LOG = "None"    -> TRUE

\* An entry under key k for st exists only if k signed st ("ci" signs anything).
EntryExists(k, st) == k \in {"ci", "none"} \/ CanSign(k, st)

Explained(place) == IF EXPLAIN = "Path" THEN place = "path" ELSE place \in {"path", "attach"}

(* A client accepts statement st under targets version tv. ks: the release *)
(* signatures in the bundle; e: its log entry's key; rp: where the release *)
(* is put in the ledger; te, tp: the same for targets v2 (signed by the    *)
(* two colluding root keys).                                               *)
Accept(st, tv, ks, e, rp, te, tp) ==
  /\ tv = 2 => V2
  /\ ks \subseteq RoleKeys(tv) /\ \A k \in ks : CanSign(k, st)
  /\ Cardinality(ks) + (IF SLACK /\ tv = 1 THEN 1 ELSE 0) >= RoleThr(tv)
  /\ EntryExists(e, st) /\ LogOK(ks, e)
  /\ tv = 2 => (te \in (Atk \cap Humans) \cup {"ci", "none"} /\ LogOK(Atk \cap Humans, te))
  /\ LET v2Known == tv = 2 /\ WATCH = "Chain" /\ tp = "path"
         watched == Humans \cup (IF v2Known THEN {"K"} ELSE {})
         finding == \/ (e \in watched /\ ~Explained(rp))
                    \/ (tv = 2 /\ te \in watched /\ ~Explained(tp))
         seen == finding \/ (e \in watched /\ rp = "path")
     IN f' = [f EXCEPT !.any = TRUE, !.viaK = @ \/ tv = 2,
                       !.weak = @ \/ Cardinality(ks) < RoleThr(tv),
                       !.unseen = @ \/ ~seen,
                       !.bad = @ \/ st = "bad"]

Keys == Humans \cup {"K", "ci", "none"}   \* "none": nothing uploaded
Next == \E st \in Stmts, tv \in {1, 2}, ks \in SUBSET (Humans \cup {"K"}),
           e \in Keys, rp \in Places, te \in Keys, tp \in Places :
          Accept(st, tv, ks, e, rp, te, tp)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Every accepted release meets its role's threshold with distinct keys    *)
(* (a chat approval is not a key).                                         *)
ThresholdDistinctKeys == ~f.weak
(* E3 / D4: every accepted release is seen by the monitor: in the public   *)
(* release record under a watched key, or reported as a finding.           *)
AcceptedIsVisible == ~f.unseen
(* No release is accepted without an honest signer (fails if two collude). *)
NoBadAccepted == ~f.bad

(* Non-vacuity: check.py expects each to be violated. *)
WitnessNeverAccepted == ~f.any
WitnessNeverDelegated == ~f.viaK   \* with two colluders: a release under K is accepted
=============================================================================
