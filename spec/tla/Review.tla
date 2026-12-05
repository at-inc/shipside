------------------------------- MODULE Review -------------------------------
(***************************************************************************)
(* The range a signer reviews (DESIGN.md D2; FORMAT.md §6, §8.1, §8.2      *)
(* items 2-3).                                                             *)
(*                                                                         *)
(* Two releases are published: r1 built from commit b (sequence 1) and the *)
(* newest, r2, built from p (sequence 2), which added a security fix. The  *)
(* operator (the adversary) drafts the next statement, so it chooses       *)
(* `commit` (y), `previousCommit` (x) and the predecessor it lists (q),    *)
(* and it may hide r2 from the ledger. A signer reviews the compare view   *)
(* x...y, which, like GitHub's three-dot compare, shows the changes from   *)
(* the merge base of x and y to y. Each commit's tree is a set of changes: *)
(*                                                                         *)
(*     b {}  --  p {fix}  --  h {fix, feat}           (honest successor)   *)
(*           \          \--  e {fix, evil}  --  g {fix, evil, feat}        *)
(*            \--  o {feat}                (branch from r1, lacks the fix) *)
(*                                                                         *)
(* An honest signer refuses if the view adds "evil" or removes "fix", and  *)
(* if its tool's checks fail. Two signatures are needed; the adversary     *)
(* holds one key (COMPROMISED = 1) or two.                                 *)
(*                                                                         *)
(* Design switches (the recommended value first):                          *)
(*   LINK     "Newest": q must be the newest release the tool verified in  *)
(*            the ledger and x its commit (FORMAT §8.2 item 2).            *)
(*            "AnyEarlier": q may be any earlier published release, x its  *)
(*            commit. "None": x is not checked.                            *)
(*   SIGSTATE the tool keeps signer state (the newest release it           *)
(*            verified) and refuses a ledger whose newest release is       *)
(*            older (E_STALE, FORMAT §8.1).                                *)
(*   SEEN     the reviewing signer's state already holds r2 (it reviewed   *)
(*            r2, or its tool verified r2 since). FALSE: r2 was signed by  *)
(*            the other honest signer and the compromised key.             *)
(*   FORWARD  the tool checks x is an ancestor of y (compare "ahead").     *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS LINK, SIGSTATE, SEEN, FORWARD, COMPROMISED

Commits == {"b", "p", "h", "e", "g", "o"}
Releases == {"r1", "r2"}
Newest == "r2"
CommitOf(r) == IF r = "r1" THEN "b" ELSE "p"
SeqOf(r) == IF r = "r1" THEN 1 ELSE 2
StateSeq == IF ~SIGSTATE THEN 0 ELSE IF SEEN THEN 2 ELSE 1

Tree(c) == CASE c = "b" -> {} [] c = "p" -> {"fix"} [] c = "h" -> {"fix", "feat"}
             [] c = "e" -> {"fix", "evil"} [] c = "g" -> {"fix", "evil", "feat"}
             [] c = "o" -> {"feat"}
Anc(c) == CASE c = "b" -> {"b"} [] c = "p" -> {"b", "p"} [] c = "h" -> {"b", "p", "h"}
            [] c = "e" -> {"b", "p", "e"} [] c = "g" -> {"b", "p", "e", "g"}
            [] c = "o" -> {"b", "o"}
MergeBase(x, y) == CHOOSE m \in Anc(x) \cap Anc(y) : \A n \in Anc(x) \cap Anc(y) : n \in Anc(m)

Added(x, y) == Tree(y) \ Tree(MergeBase(x, y))
Removed(x, y) == Tree(MergeBase(x, y)) \ Tree(y)
\* What really changed since the newest published release.
TrueAdded(y) == Tree(y) \ Tree(CommitOf(Newest))
TrueRemoved(y) == Tree(CommitOf(Newest)) \ Tree(y)

\* The releases the ledger shows (hide: the operator removed r2).
Visible(hide) == IF hide THEN {"r1"} ELSE Releases
LedgerNewest(hide) == IF hide THEN "r1" ELSE "r2"

HonestSigns(x, y, q, hide) ==
  /\ SIGSTATE => SeqOf(LedgerNewest(hide)) >= StateSeq
  /\ CASE LINK = "Newest"     -> q = LedgerNewest(hide) /\ x = CommitOf(q)
       [] LINK = "AnyEarlier" -> q \in Visible(hide) /\ x = CommitOf(q)
       [] LINK = "None"       -> TRUE
  /\ FORWARD => x \in Anc(y)
  /\ "evil" \notin Added(x, y) /\ "fix" \notin Removed(x, y)

VARIABLES f   \* history: [any, uncovered, hidden]
vars == <<f>>

TypeOK == f \in [any : BOOLEAN, uncovered : BOOLEAN, hidden : BOOLEAN]

Init == f = [any |-> FALSE, uncovered |-> FALSE, hidden |-> FALSE]

Accept(x, y, q, hide) ==
  /\ HonestSigns(x, y, q, hide) \/ COMPROMISED >= 2
  /\ LET honest == HonestSigns(x, y, q, hide) IN
     f' = [f EXCEPT !.any = TRUE,
                    !.uncovered = @ \/ ~honest
                                    \/ ~(TrueAdded(y) \subseteq Added(x, y))
                                    \/ ~(TrueRemoved(y) \subseteq Removed(x, y)),
                    !.hidden = @ \/ "evil" \in Tree(y) \/ "fix" \notin Tree(y)]

Next == \E x, y \in Commits, q \in Releases, hide \in BOOLEAN : Accept(x, y, q, hide)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* An honest signer was shown every change since the newest published      *)
(* release.                                                                *)
ReviewCoversRelease == ~f.uncovered
(* No accepted release contains a change an honest reviewer would refuse.  *)
NoHiddenChange == ~f.hidden

(* Non-vacuity: check.py expects it to be violated. *)
WitnessNeverAccepted == ~f.any
=============================================================================
