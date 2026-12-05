------------------------------- MODULE Builder -------------------------------
(***************************************************************************)
(* Builders: approval, pinning and who can attest (DESIGN.md D2, D12;      *)
(* FORMAT.md §5.2-5.4, §7.3 step 4.5, §8.2 items 4 and 6).                 *)
(*                                                                         *)
(* The reviewed reusable builder workflow is at commit "w1". A repository  *)
(* or organization admin (the adversary) can move the branch "main" of the *)
(* builder repository to its own edit "w2", and can start any run of any   *)
(* workflow. GitHub's attestation service is honest (BUILDER_OK) and its   *)
(* provenance states which workflow commit ran ("wf"), whether it was      *)
(* referenced through the branch ("main") or by commit ("sha"), and the    *)
(* subject digest.                                                         *)
(*                                                                         *)
(* Digests: "dc" is by definition the output of the approved builder w1 on *)
(* the stated, reviewed commit with the pinned inputs; "dx" is anything    *)
(* else. Build steps are modelled as able to run code the reviewers did    *)
(* not read (toolchains and dependencies are fetched by hash, not reviewed *)
(* line by line) with whatever credential the job holds; the artifact the  *)
(* job outputs is still "dc" unless it restores a cache the adversary      *)
(* poisoned, or the build job lands on a self-hosted runner the admin      *)
(* registered with the hosted runner's label (runner routing).             *)
(*                                                                         *)
(* A second approved builder, "dsse:img", is a self-hosted dsse-key        *)
(* builder: its image was reviewed, but it runs on operator infrastructure,*)
(* so the operator holds its signing key and can sign provenance for any   *)
(* digest.                                                                 *)
(*                                                                         *)
(* Honest signers sign a statement (builder id, digest) only if their tool *)
(* finds provenance for that digest that matches the builder id approved   *)
(* in the targets; the client checks only that the id is approved          *)
(* (E_BUILDER). Two signatures are needed.                                 *)
(*                                                                         *)
(* Design switches (the recommended value first):                          *)
(*   PIN         "Commit": builder id = workflow at a 40-hex commit.       *)
(*               "Ref": builder id = workflow at the branch "main".        *)
(*   APPROVE     "Threshold": builder approvals are in the targets        *)
(*               (2-of-3).                                                 *)
(*               "OneKey": one signer key can approve a builder.           *)
(*   ATTEST      "Separate": a separate job re-hashes the uploaded         *)
(*               artifact and attests it; the build job has no id-token.   *)
(*               "InBuild": the build job holds the attestation credential.*)
(*   CACHE       FALSE: caches are never restored. TRUE: they are.         *)
(*   HOSTED      the attest job checks through the Actions API that the    *)
(*               build job ran on a GitHub-hosted runner, and attests      *)
(*               hostedRunner; signer tools require it (FORMAT §5.3).      *)
(*   REBUILD     signers rebuild before signing a statement whose builder  *)
(*               is dsse-key (FORMAT §8.2 item 6).                         *)
(*   BUILDER_OK  TRUE: the builder platform is honest. FALSE: it is        *)
(*               compromised and attests anything.                         *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS PIN, APPROVE, ATTEST, CACHE, HOSTED, REBUILD, BUILDER_OK, COMPROMISED

Wf == {"w1", "w2"}
Ids == {"pin:w1", "pin:w2", "ref:main", "dsse:img"}
Digests == {"dc", "dx"}
HonestId == IF PIN = "Commit" THEN "pin:w1" ELSE "ref:main"
\* What the 2-of-3 threshold approved: workflow w1 and the dsse-key image.
ApprovedContent == {"w1", "img"}

VARIABLES
  main,      \* the commit the builder repository's branch "main" points to
  approved,  \* builder ids approved for the product
  f          \* history: [any, unapproved, notFromCommit]

vars == <<main, approved, f>>

TypeOK ==
  /\ main \in Wf /\ approved \subseteq Ids
  /\ f \in [any : BOOLEAN, unapproved : BOOLEAN, notFromCommit : BOOLEAN]

Init ==
  /\ main = "w1" /\ approved = {HonestId, "dsse:img"}
  /\ f = [any |-> FALSE, unapproved |-> FALSE, notFromCommit |-> FALSE]

(* What a run of workflow commit w can output and get attested.            *)
Out(w) == IF w = "w2" \/ CACHE \/ ATTEST = "InBuild" THEN Digests ELSE {"dc"}

(* Provenance the adversary can obtain now. "ran" is the ground truth (the *)
(* workflow that really produced the digest), invisible to every check.    *)
HostedRuns ==
  {[ref |-> "main", wf |-> main, digest |-> d, ran |-> main] : d \in Out(main)}
  \cup UNION {{[ref |-> "sha", wf |-> w, digest |-> d, ran |-> w] : d \in Out(w)} : w \in Wf}
(* The build job routed to the admin's self-hosted runner outputs anything;*)
(* the attest job attests it only without the hosted-runner check.         *)
RoutedRuns ==
  IF HOSTED THEN {}
  ELSE {[ref |-> "main", wf |-> main, digest |-> d, ran |-> "selfhosted"] : d \in Digests}
       \cup [ref : {"sha"}, wf : Wf, digest : Digests, ran : {"selfhosted"}]
(* The dsse-key builder's key is on operator infrastructure.               *)
DsseProv == {[ref |-> "dsse", wf |-> "img", digest |-> d, ran |-> IF d = "dc" THEN "img" ELSE "op"]
             : d \in Digests}
Prov ==
  DsseProv \cup (IF BUILDER_OK THEN HostedRuns \cup RoutedRuns
                 ELSE [ref : {"main", "sha"}, wf : Wf, digest : Digests, ran : {"atk"}])
NoProv == [ref |-> "none", wf |-> "none", digest |-> "none", ran |-> "none"]

Matches(p, id) == CASE id = "pin:w1"   -> p.wf = "w1"
                    [] id = "pin:w2"   -> p.wf = "w2"
                    [] id = "ref:main" -> p.ref = "main"
                    [] id = "dsse:img" -> p.ref = "dsse"

(* The signers' tools: provenance for this digest matches an approved id.  *)
(* For a dsse-key builder the tool also rebuilds; the rebuild yields dc. *)
HonestSign(id, d, p) ==
  /\ id \in approved /\ p \in Prov /\ p.digest = d /\ Matches(p, id)
  /\ (REBUILD /\ id = "dsse:img") => d = "dc"

AdminEdit(w) ==
  /\ main' = w
  /\ UNCHANGED <<approved, f>>

Approve(id) ==
  /\ APPROVE = "OneKey" \/ COMPROMISED >= 2
  /\ approved' = approved \cup {id}
  /\ UNCHANGED <<main, f>>

(* A client accepts a statement naming builder id and digest d. With two   *)
(* colluding signers no honest check is needed (p may be NoProv).          *)
Accept(id, d, p) ==
  /\ id \in approved
  /\ HonestSign(id, d, p) \/ (COMPROMISED >= 2 /\ p = NoProv)
  /\ f' = [f EXCEPT !.any = TRUE,
                    !.unapproved = @ \/ p.ran \notin ApprovedContent,
                    !.notFromCommit = @ \/ d # "dc"]
  /\ UNCHANGED <<main, approved>>

Next ==
  \/ \E w \in Wf : AdminEdit(w)
  \/ \E id \in Ids : Approve(id)
  \/ \E id \in Ids, d \in Digests, p \in Prov \cup {NoProv} : Accept(id, d, p)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* The workflow that produced an accepted artifact is the one the 2-of-3   *)
(* threshold approved (w1, or the dsse-key image).                         *)
BuilderApproved == ~f.unapproved
(* An accepted artifact is the approved builder's output for the stated    *)
(* commit (fails only if the builder itself or two signers are             *)
(* compromised, or a design switch is weakened).                           *)
BuiltFromStatedCommit == ~f.notFromCommit

(* Non-vacuity: check.py expects it to be violated. *)
WitnessNeverAccepted == ~f.any
WitnessNeverEdited == main = "w1"
=============================================================================
