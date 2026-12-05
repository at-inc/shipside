#!/usr/bin/env python3
"""Runs TLC over every design x property of the Shipside models and prints the matrices.

Usage: check.py [--full] [Module[@row] ...]   (default: all modules, quick)

Quick (default, a few minutes): every cell of rows whose name starts with "Recommended"
or that are marked full is checked; for every other (mutant) row only the cells it is
expected to FAIL. Unchecked cells print as "(pass)". --full checks every cell of every
row (the models are small, but run it only before freezing a design). Module@N resumes a
module at row N.

Each row is one design (a set of constants) with an expected result per property. Every
property expected to pass is checked in one TLC run, and every property expected to fail
gets its own run. If the combined run fails, each property is rerun alone, so a failure
in one property never hides another. Non-vacuity witnesses are invariants that must be
violated (the behaviour they deny is reachable). The script exits 1 if any cell differs
from its expectation, so results.md and ../DESIGN.md stay true, and 2 if TLC errors or a
run exceeds the time limit.

Environment: TLA_JAVA (java binary), TLA_JAR (tla2tools.jar).
"""
import os, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
JAVA = os.environ.get("TLA_JAVA", "/opt/homebrew/opt/openjdk/bin/java")
JAR = os.path.expanduser(os.environ.get("TLA_JAR", "~/.local/share/tla/tla2tools.jar"))
TIMEOUT = 300  # seconds per TLC run; a timeout is an error (shrink the bounds)
# TLC 2.19 (tla2tools v1.7.4, which CI pins) writes no trace-explorer spec and does not know the flag
# that turns it off in later versions; drop the flag after the first run that refuses it.
EXTRA = ["-noGenerateSpecTE"]

def tlc(module, consts, props):
    """True if every invariant in props holds; False if one is violated."""
    with tempfile.TemporaryDirectory() as tmp:
        cfg = os.path.join(tmp, "c.cfg")
        body = "CONSTANTS\n" + "\n".join(f"  {k} = {v}" for k, v in consts.items())
        body += "\nSPECIFICATION Spec\nINVARIANT TypeOK\n" + "".join(f"INVARIANT {p}\n" for p in props)
        with open(cfg, "w") as fh:
            fh.write(body)
        cmd = [JAVA, "-XX:+UseParallelGC", "-cp", JAR, "tlc2.TLC", "-config", cfg,
               "-metadir", tmp, "-workers", "2", "-deadlock", *EXTRA,
               f"{module}.tla"]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, cwd=HERE,
                                 timeout=TIMEOUT).stdout
            if EXTRA and "unrecognized option: -noGenerateSpecTE" in out:
                EXTRA.clear()
                return tlc(module, consts, props)
        except subprocess.TimeoutExpired:
            print(f"TLC timed out after {TIMEOUT} s: {module} {consts} {props}")
            sys.exit(2)
        if "No error has been found" in out:
            return True
        if any(f"Invariant {p} is violated" in out for p in props):
            return False
        print(out); sys.exit(2)

QUICK = "--full" not in sys.argv

def row_results(module, consts, props, expected, full=True):
    want_pass = [p for p, e in zip(props, expected) if e == "p"]
    if QUICK and not full:
        res = {p: "(pass)" for p in want_pass}
        for p, e in zip(props, expected):
            if e == "F":
                res[p] = "pass" if tlc(module, consts, [p]) else "FAIL"
        return [res[p] for p in props]
    res = {}
    if want_pass and tlc(module, consts, want_pass):
        res.update({p: "pass" for p in want_pass})
    else:
        res.update({p: "pass" if tlc(module, consts, [p]) else "FAIL" for p in want_pass})
    for p, e in zip(props, expected):
        if e == "F":
            res[p] = "pass" if tlc(module, consts, [p]) else "FAIL"
    return [res[p] for p in props]

def b(x):
    return "TRUE" if x else "FALSE"

def s(x):
    return f'"{x}"'

# Rows: (name, constants, expected per property, [full]). "p" = pass, "F" = FAIL.
# full=True: every cell is checked in quick mode too (rows whose pass cells are the point).

# ── Threshold: counting by holder, holder rules for root changes (D1, D7, D16) ─
def thr(thresh=2, count="Holders", shared=True, max2=True, pop=True, consent=True, marker=True,
        fresh=True, rename=True, history=True, idreuse=True, bg=False, dup=False, first=False, fr="Pinned",
        adv="Holder"):
    return dict(THRESH=thresh, COUNT=s(count), SHARED=b(shared), MAX2=b(max2), POP=b(pop),
                CONSENT=b(consent), MARKER=b(marker), FRESH=b(fresh), RENAME=b(rename),
                HISTORY=b(history), IDREUSE=b(idreuse), BG=b(bg), DUPDELEG=b(dup), FIRSTREG=b(first), FR=s(fr), ADV=s(adv))
THR_PROPS = ["ThresholdDistinctHolders", "NoKeyUnderHonestHolder", "AtMostTwoKeys", "RecoveryMarked",
             "KeyStaysWithHolder", "HolderIdSamePerson", "NoBadAccepted"]
THR_ROWS = [
    ("Recommended: count holders, holder rules (adversary holds both keys of one holder)", thr(), "ppppppp"),
    ("Recommended: count holders, holder rules (adversary holds one compromised key)", thr(adv="Key"), "ppppppp"),
    ("Recommended: first holder registry pinned to the legacy signers", thr(first=True, adv="Key"), "ppppppp"),
    ("Threshold 1", thr(thresh=1), "FFpppFF"),
    ("Count key ids", thr(count="KeyIds", adv="Key"), "FFpppFF"),
    ("Count keys instead of holders", thr(count="Points"), "FFpppFF"),
    ("Count signatures", thr(count="Sigs", adv="Key"), "FFpppFF"),
    ("Key shared by two holders", thr(shared=False, first=True, adv="Key"), "FFppFpF"),
    ("Holder with three keys", thr(max2=False), "ppFpppp"),
    ("Add key without holder consent", thr(consent=False), "FFpFpFF"),
    ("Add key without proof of possession", thr(pop=False), "FFpFpFp"),
    ("Recovery without marker", thr(marker=False), "FFpFpFF"),
    ("Recovery marker reused", thr(fresh=False), "pppFppp"),
    ("Holder rename without recovery", thr(rename=False), "pppFppp"),
    ("Holder id reused", thr(idreuse=False), "pFpppFp"),
    ("Key moved across two root versions", thr(history=False, adv="Key"), "ppppFpp"),
    ("Break-glass holder counts toward targets", thr(bg=True), "Fpppppp"),
    ("Duplicate delegation names allowed", thr(dup=True), "FpppppF"),
    ("First holder registry (no consent check, FORMAT 7.3 step 2.5)", thr(first=True, fr="None", adv="Key"), "FFpFpFF"),
    ("First registry drops or merges a legacy key", thr(first=True, fr="Mixed", adv="Key"), "pFpFpFp"),
    ("Two signers collude", thr(adv="Collude"), "FFpppFF", True),
]

# ── ReleaseChain: who counts, and public view through the monitor (D4, D8, E3) ─
def rc(log="Counted", slack=False, watch="Chain", explain="Path", comp=1):
    return dict(LOG=s(log), SLACK=b(slack), WATCH=s(watch), EXPLAIN=s(explain), COMPROMISED=comp)
RC_PROPS = ["ThresholdDistinctKeys", "AcceptedIsVisible", "NoBadAccepted"]
RC_ROWS = [
    ("Recommended: log entry under a counted signer, chat never approves, monitor walks the verified chain",
     rc(), "ppp"),
    ("Log entry under any key", rc(log="Any"), "pFp"),
    ("No log check", rc(log="None"), "pFp"),
    ("Slack approval counts", rc(slack=True), "FpF"),
    ("Two signers collude", rc(comp=2), "ppF", True),
    ("Two signers collude, log entry under any key", rc(log="Any", comp=2), "pFF"),
    ("Monitor watches root keys and explains by any tagged envelope, two signers collude",
     rc(watch="Root", explain="AnyTag", comp=2), "pFF"),
    ("Monitor watches only root keys, two signers collude", rc(watch="Root", comp=2), "pFF"),
    ("Monitor explains by any tagged envelope, two signers collude", rc(explain="AnyTag", comp=2), "pFF"),
]

# ── Builder: approval, pinning, attestation, runners, dsse-key (D2, D12) ──────
def bld(pin="Commit", approve="Threshold", attest="Separate", cache=False, hosted=True,
        rebuild=True, ok=True, comp=1):
    return dict(PIN=s(pin), APPROVE=s(approve), ATTEST=s(attest), CACHE=b(cache), HOSTED=b(hosted),
                REBUILD=b(rebuild), BUILDER_OK=b(ok), COMPROMISED=comp)
BLD_PROPS = ["BuilderApproved", "BuiltFromStatedCommit"]
BLD_ROWS = [
    ("Recommended: pinned by commit, approved in targets, separate attest job checks the hosted runner, dsse-key rebuilt",
     bld(), "pp"),
    ("Builder pinned by ref", bld(pin="Ref"), "FF"),
    ("Builder approved without the threshold", bld(approve="OneKey"), "FF"),
    ("Build job holds the attestation credential", bld(attest="InBuild"), "pF", True),
    ("Build job restores caches", bld(cache=True), "pF", True),
    ("No hosted-runner check", bld(hosted=False), "FF"),
    ("dsse-key without rebuild", bld(rebuild=False), "FF"),
    ("Compromised builder", bld(ok=False), "FF"),
    ("Two signers collude", bld(comp=2), "FF"),
]

# ── Review: the reviewed range (D2) ───────────────────────────────────────────
def rev(link="Newest", state=True, seen=True, forward=True, comp=1):
    return dict(LINK=s(link), SIGSTATE=b(state), SEEN=b(seen), FORWARD=b(forward), COMPROMISED=comp)
REV_PROPS = ["ReviewCoversRelease", "NoHiddenChange"]
REV_ROWS = [
    ("Recommended: signer state, linked to the newest verified release, forward range", rev(), "pp"),
    ("Range not linked to predecessor", rev(link="None"), "FF"),
    ("Predecessor any earlier release", rev(link="AnyEarlier"), "FF"),
    ("No signer state (ledger hides newer releases)", rev(state=False), "FF"),
    ("Signer state lacks a release the other signer signed (ledger hides it)", rev(seen=False), "FF"),
    ("Range not checked to be forward", rev(forward=False), "FF"),
    ("Two signers collude", rev(comp=2), "FF"),
]

# ── Freshness: expiry, stored versions, floors, no online key (D3, D10, D11) ──
def fr(expiry=True, store=True, floor=True, ts=False):
    return dict(EXPIRY=b(expiry), STORE=b(store), FLOOR=b(floor), TIMESTAMP=b(ts),
                T=3 if QUICK else 4)
FR_PROPS = ["NoRollbackBelowFloor", "NoTrustRollback", "RevocationBounded", "SignersSuffice"]
FR_ROWS = [
    ("Recommended: expiry, stored versions, floor, no online key", fr(), "pppp"),
    ("Online timestamp key", fr(ts=True), "pppF", True),
    ("Online timestamp key instead of expiry", fr(expiry=False, ts=True), "ppFF"),
    ("No expiry", fr(expiry=False), "ppFp"),
    ("No floor", fr(floor=False), "Fppp"),
    ("Versions not stored", fr(store=False), "pFpp"),
]

# ── Rotation: root rotation (D13) ─────────────────────────────────────────────
def rot(need="Both", logkey="Old", comp=1):
    return dict(NEED=s(need), LOGKEY=s(logkey), COMPROMISED=comp)
ROT_PROPS = ["NoRootTakeover", "NoLockout", "RootChangesVisible"]
ROT_ROWS = [
    ("Recommended: old and new thresholds, entry under an old-root signer", rot(), "ppp"),
    ("Root entry under any counted key (rejected: entry under a key only the new root lists)", rot(logkey="Any"), "ppF"),
    ("New root on old threshold only", rot(need="Old"), "pFp"),
    ("New root on new threshold only", rot(need="New", logkey="Any"), "FpF"),
    ("Two signers collude", rot(comp=2), "Fpp", True),
    ("Two signers collude, root entry under any counted key", rot(logkey="Any", comp=2), "FpF"),
]

# ── KeyForward: E2 and L5 (D14) ───────────────────────────────────────────────
def kf(pred=True, seq=True, bind=True, log=True, floor=True, comp=1):
    return dict(PRED=b(pred), SEQ=b(seq), BIND=b(bind), LOGCHECK=b(log), FLOOR=b(floor),
                COMPROMISED=comp)
KF_PROPS = ["ForwardOnlyToSuccessor", "SealOnlyAfterReleaseTest", "SecretsOnlyInCurrentCode",
            "BadCodeOnlyInPublic"]
KF_ROWS = [
    ("Recommended: E2 test at the enclave, same test plus floor at clients", kf(), "pppp"),
    ("Forwarding without the predecessor check", kf(pred=False), "Fppp", True),
    ("Forwarding without the sequence check", kf(seq=False), "Fppp", True),
    ("Forwarding without predecessor and sequence checks", kf(pred=False, seq=False), "FpFp"),
    ("Without attestation binding", kf(bind=False), "FFFF"),
    ("Client without floor", kf(floor=False), "pFFp"),
    ("Two signers collude", kf(comp=2), "ppFp", True),
    ("No log check, two signers collude", kf(log=False, comp=2), "FFFF"),
]

MODULES = [("Threshold", THR_PROPS, THR_ROWS), ("ReleaseChain", RC_PROPS, RC_ROWS),
           ("Builder", BLD_PROPS, BLD_ROWS), ("Review", REV_PROPS, REV_ROWS),
           ("Freshness", FR_PROPS, FR_ROWS), ("Rotation", ROT_PROPS, ROT_ROWS),
           ("KeyForward", KF_PROPS, KF_ROWS)]
WITNESS = [("Threshold", thr(), "WitnessNeverAccepted"), ("Threshold", thr(), "WitnessNoSecondKey"),
           ("Threshold", thr(), "WitnessNoRecovery"), ("Threshold", thr(), "WitnessNoNewHolder"),
           ("Threshold", thr(), "WitnessNoSecondRootChange"),
           ("Threshold", thr(first=True, adv="Key"), "WitnessNoFirstRegistry"),
           ("Threshold", thr(), "WitnessNoKeyRotation"), ("Threshold", thr(), "WitnessNoLeaver"),
           ("ReleaseChain", rc(), "WitnessNeverAccepted"),
           ("ReleaseChain", rc(comp=2), "WitnessNeverDelegated"),
           ("Builder", bld(), "WitnessNeverAccepted"), ("Builder", bld(), "WitnessNeverEdited"),
           ("Review", rev(), "WitnessNeverAccepted"),
           ("Freshness", fr(), "WitnessNeverFixed"), ("Freshness", fr(), "WitnessFrozenClientWindow"),
           ("Rotation", rot(), "WitnessNeverRotated"),
           ("KeyForward", kf(), "WitnessNeverForwarded"), ("KeyForward", kf(), "WitnessNeverSealed")]

# "Module" selects a module; "Module@N" starts it at row N (1-based), to resume a run.
only, start = set(), {}
for a in sys.argv[1:]:
    if a.startswith("--"):
        continue
    m, _, n = a.partition("@")
    only.add(m)
    if n:
        start[m] = int(n)
ok = True
for module, props, rows in MODULES:
    if only and module not in only:
        continue
    print(f"\n### {module}" + (" (quick)" if QUICK else " (full)") + "\n")
    print("| Design | " + " | ".join(props) + " |")
    print("|---|" + "---|" * len(props))
    for i, row in enumerate(rows, 1):
        name, consts, expected = row[:3]
        if i < start.get(module, 1):
            continue
        full = name.startswith("Recommended") or (len(row) > 3 and row[3])
        got = row_results(module, consts, props, expected, full)
        exp = [("(pass)" if QUICK and not full else "pass") if e == "p" else "FAIL" for e in expected]
        mark = "" if got == exp else "  <-- UNEXPECTED (expected " + " ".join(exp) + ")"
        ok &= got == exp
        print(f"| {name} | " + " | ".join(got) + f" |{mark}", flush=True)

print("\n### Non-vacuity (each must be violated)\n")
for module, consts, prop in WITNESS:
    if only and module not in only:
        continue
    reached = not tlc(module, consts, [prop])
    ok &= reached
    print(f"- {module} {prop}: {'reached' if reached else 'NOT REACHED'}", flush=True)
sys.exit(0 if ok else 1)
