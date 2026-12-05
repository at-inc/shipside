#!/usr/bin/env python3
"""Generates the DEV sample in ios/TestData/DevData (bundled into DEBUG builds of the app).

    python3 -I ios/TestData/generate_ledger.py   (needs the `cryptography` package and OpenSSL >= 3.4)

Everything is signed with DEV keys: Shipside keys derived from public seeds (see `dev_key`,
labelled "x-shipside-hardware": "dev") and a throwaway test Sigstore PKI (Fulcio CA and RFC 3161
TSA made with OpenSSL; its private keys exist only in a temporary directory). None of it may be
trusted outside DEV builds.

Layout written (under DevData/), FORMAT section 9:
  ledger/trust/root/1.json, ledger/trust/targets/1.json
  ledger/releases/demo/dev/1/{statement.json, bundle.json, sigs/, provenance/, build-manifest.json}
  ledger/releases/demo/dev/2/{statement.json, provenance/, build-manifest.json}   <- the draft to review
  dev-root.json                    the Shipside root payload the app trusts for channel "dev"
  sigstore-dev-trusted-root.json   the test Sigstore trust (stands in for GitHub's instance)
  devlog/entries.jsonl             the DEV transparency log's entries (stands in for Rekor search)
  devlog-trust-only/, devlog-unexplained/   test logs: without the release entry; with a hidden one
  ledger/releases/rebuilt/dev/1/   a first-release draft of a product whose policy requires a rebuild
  github/compare-ahead.json        a GitHub compare API response used by tests
  values.json                      ids and digests the tests expect
"""
import base64, hashlib, json, os, shutil, subprocess, tempfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

HERE = os.path.dirname(os.path.abspath(__file__))
DEV = os.path.join(HERE, "DevData")
OUT = os.path.join(DEV, "ledger")
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
REPO = "https://github.com/example-org/demo"
COMMIT1 = "a" * 40
COMMIT2 = "b" * 40
WORKFLOW = "example-org/shipside/.github/workflows/build.yml"
WORKFLOW_COMMIT = "c" * 40
BUILDER_ID = "github:" + WORKFLOW + "@" + WORKFLOW_COMMIT
MODE = {"runner": "ubuntu-24.04-arm", "docker": False}
LOG_ORIGIN = "dev-log.shipside.invalid - 1"
EXPIRES = "2030-01-01T00:00:00Z"
TMP = tempfile.mkdtemp()


def canon(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def b64(b):
    return base64.b64encode(b).decode()


def sha(b):
    return hashlib.sha256(b).digest()


def dev_key(name):
    scalar = int.from_bytes(sha(("shipside-dev-key:" + name).encode()), "big") % (N - 1) + 1
    return ec.derive_private_key(scalar, ec.SECP256R1())


def point(k):
    return k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def key_object(k):
    return {"keytype": "ecdsa", "keyval": {"public": point(k).hex()}, "scheme": "ecdsa-sha2-nistp256",
            "x-shipside-hardware": "dev"}


def key_id(k):
    return sha(canon(key_object(k))).hex()


def pae(t, p):
    return b"DSSEv1 %d %s %d %s" % (len(t), t.encode(), len(p), p)


def sign_digest(k, digest):
    return k.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))


# ---- Test Sigstore PKI (OpenSSL) ----

def sh(*args):
    return subprocess.run(args, cwd=TMP, check=True, capture_output=True).stdout


def cert(name, subj, issuer=None, curve="prime256v1", ext=""):
    sh("openssl", "ecparam", "-name", curve, "-genkey", "-noout", "-out", name + ".key")
    with open(os.path.join(TMP, name + ".ext"), "w") as f:
        f.write(ext)
    sh("openssl", "req", "-new", "-key", name + ".key", "-subj", subj, "-out", name + ".csr")
    args = ["openssl", "x509", "-req", "-in", name + ".csr", "-out", name + ".pem", "-not_before", "20200101000000Z",
            "-not_after", "20991231000000Z", "-extfile", name + ".ext", "-sha384",
            "-set_serial", str(int.from_bytes(os.urandom(8), "big"))]
    args += ["-CA", issuer + ".pem", "-CAkey", issuer + ".key"] if issuer else ["-key", name + ".key"]
    sh(*args)
    sh("openssl", "x509", "-in", name + ".pem", "-outform", "DER", "-out", name + ".der")
    return open(os.path.join(TMP, name + ".der"), "rb").read()


CA_EXT = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
TSA_EXT = ("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
           "extendedKeyUsage=critical,timeStamping\nauthorityKeyIdentifier=keyid\n")


def fulcio_ext(source_commit, run):
    signer = "https://github.com/" + WORKFLOW + "@refs/heads/main"
    vals = {8: "https://token.actions.githubusercontent.com", 9: signer, 10: WORKFLOW_COMMIT, 11: "github-hosted",
            12: REPO, 13: source_commit, 21: "https://github.com/example-org/demo/actions/runs/%d/attempts/1" % run}
    lines = ["basicConstraints=critical,CA:FALSE", "keyUsage=critical,digitalSignature", "extendedKeyUsage=codeSigning",
             "subjectAltName=critical,URI:" + signer, "authorityKeyIdentifier=keyid"]
    lines += ["1.3.6.1.4.1.57264.1.%d=ASN1:UTF8String:%s" % (k, v) for k, v in vals.items()]
    return "\n".join(lines) + "\n"


def timestamp(data):
    with open(os.path.join(TMP, "ts.data"), "wb") as f:
        f.write(data)
    with open(os.path.join(TMP, "tsaserial"), "w") as f:
        f.write("01\n")
    with open(os.path.join(TMP, "tsa.cnf"), "w") as f:
        f.write("[ tsa ]\ndefault_tsa = t\n[ t ]\nserial = ./tsaserial\nsigner_digest = sha256\n"
                "default_policy = 1.3.6.1.4.1.57264.2\ndigests = sha256\naccuracy = secs:1\n"
                "ordering = no\ntsa_name = no\ness_cert_id_chain = no\ness_cert_id_alg = sha256\n")
    sh("openssl", "ts", "-query", "-data", "ts.data", "-sha256", "-no_nonce", "-out", "q.tsq")
    sh("openssl", "ts", "-reply", "-queryfile", "q.tsq", "-config", "tsa.cnf", "-inkey", "tsa.key",
       "-signer", "tsa.pem", "-out", "r.tsr")
    return open(os.path.join(TMP, "r.tsr"), "rb").read()


def sigstore_bundle(leaf_name, leaf_der, subjects, source_commit):
    payload = canon({
        "_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1",
        "subject": subjects,
        "predicate": {"buildDefinition": {"buildType": "https://actions.github.io/buildtypes/workflow/v1",
                                          "resolvedDependencies": [{"uri": "git+" + REPO + "@refs/heads/main",
                                                                    "digest": {"gitCommit": source_commit}}]},
                      "runDetails": {"builder": {"id": "https://github.com/" + WORKFLOW + "@refs/heads/main"}}},
    })
    with open(os.path.join(TMP, "pae.bin"), "wb") as f:
        f.write(pae("application/vnd.in-toto+json", payload))
    sig = sh("openssl", "dgst", "-sha256", "-sign", leaf_name + ".key", "pae.bin")
    return canon({
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"certificate": {"rawBytes": b64(leaf_der)},
                                 "timestampVerificationData": {"rfc3161Timestamps": [{"signedTimestamp": b64(timestamp(sig))}]}},
        "dsseEnvelope": {"payload": b64(payload), "payloadType": "application/vnd.in-toto+json", "signatures": [{"sig": b64(sig)}]},
    })


# ---- Shipside envelopes and the test log ----

root_keys = [dev_key("root-%d" % i) for i in (1, 2, 3)]
release_keys = [dev_key("release-%d" % i) for i in (1, 2, 3)]
log_key = dev_key("log")
log_spki = log_key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
entries = []   # (envelope dict, body bytes, logged key point hex, digest hex)


def envelope(ptype, payload, signers):
    digest = sha(pae(ptype, payload))
    sigs = [(k, sign_digest(k, digest)) for k in signers]
    env = {"payloadType": ptype, "payload": b64(payload),
           "signatures": [{"keyid": key_id(k), "sig": b64(s)} for k, s in sigs]}
    k0, s0 = sigs[0]
    pem = k0.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    body = canon({"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": {
        "data": {"hash": {"algorithm": "sha256", "value": digest.hex()}},
        "signature": {"content": b64(s0), "publicKey": {"content": b64(pem)}}}})
    entries.append((env, body, point(k0).hex(), digest.hex()))
    return env, digest


def mth(leaves):
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return sha(b"\x01" + mth(leaves[:k]) + mth(leaves[k:]))


def path(m, leaves):
    if len(leaves) <= 1:
        return []
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    if m < k:
        return path(m, leaves[:k]) + [mth(leaves[k:])]
    return path(m - k, leaves[k:]) + [mth(leaves[:k])]


def add_proofs():
    leaves = [sha(b"\x00" + e[1]) for e in entries]
    root = mth(leaves)
    text = ("%s\n%d\n%s\n" % (LOG_ORIGIN, len(leaves), b64(root))).encode()
    note = text + b"\n" + "— dev-log ".encode() + base64.b64encode(sha(log_spki)[:4] + log_key.sign(text, ec.ECDSA(hashes.SHA256()))) + b"\n"
    for i, (env, body, _, _) in enumerate(entries):
        if "rekor" not in env:
            env["rekor"] = {"logIndex": 1000 + i, "leafIndex": i, "treeSize": len(leaves), "rootHash": root.hex(),
                            "hashes": [h.hex() for h in path(i, leaves)], "body": b64(body), "checkpoint": b64(note)}


def keymap(keys):
    return {key_id(k): key_object(k) for k in keys}


def write(rel, data):
    p = rel if os.path.isabs(rel) else os.path.join(OUT, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)


def main():
    shutil.rmtree(OUT, ignore_errors=True)
    root_der = cert("root", "/O=Shipside DEV/CN=DEV Fulcio Root", curve="secp384r1", ext=CA_EXT)
    inter_der = cert("inter", "/O=Shipside DEV/CN=DEV Fulcio Intermediate", "root", curve="secp384r1",
                     ext=CA_EXT + "authorityKeyIdentifier=keyid\n")
    tsa_root_der = cert("tsaroot", "/O=Shipside DEV/CN=DEV TSA Root", curve="secp384r1", ext=CA_EXT)
    tsa_der = cert("tsa", "/O=Shipside DEV/CN=DEV TSA", "tsaroot", ext=TSA_EXT)

    def authority(chain, cn):
        return {"subject": {"organization": "Shipside DEV", "commonName": cn}, "uri": "dev.shipside.invalid",
                "certChain": {"certificates": [{"rawBytes": b64(c)} for c in chain]},
                "validFor": {"start": "2020-01-01T00:00:00Z"}}

    write(os.path.join(DEV, "sigstore-dev-trusted-root.json"), json.dumps({
        "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
        "certificateAuthorities": [authority([inter_der, root_der], "DEV Fulcio Root")],
        "timestampAuthorities": [authority([tsa_der, tsa_root_der], "DEV TSA")],
    }, indent=2, sort_keys=True).encode() + b"\n")

    root_payload = canon({
        "_type": "root", "spec_version": "1.0.31", "version": 1, "expires": EXPIRES, "consistent_snapshot": False,
        "keys": keymap(root_keys),
        "roles": {"root": {"keyids": sorted(key_id(k) for k in root_keys), "threshold": 2},
                  "targets": {"keyids": sorted(key_id(k) for k in root_keys), "threshold": 2}},
        "x-shipside": {"logs": [{"origin": LOG_ORIGIN, "public": point(log_key).hex()}]},
    })
    builder_entry = {"id": BUILDER_ID, "kind": "github-actions", "products": ["demo", "rebuilt"],
                     "github": {"workflow": WORKFLOW, "commit": WORKFLOW_COMMIT,
                                "issuer": "https://token.actions.githubusercontent.com",
                                "runnerEnvironment": "github-hosted", "modes": [MODE], "sigstore": "github"}}
    targets_payload = canon({
        "_type": "targets", "spec_version": "1.0.31", "version": 1, "expires": EXPIRES, "targets": {},
        "delegations": {"keys": keymap(release_keys), "roles": [
            {"name": "demo", "keyids": sorted(key_id(k) for k in release_keys), "threshold": 2,
             "paths": ["demo"], "terminating": True},
            {"name": "rebuilt", "keyids": sorted(key_id(k) for k in release_keys), "threshold": 2,
             "paths": ["rebuilt"], "terminating": True}]},
        # Product "rebuilt" requires a signer-side rebuild on channel dev (FORMAT §5.4): the app
        # must refuse to sign it.
        "x-shipside": {"builders": [builder_entry], "products": {"rebuilt": {"rebuild": {
            "channels": ["dev"], "command": ["scripts/build.sh"],
            "compare": {"kind": "sha256", "artifacts": {"rebuilt.tar.gz": "out/rebuilt.tar.gz"}}}}}},
    })
    root_env, _ = envelope("application/vnd.tuf+json", root_payload, root_keys[:2])
    targets_env, _ = envelope("application/vnd.tuf+json", targets_payload, root_keys[:2])
    add_proofs()

    manifest = canon({"docker": MODE["docker"], "hostedRunner": True, "inputsSha256": sha(b"dev inputs").hex(),
                      "runner": MODE["runner"]})

    def release_files(seq, commit, artifact, name="demo.tar.gz", leaf_name=None):
        leaf_name = leaf_name or "leaf%d" % seq
        leaf = cert(leaf_name, "/O=Shipside DEV/CN=leaf", "inter", ext=fulcio_ext(commit, seq))
        prov = sigstore_bundle(leaf_name, leaf, [
            {"name": name, "digest": {"sha256": sha(artifact).hex()}},
            {"name": "build-manifest.json", "digest": {"sha256": sha(manifest).hex()}}], commit)
        return prov

    def statement(seq, floor, commit, prev, preds, artifact, prov, product="demo", name="demo.tar.gz"):
        return canon({
            "_type": "shipside/release/v1", "product": product, "channel": "dev", "version": "0.%d.0" % seq,
            "sequence": seq, "floor": floor,
            "artifacts": [{"name": "build-manifest.json", "sha256": sha(manifest).hex(), "size": len(manifest)},
                          {"name": name, "sha256": sha(artifact).hex(), "size": len(artifact)}],
            "source": {"repository": REPO, "commit": commit, "previousCommit": prev, "ref": "refs/tags/v0.%d.0" % seq},
            "builder": {"id": BUILDER_ID, "provenance": [{"artifact": "build-manifest.json", "sha256": sha(prov).hex()},
                                                         {"artifact": name, "sha256": sha(prov).hex()}]},
            "predecessors": preds, "custom": {},
        })

    art1, art2 = b"demo artifact 1\n", b"demo artifact 2\n"
    prov1, prov2 = release_files(1, COMMIT1, art1), release_files(2, COMMIT2, art2)
    s1 = statement(1, 0, COMMIT1, "", [], art1, prov1)
    rel1, id1 = envelope("application/vnd.shipside.release.v1+json", s1, release_keys[:2])
    add_proofs()
    s2 = statement(2, 1, COMMIT2, COMMIT1, [id1.hex()], art2, prov2)
    id2 = sha(pae("application/vnd.shipside.release.v1+json", s2))

    write("trust/root/1.json", canon(root_env))
    write("trust/targets/1.json", canon(targets_env))
    for seq, s, prov in ((1, s1, prov1), (2, s2, prov2)):
        d = "releases/demo/dev/%d/" % seq
        write(d + "statement.json", s)
        write(d + "build-manifest.json", manifest)
        for name in ("demo.tar.gz", "build-manifest.json"):
            write(d + "provenance/%s.sigstore.json" % name, prov)
    for sig in rel1["signatures"]:
        write("releases/demo/dev/1/sigs/%s.json" % sig["keyid"], canon(sig))
    write("releases/demo/dev/1/bundle.json", canon({"mediaType": "application/vnd.shipside.bundle.v1+json", "root": [],
                                                    "targets": targets_env, "release": rel1}))

    # A first-release draft of product "rebuilt" (its policy requires a rebuild on dev).
    art3 = b"rebuilt artifact 1\n"
    prov3 = release_files(1, COMMIT2, art3, name="rebuilt.tar.gz", leaf_name="leafr")
    s3 = statement(1, 0, COMMIT2, "", [], art3, prov3, product="rebuilt", name="rebuilt.tar.gz")
    id3 = sha(pae("application/vnd.shipside.release.v1+json", s3))
    d = "releases/rebuilt/dev/1/"
    write(d + "statement.json", s3)
    write(d + "build-manifest.json", manifest)
    for name in ("rebuilt.tar.gz", "build-manifest.json"):
        write(d + "provenance/%s.sigstore.json" % name, prov3)

    write(os.path.join(DEV, "dev-root.json"), root_payload)
    # The DEV log (format of `shipside devlog`): one {"body": base64} line per entry. It stands in
    # for Rekor's index search, which ShipsideSignerCore's DevlogDirectory answers from it.
    def devlog(path, bodies):
        write(os.path.join(DEV, path), b"".join(canon({"body": b64(b), "logIndex": 1000 + i}) + b"\n"
                                                for i, b in enumerate(bodies)))
    bodies = [body for _, body, _, _ in entries]
    devlog("devlog/entries.jsonl", bodies)
    # Test logs: one without the release entry (a genuine first release), and one with an extra,
    # validly signed entry under a release key that nothing in the ledger explains.
    devlog("devlog-trust-only/entries.jsonl", [b for _, b, _, d in entries if d != id1.hex()])
    hidden = sha(b"a release hidden from the ledger")
    k = release_keys[0]
    pem = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    extra = canon({"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": {
        "data": {"hash": {"algorithm": "sha256", "value": hidden.hex()}},
        "signature": {"content": b64(sign_digest(k, hidden)), "publicKey": {"content": b64(pem)}}}})
    devlog("devlog-unexplained/entries.jsonl", bodies + [extra])
    write(os.path.join(DEV, "github/compare-ahead.json"), b'{"status":"ahead","ahead_by":1,"behind_by":0}\n')
    write(os.path.join(DEV, "values.json"), json.dumps({
        "product": "demo", "channel": "dev", "repository": REPO,
        "release1": id1.hex(), "release2": id2.hex(), "commit1": COMMIT1, "commit2": COMMIT2,
        "builder": builder_entry, "artifact2": sha(art2).hex(),
        "releaseKeyIds": sorted(key_id(k) for k in release_keys),
        "rebuiltRelease": id3.hex(),
    }, indent=2, sort_keys=True).encode() + b"\n")


try:
    main()
finally:
    shutil.rmtree(TMP, ignore_errors=True)
