#!/usr/bin/env python3
"""Generates the synthetic provenance fixtures in this directory.

Run from anywhere: python3 -I generate.py   (needs OpenSSL >= 3.4 on PATH)

Everything here is made-up test PKI. Private keys live only in a temporary directory and are
deleted afterwards; only certificates, bundles and a trusted_root.json are written.

Outputs:
  trusted_root.json         a Sigstore trusted root with a test Fulcio CA and a test TSA
  trusted_root_noncritical_tsa.json   the same, but the TSA key's pinned certificate has a
                            non-critical timeStamping EKU (must be refused)
  manifest-*.json           build manifests: ok, docker mode not approved, not hosted
  github-ok.sigstore.json   github-actions provenance, RFC 3161 timestamp, subjects = artifact
                            and manifest-ok.json (valid)
  github-set.sigstore.jsonl two bundles, same identity: artifact, then the manifest (refused)
  github-set-together.sigstore.jsonl  a set where one bundle names artifact and manifest (valid)
  github-set-other-run.sigstore.jsonl  the manifest attested by another workflow run
  github-docker-mode / github-unhosted   manifests that the builder must refuse
  github-manifest-misnamed  the manifest's digest under another subject name (refused)
  github-manifest-twice     two subjects named build-manifest.json (refused)
  github-expired / github-wrong-issuer / github-rogue-ca / github-other-tsa
                            negative cases named after their defect
  dsse-key.json             dsse-key provenance (Shipside envelope with a Rekor proof)
  dsse-key-split-deps.json  repository and commit named in two different dependencies
  values.json               the identities and digests the tests expect
"""
import base64, hashlib, json, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
WORKFLOW = "example-org/shipside/.github/workflows/build.yml"
WORKFLOW_COMMIT = "1111111111111111111111111111111111111111"
REPOSITORY = "https://github.com/example-org/app"
SOURCE_COMMIT = "2222222222222222222222222222222222222222"
ARTIFACT_DIGEST = hashlib.sha256(b"synthetic artifact\n").hexdigest()
DSSE_IMAGE = "3" * 64
DSSE_BUILDER = "dsse:test-builder@" + DSSE_IMAGE
LOG_ORIGIN = "test-log.example - 42"

tmp = tempfile.mkdtemp()


def sh(*args, stdin=None):
    return subprocess.run(args, cwd=tmp, check=True, capture_output=True, input=stdin).stdout


def path(name):
    return os.path.join(tmp, name)


def key(name, curve):
    sh("openssl", "ecparam", "-name", curve, "-genkey", "-noout", "-out", name + ".key")


def cert(name, subj, issuer=None, curve="prime256v1", ext="", days=("20200101000000Z", "20991231000000Z"),
         reuse_key=None, serial=None):
    if reuse_key:
        sh("cp", reuse_key + ".key", name + ".key")
    else:
        key(name, curve)
    with open(path(name + ".ext"), "w") as f:
        f.write(ext)
    sh("openssl", "req", "-new", "-key", name + ".key", "-subj", subj, "-out", name + ".csr")
    args = ["openssl", "x509", "-req", "-in", name + ".csr", "-out", name + ".pem",
            "-not_before", days[0], "-not_after", days[1], "-extfile", name + ".ext", "-sha384",
            "-set_serial", serial or str(int.from_bytes(os.urandom(8), "big"))]
    if issuer:
        args += ["-CA", issuer + ".pem", "-CAkey", issuer + ".key"]
    else:
        args += ["-key", name + ".key"]
    sh(*args)
    sh("openssl", "x509", "-in", name + ".pem", "-outform", "DER", "-out", name + ".der")
    return open(path(name + ".der"), "rb").read()


CA_EXT = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"


def fulcio_ext(issuer="https://token.actions.githubusercontent.com", run="1"):
    signer = "https://github.com/" + WORKFLOW + "@refs/heads/main"
    vals = {8: issuer, 9: signer, 10: WORKFLOW_COMMIT, 11: "github-hosted", 12: REPOSITORY, 13: SOURCE_COMMIT,
            21: "https://github.com/example-org/app/actions/runs/%s/attempts/1" % run}
    lines = ["basicConstraints=critical,CA:FALSE", "keyUsage=critical,digitalSignature",
             "extendedKeyUsage=codeSigning", "subjectAltName=critical,URI:" + signer,
             "authorityKeyIdentifier=keyid"]
    lines += ["1.3.6.1.4.1.57264.1.%d=ASN1:UTF8String:%s" % (k, v) for k, v in vals.items()]
    return "\n".join(lines) + "\n"


def b64(b):
    return base64.b64encode(b).decode()


def pae(t, p):
    return b"DSSEv1 %d %s %d %s" % (len(t), t.encode(), len(p), p)


def sign(keyname, data):
    with open(path("msg.bin"), "wb") as f:
        f.write(data)
    return sh("openssl", "dgst", "-sha256", "-sign", keyname + ".key", "msg.bin")


def timestamp(tsa, data):
    with open(path("ts.data"), "wb") as f:
        f.write(data)
    with open(path("tsaserial"), "w") as f:
        f.write("01\n")
    with open(path("tsa.cnf"), "w") as f:
        f.write("[ tsa ]\ndefault_tsa = t\n[ t ]\nserial = ./tsaserial\nsigner_digest = sha256\n"
                "default_policy = 1.3.6.1.4.1.57264.2\ndigests = sha256\naccuracy = secs:1\n"
                "ordering = no\ntsa_name = no\ness_cert_id_chain = no\ness_cert_id_alg = sha256\n")
    sh("openssl", "ts", "-query", "-data", "ts.data", "-sha256", "-no_nonce", "-out", "q.tsq")
    sh("openssl", "ts", "-reply", "-queryfile", "q.tsq", "-config", "tsa.cnf", "-inkey", tsa + ".key",
       "-signer", tsa + ".pem", "-out", "r.tsr")
    return open(path("r.tsr"), "rb").read()


def statement(extra_predicate=None, subjects=None):
    s = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://slsa.dev/provenance/v1",
        "subject": subjects if subjects is not None else [{"digest": {"sha256": ARTIFACT_DIGEST}, "name": "app.tar.gz"}],
        "predicate": extra_predicate or {"buildDefinition": {"buildType": "https://example.invalid/build"}},
    }
    return json.dumps(s, sort_keys=True, separators=(",", ":")).encode()


ART_SUBJECT = {"digest": {"sha256": ARTIFACT_DIGEST}, "name": "app.tar.gz"}


def manifest_subject(m):
    return {"digest": {"sha256": hashlib.sha256(m).hexdigest()}, "name": "build-manifest.json"}


def sigstore_bundle(leaf_der, leaf_key, tsa, subjects):
    payload = statement(subjects=subjects)
    sig = sign(leaf_key, pae("application/vnd.in-toto+json", payload))
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {
            "certificate": {"rawBytes": b64(leaf_der)},
            "timestampVerificationData": {"rfc3161Timestamps": [{"signedTimestamp": b64(timestamp(tsa, sig))}]},
        },
        "dsseEnvelope": {"payload": b64(payload), "payloadType": "application/vnd.in-toto+json",
                         "signatures": [{"sig": b64(sig)}]},
    }


def authority(chain, cn):
    return {"subject": {"organization": "Shipside Test", "commonName": cn}, "uri": "test.invalid",
            "certChain": {"certificates": [{"rawBytes": b64(c)} for c in chain]},
            "validFor": {"start": "2020-01-01T00:00:00Z"}}


def write(name, obj):
    with open(os.path.join(HERE, name), "w") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write("\n")


def write_lines(name, objs):
    with open(os.path.join(HERE, name), "w") as f:
        for o in objs:
            f.write(json.dumps(o, sort_keys=True, separators=(",", ":")) + "\n")


def write_bytes(name, b):
    with open(os.path.join(HERE, name), "wb") as f:
        f.write(b)


def manifest(runner="ubuntu-24.04-arm", docker=False, hosted=True):
    return json.dumps({"docker": docker, "hostedRunner": hosted, "inputsSha256": "4" * 64, "runner": runner},
                      sort_keys=True, separators=(",", ":")).encode()


def main():
    root = cert("root", "/O=Shipside Test/CN=Test Fulcio Root", curve="secp384r1", ext=CA_EXT)
    inter = cert("inter", "/O=Shipside Test/CN=Test Fulcio Intermediate", "root", curve="secp384r1",
                 ext=CA_EXT + "authorityKeyIdentifier=keyid\n")
    tsa_root = cert("tsaroot", "/O=Shipside Test/CN=Test TSA Root", curve="secp384r1", ext=CA_EXT)
    tsa_ext = ("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
               "extendedKeyUsage=critical,timeStamping\nauthorityKeyIdentifier=keyid\n")
    tsa = cert("tsa", "/O=Shipside Test/CN=Test TSA", "tsaroot", ext=tsa_ext)
    rogue_root = cert("rogue", "/O=Shipside Test/CN=Test Fulcio Root", curve="secp384r1", ext=CA_EXT)
    rogue_tsa_root = cert("rtsaroot", "/O=Shipside Test/CN=Test TSA Root", curve="secp384r1", ext=CA_EXT)
    cert("rtsa", "/O=Shipside Test/CN=Test TSA", "rtsaroot", ext=tsa_ext)

    ok = cert("leaf", "/O=Shipside Test/CN=leaf", "inter", ext=fulcio_ext())
    other_run = cert("leaf2", "/O=Shipside Test/CN=leaf", "inter", ext=fulcio_ext(run="2"))
    expired = cert("leafx", "/O=Shipside Test/CN=leaf", "inter", ext=fulcio_ext(),
                   days=("20200101000000Z", "20200102000000Z"))
    wrong = cert("leafw", "/O=Shipside Test/CN=leaf", "inter", ext=fulcio_ext("https://accounts.example.com"))
    rogue = cert("leafr", "/O=Shipside Test/CN=leaf", "rogue", ext=fulcio_ext())
    # A second certificate for the TSA's key (same issuer and serial, so it matches the token's
    # signer id) whose timeStamping EKU is not critical; RFC 3161 requires it critical. It is
    # pinned alone as another authority; tokens from the TSA key must not verify through it.
    tsa_serial = sh("openssl", "x509", "-in", "tsa.pem", "-noout", "-serial").decode().strip().split("=")[1]
    tsa_soft = cert("tsasoft", "/O=Shipside Test/CN=Test TSA", "tsaroot", reuse_key="tsa", serial="0x" + tsa_serial,
                    ext=tsa_ext.replace("extendedKeyUsage=critical,timeStamping", "extendedKeyUsage=timeStamping"))

    write("trusted_root.json", {
        "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
        "certificateAuthorities": [authority([inter, root], "Test Fulcio Root")],
        "timestampAuthorities": [authority([tsa, tsa_root], "Test TSA")],
    })
    m_ok, m_docker, m_unhosted = manifest(), manifest(docker=True), manifest(hosted=False)
    write_bytes("manifest-ok.json", m_ok)
    write_bytes("manifest-docker.json", m_docker)
    write_bytes("manifest-unhosted.json", m_unhosted)
    both = [ART_SUBJECT, manifest_subject(m_ok)]
    write("github-ok.sigstore.json", sigstore_bundle(ok, "leaf", "tsa", both))
    # Same identity but separate attestations: refused (two builds in one run share the identity).
    write_lines("github-set.sigstore.jsonl", [sigstore_bundle(ok, "leaf", "tsa", [ART_SUBJECT]),
                                              sigstore_bundle(ok, "leaf", "tsa", [manifest_subject(m_ok)])])
    # A set in which one attestation names both the artifact and the manifest: accepted.
    write_lines("github-set-together.sigstore.jsonl", [sigstore_bundle(ok, "leaf", "tsa", [ART_SUBJECT]),
                                                       sigstore_bundle(ok, "leaf", "tsa", both)])
    write_lines("github-set-other-run.sigstore.jsonl", [sigstore_bundle(ok, "leaf", "tsa", [ART_SUBJECT]),
                                                        sigstore_bundle(other_run, "leaf2", "tsa", [manifest_subject(m_ok)])])
    # The manifest's bytes attested under another subject name (a build output equal to a forged
    # manifest): refused. And two subjects named build-manifest.json: refused.
    renamed = dict(manifest_subject(m_ok), name="out/other.bin")
    write("github-manifest-misnamed.sigstore.json", sigstore_bundle(ok, "leaf", "tsa", [ART_SUBJECT, renamed]))
    write("github-manifest-twice.sigstore.json", sigstore_bundle(ok, "leaf", "tsa", [
        ART_SUBJECT, manifest_subject(m_ok), manifest_subject(m_docker)]))
    write("github-docker-mode.sigstore.json", sigstore_bundle(ok, "leaf", "tsa", [ART_SUBJECT, manifest_subject(m_docker)]))
    write("github-unhosted.sigstore.json", sigstore_bundle(ok, "leaf", "tsa", [ART_SUBJECT, manifest_subject(m_unhosted)]))
    write("github-expired.sigstore.json", sigstore_bundle(expired, "leafx", "tsa", both))
    write("github-wrong-issuer.sigstore.json", sigstore_bundle(wrong, "leafw", "tsa", both))
    write("github-rogue-ca.sigstore.json", sigstore_bundle(rogue, "leafr", "tsa", both))
    write("github-other-tsa.sigstore.json", sigstore_bundle(ok, "leaf", "rtsa", both))
    write("trusted_root_noncritical_tsa.json", {
        "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
        "certificateAuthorities": [authority([inter, root], "Test Fulcio Root")],
        "timestampAuthorities": [authority([tsa_soft, tsa_root], "Test TSA soft")],
    })

    # dsse-key: a Shipside envelope signed by a builder key, logged in a one-leaf test log.
    key("builder", "prime256v1")
    key("log", "prime256v1")

    def point(name):
        der = sh("openssl", "ec", "-in", name + ".key", "-pubout", "-outform", "DER")
        return der, der[-65:]

    _, builder_point = point("builder")
    log_spki, log_point = point("log")
    builder_pem = sh("openssl", "ec", "-in", "builder.key", "-pubout")
    payload = statement({
        "buildDefinition": {"resolvedDependencies": [
            {"digest": {"gitCommit": SOURCE_COMMIT}, "uri": "git+" + REPOSITORY + "@refs/heads/main"}]},
        "runDetails": {"builder": {"id": DSSE_BUILDER}, "metadata": {"finishedOn": "2026-11-01T12:00:00Z"}},
    })
    ptype = "application/vnd.in-toto+json"
    digest = hashlib.sha256(pae(ptype, payload)).digest()
    sig = sign("builder", pae(ptype, payload))
    body = json.dumps({"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": {
        "data": {"hash": {"algorithm": "sha256", "value": digest.hex()}},
        "signature": {"content": b64(sig), "publicKey": {"content": b64(builder_pem)}}}},
        sort_keys=True, separators=(",", ":")).encode()
    leaf_hash = hashlib.sha256(b"\x00" + body).digest()
    text = ("%s\n1\n%s\n" % (LOG_ORIGIN, b64(leaf_hash))).encode()
    hint = hashlib.sha256(log_spki).digest()[:4]
    note = text + b"\n" + "— test-log ".encode() + base64.b64encode(hint + sign("log", text)) + b"\n"
    keyobj = {"keytype": "ecdsa", "keyval": {"public": builder_point.hex()}, "scheme": "ecdsa-sha2-nistp256"}
    keyid = hashlib.sha256(json.dumps(keyobj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    write("dsse-key.json", {
        "payloadType": ptype, "payload": b64(payload), "signatures": [{"keyid": keyid, "sig": b64(sig)}],
        "rekor": {"logIndex": 7, "leafIndex": 0, "treeSize": 1, "rootHash": leaf_hash.hex(), "hashes": [],
                  "body": b64(body), "checkpoint": b64(note)},
    })
    # Variant: the repository and the commit are named, but in two different entries.
    split_payload = statement({
        "buildDefinition": {"resolvedDependencies": [
            {"digest": {"gitCommit": "5" * 40}, "uri": "git+" + REPOSITORY + "@refs/heads/main"},
            {"digest": {"gitCommit": SOURCE_COMMIT}, "uri": "git+https://github.com/example-org/other@refs/heads/main"}]},
        "runDetails": {"builder": {"id": DSSE_BUILDER}},
    })
    split_digest = hashlib.sha256(pae(ptype, split_payload)).digest()
    split_sig = sign("builder", pae(ptype, split_payload))
    split_body = json.dumps({"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": {
        "data": {"hash": {"algorithm": "sha256", "value": split_digest.hex()}},
        "signature": {"content": b64(split_sig), "publicKey": {"content": b64(builder_pem)}}}},
        sort_keys=True, separators=(",", ":")).encode()
    split_leaf = hashlib.sha256(b"\x00" + split_body).digest()
    split_text = ("%s\n1\n%s\n" % (LOG_ORIGIN, b64(split_leaf))).encode()
    split_note = split_text + b"\n" + "\u2014 test-log ".encode() + base64.b64encode(hint + sign("log", split_text)) + b"\n"
    write("dsse-key-split-deps.json", {
        "payloadType": ptype, "payload": b64(split_payload), "signatures": [{"keyid": keyid, "sig": b64(split_sig)}],
        "rekor": {"logIndex": 8, "leafIndex": 0, "treeSize": 1, "rootHash": split_leaf.hex(), "hashes": [],
                  "body": b64(split_body), "checkpoint": b64(split_note)},
    })
    write("values.json", {
        "workflow": WORKFLOW, "workflowCommit": WORKFLOW_COMMIT, "repository": REPOSITORY,
        "sourceCommit": SOURCE_COMMIT, "artifactSHA256": ARTIFACT_DIGEST,
        "modes": [{"runner": "ubuntu-24.04-arm", "docker": False}],
        "dsseBuilder": {"id": DSSE_BUILDER, "image": DSSE_IMAGE, "point": builder_point.hex()},
        "log": {"origin": LOG_ORIGIN, "point": log_point.hex()},
    })


try:
    main()
finally:
    subprocess.run(["rm", "-rf", tmp])
