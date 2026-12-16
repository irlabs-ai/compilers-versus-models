"""Identify frozen campaign sources and validate the documented proof-engine recovery."""

import hashlib

from archive import ROOT, digest, require
from identity import rules
from suite_worker import native

DRESS_RULES = "8250d2b0e2cff1e51fe41bbd83a1333053f68011ec2faea323412e165c2fdd75"
PUBLICATION_RULES = "56c54420b670836c742b6b81bec3d8271025f3248901855f9f5e7d48fe08ca69"
BLOG_RULES = "e6069520fd40b39e2adde1838a74a02243a4cfc866e44beff274eac8dca39514"
# The selected publication recorded this source fingerprint before the checks were
# consolidated. Its original request chains and evidence packets carry that identity.
PUBLISHED_BEHAVIORAL_RULES = "8803a5cd54cb8c4ee38c0b34a63802b206567e3e8717fe775935324d4c200076"
PUBLISHED_PROMPT_RULES = "54be8163847fd93c6e932b34b5d51fe42a873277fd4658469d7e1bb0abedc66d"
FROZEN_SOURCES = {
    ("rehearse", DRESS_RULES): "91068b3a90deadb9b5684f944c7331abb569c6d2fcf84fe323e0eb61e1521995",
    ("rehearse", PUBLICATION_RULES): "12af2723fdbc78286077a5ae6ce6346f0bc5e25f3a60f76e313d812bfcc5af73",
    ("fresh", BLOG_RULES): "6afd92efa987e9a1b03227ed5f76b720d30d980233c7f4a0de63050a26527410",
}


def behavioral_rules(signature):
    return signature not in {s for _, s in FROZEN_SOURCES}


def registration_digest(signature):
    if signature == PUBLISHED_PROMPT_RULES:
        return "f86ad3d4d458bd27ed772062dc7b87f4e51a8e57224a3be7c38ac270e572a299"
    if signature == PUBLISHED_BEHAVIORAL_RULES:
        return "18b2c3ec774d48e57d8d238bd47c165853cfd8726798ce2523a6f01eca3b8bcc"
    if not behavioral_rules(signature):
        return "45271771c02a0ea29c5d08355d46d36fc52cebdd26d6d7878acd6c3d2257bfa9"
    return digest(ROOT / "register.json")


def registration(report, mode, signature):
    if signature in (PUBLISHED_BEHAVIORAL_RULES, PUBLISHED_PROMPT_RULES) or signature == rules():
        return {}
    require((mode, signature) in FROZEN_SOURCES, "unsupported experiment revision")
    filename = "registration-source.tgz"
    expected = FROZEN_SOURCES[mode, signature]
    require(digest(report / filename) == expected, "missing or altered registration source")
    return {filename: expected}


def verify_recovery(run, meta):
    if (meta["mode"], meta["rules_sha256"], meta["id"], meta["workload"]) != (
        "fresh", BLOG_RULES, "blog-01", "croaring-search"
    ):
        return
    area = run / "implementation-notes/symbolic-operation"
    rec = native.load(area / "recovery.json")
    handler = b"ValueError,angr.errors.AngrError,angr.errors.SimOperationError)"
    resumed = (area / "symbolic.py").read_bytes()
    original = resumed.replace(handler, b"ValueError,angr.errors.AngrError)")
    require(
        resumed.count(handler) == 1
        and rec["original_symbolic_sha256"] == hashlib.sha256(original).hexdigest()
        == "aaeec1a5cfe8381d5d26eccdeb3f3d3f8f84f9431e4c5efbc34857d5c424f872"
        and rec["used_symbolic_sha256"] == digest(area / "symbolic.py")
        and rec["adapter_sha256"] == digest(area / "resume.py")
        == "6bb44f4f6f9060bddc44480b84de464c380f5f0a3f4e7a1a9f0314b5c87a7e19"
        and rec["original_traceback_sha256"] == digest(area / "traceback.txt")
        and "angr.errors.SimOperationError:" in (area / "traceback.txt").read_text(),
        "proof recovery source or diagnostic changed",
    )
    bound = ["audit-window.json", "comparison/assessment.json", "submission-freeze.json",
             "comparison/screen/samples.jsonl", "comparison/holdout/samples.jsonl"]
    receipts = sorted(run.glob("attempts/*/*/receipt.json"))
    require(
        len(receipts) == 6
        and rec["frozen_files"] == {
            str(p.relative_to(run)): digest(p) for p in [*(run / name for name in bound), *receipts]
        },
        "proof recovery inputs, deadline, timing samples or receipts changed",
    )
    verdicts = native.load(run / "verification/verdicts.json")
    for verdict in verdicts.values():
        proof = native.load(run / "verification" / verdict["elf"] / "proof.json")
        require(proof["induction"]["source"] == "unrecognized loop", "recorded loop classification")
    audit = run / "candidate-audit"
    shapes = native.load(audit / "croaring-search/symbolic/symbolic.json")["arms"]["terra-3"]["cases"]
    unsupported = {tuple(c["shape"]) for c in shapes
                   if c["answer"] == "unknown" and "Iop_And32" in c.get("reason", "")}
    reported = native.load(audit / "proof-outcomes.json")["arms"]["terra-3"]["open_cases"]
    require(unsupported and unsupported == {tuple(s) for s in reported}, "unsupported search shapes")


def check_independent_replay(report, row):
    filename = "croaring-terra3-replay.json"
    observed = native.load(report / filename)
    shapes = row["proof_open_shapes"]
    require(
        observed == {
            "workload": row["workload"], "draw": row["variant"], "elf_sha256": row["elf_sha256"],
            "domain_cases": row["proof_domain_cases"], "lengths": sorted({shape[0] for shape in shapes}),
            "published_proof_passed": row["proof_passed"], "replay_matches": True,
            "same_unsupported_shapes": len(shapes),
        },
        "independent search replay differs from the published ELF or proof outcomes",
    )
    return {filename: digest(report / filename)}
