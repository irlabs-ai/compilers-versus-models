"""On the lab, exercise both request interfaces with a fixture before submitting a workload."""

from pathlib import Path
import tempfile
from unittest.mock import patch
import os

from archive import ROOT, require
from provider import arguments, check_body
from rehearsal import exchange
from suite_worker import assess, bench, native, request
import transport


def check(run, work):
    spec = native.load(ROOT / "workloads" / work / "spec.json")
    build = assess.verify_build(ROOT / "workloads" / work, run)
    bare = (run / "build/bare-input.txt").read_text()
    prod = (run / "build/production-input.txt").read_text()
    require("<fn>:" in bare and all(n not in bare for n in bench.prompts.aliases(spec))
            and spec["contract"] not in bare and spec["contract"] in prod
            and "Permitted instruction spellings" not in bare and "Preprocessed target C" not in bare
            and prod.count("<" + spec["symbol"] + ">:") >= 2,
            "prompt has the wrong entry, information boundary or compiler listing")
    with tempfile.TemporaryDirectory(dir=run) as tmp:
        trial = Path(tmp)
        (trial / "build").symlink_to(run / "build", target_is_directory=True)
        results = {}
        with patch.dict(os.environ, {"OPENAI_API_KEY": "in-process-only", "OPENAI_PROJECT_ID": "rehearsal"}), exchange(trial, work):
            for kind in bench.prompts.CONDITIONS:
                arm = "terra-" + kind + "-1"
                args = arguments(trial, work, arm, 1)
                receipt = request.run(args)
                check_body(trial, work, arm, args.slot, "rehearse")
                require(receipt["status"] == "solution", "fixture failed to decode")
                assembly = native.load(args.slot / "solution.json")["functions"][args.functions[0]]
                _, mat = assess.materialize(run, trial / kind, spec, build, assembly, arm)
                results[kind] = {"input_sha256": native.digest(args.input_file),
                                 "object_sha256": mat["object_sha256"], "elf_sha256": mat["sha256"]}
        require(results["bare"]["elf_sha256"] == results["production"]["elf_sha256"]
                and results["bare"]["object_sha256"] == results["production"]["object_sha256"]
                and results["bare"]["input_sha256"] != results["production"]["input_sha256"],
                "the prompt interface changed the executable for the same fixture")
    transport.save_json(run / "prompt-rehearsal.json", results)
    print(work, "both rehearsal requests decoded and linked to identical binaries", flush=True)
