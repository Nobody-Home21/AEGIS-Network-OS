#!/usr/bin/env python3
"""Review the external DOM expected-count adjustment without running a DOM suite."""
import ast
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def identity(path):
    data = path.read_bytes()
    return {"path": str(path.relative_to(ROOT)), "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest()}


def suites(text):
    tree = ast.parse(text)
    assignments = [node for node in tree.body if isinstance(node, ast.Assign)
                   and any(isinstance(t, ast.Name) and t.id == "SUITES" for t in node.targets)]
    assert len(assignments) == 1
    return ast.literal_eval(assignments[0].value)


def main():
    prepared = json.loads((HERE / "PREPARATION.json").read_text())
    before = HERE / "runner-before.py"
    after = HERE / "runner-as-prepared.py"
    test = ROOT / "tests/security-m06-dom.cjs"
    for path, key in [(before, "runner_before_sha256"),
                      (after, "runner_as_prepared_sha256"),
                      (test, "security_test_sha256")]:
        assert identity(path)["sha256"] == prepared[key]
    old, new = before.read_text(), after.read_text()
    old_row = "('security-m06-dom', 'results.json', 35)"
    new_row = "('security-m06-dom', 'results.json', 44)"
    assert old.count(old_row) == 1 and new.count(new_row) == 1
    assert old.replace(old_row, new_row) == new
    expected_before, expected_after = suites(old), suites(new)
    assert expected_before[:3] == expected_after[:3]
    assert [entry[2] for entry in expected_after] == [106, 53, 24, 44]

    # Node's bundled parser only reads the file; no test application, HTTP
    # service, credential operation or browser is started by this inventory.
    parser = r'''
const fs=require("node:fs"), acorn=require("internal/deps/acorn/acorn/dist/acorn");
const source=fs.readFileSync(process.argv[1],"utf8");
const start=source.indexOf(" nav('providers');"), end=source.indexOf(" nav('learning');",start);
if(start<0 || end<=start) throw Error("credential section boundaries missing");
const tree=acorn.parse(source,{ecmaVersion:"latest",locations:true});
const checks=[];
function visit(value){
  if(!value || typeof value!=="object") return;
  if(value.type==="CallExpression" && value.callee.type==="Identifier" && value.callee.name==="check"){
    const label=value.arguments[1];
    if(label?.type!=="Literal" || typeof label.value!=="string") throw Error("nonliteral assertion label");
    checks.push({line:value.loc.start.line,name:label.value,credential_section:value.start>=start&&value.end<=end});
  }
  for(const [key,child] of Object.entries(value)){
    if(key==="loc") continue;
    if(Array.isArray(child)) child.forEach(visit); else if(child && typeof child==="object") visit(child);
  }
}
visit(tree);
process.stdout.write(JSON.stringify({parser_version:acorn.version,checks},null,2)+"\n");
'''
    command = [shutil.which("node"), "--expose-internals", "-e", parser, str(test)]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=15, check=True)
    inventory = json.loads(completed.stdout)
    rows = inventory["checks"]
    credentials = [row for row in rows if row["credential_section"]]
    assert len(rows) == 44 and len(credentials) == 9
    assert len({row["name"] for row in rows}) == 44
    assert len(rows) - len(credentials) == 35
    (HERE / "independent-assertion-inventory.json").write_text(completed.stdout)
    result = {
        "result": "PASS", "scope": "Independent source and expected-inventory review only",
        "inputs": [identity(path) for path in [HERE / "PREPARATION.json", before, after, test]],
        "runner_delta": "Exactly one security suite expected-count literal changed from 35 to 44",
        "other_expected_counts": [106, 53, 24],
        "strict_result_count_and_binary_hash_checks_unchanged": True,
        "all_other_runner_bytes_unchanged": True,
        "parser": "Node bundled Acorn " + inventory["parser_version"],
        "static_assertion_calls": len(rows),
        "credential_assertion_calls": credentials,
        "other_assertion_calls": len(rows) - len(credentials),
        "static_inventory": identity(HERE / "independent-assertion-inventory.json"),
        "reviewer": identity(Path(__file__)),
        "dom_suite_executed": False,
        "limitations": ["No DOM/API success, native enforcement or installed persistence is claimed",
                        "The final runner must execute all four suites and derive their actual outcomes"]
    }
    (HERE / "INDEPENDENT-REVIEW.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"result": "PASS", "static_assertions": 44,
                      "credential_assertions": 9,
                      "receipt": identity(HERE / "INDEPENDENT-REVIEW.json")}))


if __name__ == "__main__":
    main()
