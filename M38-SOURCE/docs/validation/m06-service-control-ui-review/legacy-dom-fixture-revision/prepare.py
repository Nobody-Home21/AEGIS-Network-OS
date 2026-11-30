#!/usr/bin/env python3
"""Prepare a DOM-only revision; never edit the held executable fixture."""
from pathlib import Path
import difflib
import hashlib
import json

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
SOURCE = ROOT / "tests/core-m05-dom.cjs"
EXPECTED = "a26e5ecbf632eac91fac9cb911120b5ee9f696dc3e87d8379b58e1686add6b11"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_once(name, data):
    path = HERE / name
    if path.exists() and path.read_bytes() != data:
        raise RuntimeError(f"Refusing to replace preserved proposal: {name}")
    path.write_bytes(data)


before = SOURCE.read_bytes()
assert digest(before) == EXPECTED, "Held DOM fixture differs from reviewed input"
text = before.decode()


def replace_once(old, new):
    global text
    assert text.count(old) == 1, f"Expected one exact source anchor: {old[:70]}"
    text = text.replace(old, new, 1)


replace_once("const checks=[],errors=[];", "const checks=[],errors=[],advancedUiWrites=[];")
replace_once(
    "async function until(fn,message)",
    """// Record only flag-presence/false booleans from real UI requests; never retain bodies or headers.
function observeAdvancedUiWrite(target,options){
  if(target.pathname!=='/api/advanced'||options?.method!=='PUT')return;
  try{
    const config=JSON.parse(options.body).config;
    advancedUiWrites.push({dhcpv6_present:Object.hasOwn(config,'dhcpv6_enabled'),dhcpv6_false:config.dhcpv6_enabled===false,ra_present:Object.hasOwn(config,'router_advertisements_enabled'),ra_false:config.router_advertisements_enabled===false});
  }catch{advancedUiWrites.push({invalid_body:true});}
}
function explicitDisabledAdvancedUiWrite(){return advancedUiWrites.length===1&&['dhcpv6_present','dhcpv6_false','ra_present','ra_false'].every(key=>advancedUiWrites[0][key]===true);}
async function until(fn,message)""",
)
replace_once(
    "w.fetch=(url,options)=>{const target=new URL(url,base);",
    "w.fetch=(url,options)=>{const target=new URL(url,base);observeAdvancedUiWrite(target,options);",
)
replace_once(
    """  async function seedLegacyDisabledIpv6(interval){
    const snapshot=await api('/snapshot'),config=structuredClone(snapshot.policy.advanced);
    delete config.dhcpv6_enabled;delete config.router_advertisements_enabled;config.ipv6[0].enabled=false;config.ipv6[0].ra_interval=interval;
    const staged=await api('/advanced','PUT',{expected_revision:snapshot.policy.revision,config});
    await api('/network/confirm','POST',{id:staged.commit_id});""",
    """  async function seedLegacyDisabledIpv6(interval){
    // Supported lab-only whole-policy mutation intentionally creates the historical omitted shape.
    // The protected Advanced mutation preserves current intent and cannot create this legacy seed.
    if((await api('/firewall')).live_enforcement!==false)throw new Error('Legacy policy fixture requires the lab controller');
    const snapshot=await api('/snapshot'),policy=structuredClone(snapshot.policy),config=policy.advanced;
    delete config.dhcpv6_enabled;delete config.router_advertisements_enabled;config.ipv6[0].enabled=false;config.ipv6[0].ra_interval=interval;
    const staged=await api('/policy','PUT',{expected_revision:snapshot.policy.revision,policy});
    await api('/policy/confirm','POST',{id:staged.commit_id});""",
)
replace_once(
    "    if(Object.hasOwn(saved,'dhcpv6_enabled')||Object.hasOwn(saved,'router_advertisements_enabled'))throw new Error('Legacy fixture did not retain omitted service switches');\n  }",
    "    if(Object.hasOwn(saved,'dhcpv6_enabled')||Object.hasOwn(saved,'router_advertisements_enabled'))throw new Error('Legacy fixture did not retain omitted service switches');\n    if(saved.ipv6[0]?.enabled!==false||saved.ipv6[0]?.ra_interval!==interval)throw new Error('Legacy fixture did not retain the distinct disabled entry');\n    advancedUiWrites.length=0;\n  }",
)
for old, new in (
    ("Editing a retained legacy IPv6 entry preserves both independent disabled services", "Guided legacy IPv6 edit explicitly sends and preserves both independent disabled services"),
    ("IPv6 JSON section edits preserve omitted legacy global service intent", "IPv6 section JSON edit explicitly sends and preserves omitted legacy service intent"),
    ("Full Advanced JSON edits preserve absent legacy service switches", "Full Advanced JSON edit explicitly sends and preserves absent legacy service switches"),
):
    replace_once(
        f"check(legacySaved.ipv6[0].enabled&&legacySaved.dhcpv6_enabled===false&&legacySaved.router_advertisements_enabled===false,'{old}');",
        f"check(explicitDisabledAdvancedUiWrite()&&legacySaved.ipv6[0].enabled&&legacySaved.dhcpv6_enabled===false&&legacySaved.router_advertisements_enabled===false,'{new}');",
    )

after = text.encode()
assert before.decode().count("check(") == text.count("check("), "Assertion count changed"
assert text.count("await seedLegacyDisabledIpv6(") == 3
assert all(f"await seedLegacyDisabledIpv6({interval});" in text for interval in (201, 202, 203))
assert SOURCE.read_bytes() == before, "Held source changed during preparation"
diff = "".join(difflib.unified_diff(before.decode().splitlines(True), text.splitlines(True), fromfile="a/tests/core-m05-dom.cjs", tofile="b/tests/core-m05-dom.cjs")).encode()
write_once("before-core-m05-dom.cjs", before)
write_once("proposed-core-m05-dom.cjs", after)
write_once("proposed.diff", diff)
inputs = []
for name in ("src/runtime.rs", "src/server.rs", "src/advanced.rs", "web/app.js", "web/security-ui.js"):
    data = (ROOT / name).read_bytes()
    inputs.append({"path": name, "bytes": len(data), "sha256": digest(data)})
receipt = {
    "schema": 1,
    "status": "PREPARED_NOT_APPLIED_OR_SERVED",
    "changed_path": "tests/core-m05-dom.cjs",
    "before_sha256": digest(before),
    "proposed_sha256": digest(after),
    "proposed_bytes": len(after),
    "diff_sha256": digest(diff),
    "source_anchors": inputs,
    "fixture_route": {
        "lab_only": True,
        "guard": "GET /firewall must explicitly return live_enforcement=false",
        "mutation": "PUT /policy {expected_revision,policy}; POST /policy/confirm {id}",
        "scope": "Supported lab fixture route stores actual None Advanced flags; live Runtime::replace_policy refuses service edits.",
        "confirmation": "The actual saved snapshot must omit both keys and retain a disabled row with distinct RA interval.",
    },
    "request_observation": {
        "path": "Existing real window.fetch shim before its unchanged fetch(target,options)",
        "selected_request": "PUT /api/advanced",
        "recorded_fields": ["dhcpv6_present", "dhcpv6_false", "ra_present", "ra_false"],
        "recorded_values": "Booleans only; malformed bodies record invalid_body=true; no body, auth header or secret retained.",
        "criterion": "Exactly one outgoing UI mutation, both flags present and exactly false, plus actual saved disabled globals after each guided/section/full editor.",
        "mutation_retries_added": False,
    },
    "unchanged": [
        "Three factory service status assertions",
        "Three legacy editor assertions remain three assertions",
        "Distinct RA201/202/203 rendered-refresh proof",
        "All other existing packet/service/UI assertions and mutation retry policy",
        "web/app.js, web/security-ui.js and all production Rust",
    ],
    "expected_counts": {"core": 43, "all_dom": 256, "change": 0},
    "limitations": [
        "This preparation is not a served-DOM, source-suite or native PASS.",
        "Protected Advanced omission-retention behavior is independently covered by OS source tests; this fixture intentionally uses the lab whole-policy route to reproduce historical stored shape.",
        "No live whole-policy service mutation is authorized or attempted.",
    ],
}
write_once("PROPOSAL.json", (json.dumps(receipt, indent=2) + "\n").encode())
print(json.dumps({"status": receipt["status"], "before": digest(before), "proposed": digest(after), "proposal_sha256": digest((HERE / "PROPOSAL.json").read_bytes())}))
