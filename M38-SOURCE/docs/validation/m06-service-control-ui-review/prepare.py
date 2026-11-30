#!/usr/bin/env python3
"""Capture reviewed UI bytes and prepare a patch without editing held inputs."""
from pathlib import Path
import difflib
import hashlib
import json

ROOT = Path(__file__).resolve().parents[3]
OUT = Path(__file__).resolve().parent


def digest(data):
    return hashlib.sha256(data).hexdigest()


def change_once(text, old, new):
    assert text.count(old) == 1, old[:100]
    return text.replace(old, new, 1)


def prepare():
    names = ['web/app.js', 'web/security-ui.js', 'tests/core-m05-dom.cjs']
    before = {name: (ROOT / name).read_text() for name in names}
    after = dict(before)
    after['web/app.js'] = change_once(after['web/app.js'],
        '  async function saveAdvancedServices(config){\n',
        '  async function saveAdvancedServices(config){\n'
        '    config.dhcpv6_enabled??=dhcpv6Enabled();\n'
        '    config.router_advertisements_enabled??=raEnabled();\n')

    after['web/security-ui.js'] = change_once(after['web/security-ui.js'],
        '  async function save(kind,config,revision){\n',
        '  async function save(kind,config,revision){\n'
        "    if(kind==='advanced'&&config&&typeof config==='object'&&!Array.isArray(config)){\n"
        '      const previous=state.snapshot.policy.advanced;\n'
        "      config.dhcpv6_enabled??=previous.dhcpv6_enabled??(previous.ipv6||[]).some(row=>row.enabled!==false&&row.mode!=='slaac');\n"
        '      config.router_advertisements_enabled??=previous.router_advertisements_enabled??(previous.ipv6||[]).some(row=>row.enabled!==false);\n'
        '    }\n')
    after['web/security-ui.js'] = change_once(after['web/security-ui.js'],
        '  function optionalServiceCard(key,label){\n',
        '  function optionalConfigured(key,value){\n'
        '    if(Array.isArray(value))return value.length>0;\n'
        '    if(!value)return false;\n'
        "    if(key==='time')return (value.servers||[]).length>0;\n"
        "    if(key==='routing')return Boolean(value.router_id);\n"
        "    if(key==='ha')return Boolean(value.interface&&value.local_address&&value.peer_address&&(value.virtual_addresses||[]).length);\n"
        "    if(key==='logging')return Boolean(value.host);\n"
        '    return false;\n'
        '  }\n'
        '  function optionalServiceCard(key,label){\n')
    after['web/security-ui.js'] = change_once(after['web/security-ui.js'],
        "${fact('Saved configuration',entries?`${entries.length} entries`:'Retained')}",
        "${fact('Saved configuration',entries?`${entries.length} entries`:optionalConfigured(key,value)?'Retained':'Not configured')}")
    after['web/security-ui.js'] = change_once(after['web/security-ui.js'],
        "add('management','HTTPS management',true,true,{state:'running'},'This authenticated management request completed.');",
        "add('management','Management console/API',true,true,{state:'running'},'This authenticated management request completed.');\n"
        "    add('management-ssh','SSH management',policy.management.ssh.authorized_keys.length>0||policy.management.ssh.password_authentication,policy.management.ssh_enabled,data.ssh?.service,'Awaiting the SSH-specific owned listener observation.');")
    after['web/security-ui.js'] = change_once(after['web/security-ui.js'],
        "for(const row of advanced?.services||[])rows.push({...row,label:row.id,configured:true,enabled:true,detail:'Owned process state; protocol and peer health require their own observations.'});",
        "for(const row of advanced?.services||[])if(row.id!=='management-ssh')rows.push({...row,label:row.id,configured:true,enabled:true,detail:'Owned process state; protocol and peer health require their own observations.'});")
    after['web/security-ui.js'] = change_once(after['web/security-ui.js'],
        "configured:Array.isArray(config)?config.length>0:'Retained settings',enabled:false",
        "configured:optionalConfigured(key,config),enabled:false")

    default_status = r'''  await nav('services');await until(()=>d.querySelector('[data-observed-service="management-ssh"]'),'Default service inventory');
  const serviceCells=id=>[...one(`[data-observed-service="${id}"]`).querySelectorAll('td')].map(cell=>cell.textContent.trim());
  check(serviceCells('management-ssh')[1]==='No'&&serviceCells('management-ssh')[2]==='No'&&serviceCells('management-ssh')[3]==='disabled','Disabled SSH remains visible without inventing configured keys or a running server');
  check(['time','routing','ha','logging'].every(key=>serviceCells('optional-'+key)[1]==='No'&&serviceCells('optional-'+key)[2]==='No'&&serviceCells('optional-'+key)[3]==='disabled'),'Untouched optional singleton services are unconfigured and disabled');
  check(serviceCells('management')[0]==='Management console/API','Authenticated lab management does not imply an observed HTTPS transport');
'''
    after['tests/core-m05-dom.cjs'] = change_once(after['tests/core-m05-dom.cjs'],
        "  await nav('routes');check(text().includes('Kernel routes unavailable')",
        default_status + "  await nav('routes');check(text().includes('Kernel routes unavailable')")
    regression = r'''  async function seedLegacyDisabledIpv6(interval){
    const snapshot=await api('/snapshot'),config=structuredClone(snapshot.policy.advanced);
    delete config.dhcpv6_enabled;delete config.router_advertisements_enabled;config.ipv6[0].enabled=false;config.ipv6[0].ra_interval=interval;
    const staged=await api('/advanced','PUT',{expected_revision:snapshot.policy.revision,config});
    await api('/network/confirm','POST',{id:staged.commit_id});
    await nav('dhcpv6');await click('#refresh');
    await until(()=>{const toggle=d.querySelector('[data-action="dhcpv6-entry-toggle"][data-id="0"]');return toggle?.textContent==='Enable entry'&&toggle.closest('tr').textContent.includes(`RA interval ${interval} s`);},'Distinct retained legacy IPv6 entry refresh');
    const saved=(await api('/snapshot')).policy.advanced;
    if(Object.hasOwn(saved,'dhcpv6_enabled')||Object.hasOwn(saved,'router_advertisements_enabled'))throw new Error('Legacy fixture did not retain omitted service switches');
  }
  await seedLegacyDisabledIpv6(201);
  await click('[data-action="dhcpv6-entry"][data-id="0"]');await until(()=>d.querySelector('#dhcpv6-entry-form'),'Legacy IPv6 edit');
  tick('#dhcpv6-entry-form [name="enabled"]');submit('#dhcpv6-entry-form');await networkConfirm();
  let legacySaved=(await api('/snapshot')).policy.advanced;
  check(legacySaved.ipv6[0].enabled&&legacySaved.dhcpv6_enabled===false&&legacySaved.router_advertisements_enabled===false,'Editing a retained legacy IPv6 entry preserves both independent disabled services');
  await seedLegacyDisabledIpv6(202);await nav('advanced');
  await click('[data-action="advanced-section"][data-id="ipv6"]');await until(()=>d.querySelector('#advanced-section-form'),'Legacy IPv6 JSON section');
  const sectionRows=structuredClone((await api('/snapshot')).policy.advanced.ipv6);sectionRows[0].enabled=true;
  fill('#advanced-section-form [name="config"]',JSON.stringify(sectionRows));submit('#advanced-section-form');await networkConfirm();
  legacySaved=(await api('/snapshot')).policy.advanced;
  check(legacySaved.ipv6[0].enabled&&legacySaved.dhcpv6_enabled===false&&legacySaved.router_advertisements_enabled===false,'IPv6 JSON section edits preserve omitted legacy global service intent');
  await seedLegacyDisabledIpv6(203);await nav('advanced');
  await click('[data-action="security-expert"][data-id="advanced"]');await until(()=>d.querySelector('#security-expert'),'Legacy full Advanced JSON editor');
  const fullLegacy=structuredClone((await api('/snapshot')).policy.advanced);fullLegacy.ipv6[0].enabled=true;
  fill('#security-expert [name="config"]',JSON.stringify(fullLegacy));submit('#security-expert');await networkConfirm();
  legacySaved=(await api('/snapshot')).policy.advanced;
  check(legacySaved.ipv6[0].enabled&&legacySaved.dhcpv6_enabled===false&&legacySaved.router_advertisements_enabled===false,'Full Advanced JSON edits preserve absent legacy service switches');
  await nav('dhcpv6');await click('[data-action="dhcpv6-entry-toggle"][data-id="0"]');await networkConfirm();
'''
    needle = "  await click('[data-action=\"dhcpv6-entry-toggle\"][data-id=\"0\"]');await networkConfirm();\n  check((await api('/snapshot')).policy.advanced.ipv6[0].enabled"
    after['tests/core-m05-dom.cjs'] = change_once(after['tests/core-m05-dom.cjs'], needle, regression + needle)

    files=[]
    diffs=[]
    for name in names:
        original=before[name].encode(); proposed=after[name].encode()
        stem=name.replace('/','-')
        (OUT/('before-'+stem)).write_bytes(original)
        (OUT/('proposed-'+stem)).write_bytes(proposed)
        diffs.extend(difflib.unified_diff(before[name].splitlines(True),after[name].splitlines(True),fromfile='a/'+name,tofile='b/'+name))
        files.append({'path':name,'before_sha256':digest(original),'proposed_sha256':digest(proposed),'before_bytes':len(original),'proposed_bytes':len(proposed)})
    (OUT/'proposed.diff').write_text(''.join(diffs))
    (OUT/'PROPOSAL.json').write_text(json.dumps({'schema':1,'status':'PROPOSED_NOT_APPLIED','source_files_unchanged':all((ROOT/name).read_text()==before[name] for name in names),'no_cargo_or_guest':True,'new_dom_checks':6,'files':files,'scope':['Preserve previous effective IPv6 service switches when guided or JSON edits omit them; explicit switches remain authoritative','Show disabled SSH once, with SSH-specific observation','Distinguish untouched optional singleton settings from saved configuration','Label successful management API without claiming HTTPS in lab'],'limitations':['Proposed DOM regression has not executed against a rebuilt controller','Synthetic JavaScript controls are separate from served DOM and native qualification']},indent=2)+'\n')
    print(json.dumps({'proposal':str(OUT/'PROPOSAL.json'),'files':files},indent=2))


if __name__=='__main__':
    prepare()
