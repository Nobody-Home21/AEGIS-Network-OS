#!/usr/bin/env python3
"""M31 offline SD-WAN policy and NAT design compiler. NEVER applies firewall/routes.

The output is a candidate for future integration into AEGIS's authoritative nft
compiler. It must not be executed against a live appliance. It deliberately
rejects IPv6 steering (IPv6 SNAT/return-path requires a separate design).
"""
import argparse
import ipaddress
import json
import re
from pathlib import Path

class Invalid(ValueError):
    pass

def require(ok, message):
    if not ok:
        raise Invalid(message)

def uint(value, lower, upper, key):
    require(type(value) is int and lower <= value <= upper, key + ' out of range')
    return value

def iface(value):
    require(type(value) is str and re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}', value) and value != 'lo', 'invalid interface')
    return value

def validate(data):
    require(type(data) is dict and set(data) == {'version', 'lan', 'uplinks', 'reserved_mark_mask', 'policy_priority_base'}, 'schema mismatch')
    require(data['version'] == 1, 'version mismatch')
    require(type(data['lan']) is list and 1 <= len(data['lan']) <= 16, 'invalid LAN list')
    lans = [iface(x) for x in data['lan']]
    require(len(set(lans)) == len(lans), 'duplicate LAN interface')
    require(type(data['uplinks']) is list and 2 <= len(data['uplinks']) <= 8, 'requires 2-8 WANs')
    require(type(data['reserved_mark_mask']) is str and re.fullmatch(r'0x[0-9a-fA-F]{8}', data['reserved_mark_mask']), 'mark mask invalid')
    mask = int(data['reserved_mark_mask'], 16)
    require(mask != 0 and (mask & (mask + (mask & -mask))) == 0, 'mark mask must be a contiguous bit field')
    require(mask.bit_count() >= 4, 'mark mask too narrow')
    priority = uint(data['policy_priority_base'], 10000, 29990, 'priority')
    names=set(); devices=set(); tables=set(); marks=set(); wans=[]
    shift=(mask & -mask).bit_length()-1
    for idx, raw in enumerate(data['uplinks']):
        require(type(raw) is dict and set(raw) == {'name','device','gateway4','source4','weight','table'}, 'WAN schema mismatch')
        name=iface(raw['name']); device=iface(raw['device'])
        require(name not in names and device not in devices and device not in lans, 'duplicate or LAN WAN device')
        names.add(name); devices.add(device)
        source=ipaddress.ip_interface(raw['source4']); gateway=ipaddress.ip_address(raw['gateway4'])
        require(source.version==4 and gateway.version==4 and gateway in source.network and gateway!=source.ip, 'WAN gateway not directly connected')
        require(not source.ip.is_unspecified and not source.ip.is_multicast and not gateway.is_loopback, 'invalid WAN address')
        weight=uint(raw['weight'],1,100,'WAN weight')
        table=uint(raw['table'],1000,32000,'WAN table')
        require(table not in tables, 'duplicate WAN table')
        tables.add(table)
        mark=(idx+1)<<shift
        require(mark & ~mask == 0 and mark not in marks, 'mark bit field exhausted')
        marks.add(mark)
        wans.append({'name':name,'device':device,'source4':str(source.ip),'gateway4':str(gateway),'table':table,'mark':mark,'weight':weight,'priority':priority+idx})
    return {'lans':lans,'wans':wans,'mask':mask,'total_weight':sum(u['weight'] for u in wans)}

def compile_plan(data):
    p=validate(data)
    # AEGIS's existing firewall owns inet prerouting, forward and postrouting.
    # This is a proposed fragment, NOT an independently installable ruleset.
    marks={u['mark'] for u in p['wans']}
    # Explicitly describe classification stages instead of building a separate nft table.
    stages=[
      {'hook':'prerouting','priority':'mangle','action':'restore WAN policy mark from conntrack mark before FIB lookup','constraint':'restore only bits from reserved mask, preserve all other fwmark bits'},
      {'hook':'prerouting','priority':'mangle','action':'for new forwarded LAN IPv4 flows, select weighted healthy WAN and persist its reserved mark in conntrack','constraint':'run only after AEGIS security decisions permit flow; no classification on management/local input'},
      {'hook':'forward','priority':'filter','action':'enforce existing AEGIS firewall and IPS decisions unchanged','constraint':'SD-WAN must never auto-accept or bypass firewall'},
      {'hook':'postrouting','priority':'srcnat','action':'SNAT to selected WAN source4 only for permitted forwarded IPv4 LAN traffic and corresponding outgoing interface','constraint':'no SNAT for management, local traffic, inter-LAN or overlay traffic'},
    ]
    routes=[]; rules=[]; nat=[]
    for u in p['wans']:
        routes.append({'family':4,'table':u['table'],'default':{'via':u['gateway4'],'dev':u['device']},'failed_default':'unreachable default'})
        rules.append({'family':4,'priority':u['priority'],'fwmark':f"0x{u['mark']:08x}/0x{p['mask']:08x}",'table':u['table']})
        nat.append({'out':u['device'],'source':u['source4'],'mark':f"0x{u['mark']:08x}/0x{p['mask']:08x}",'lan_inputs':p['lans'],'action':'snat'})
    return {'status':'CANDIDATE_ONLY_NOT_APPLICABLE','routing':routes,'ip_rules':rules,'nat_intents':nat,'firewall_integration_stages':stages,
      'policy':{'reserved_mark_mask':f"0x{p['mask']:08x}",'weighted_selection':[{'mark':f"0x{u['mark']:08x}",'weight':u['weight']} for u in p['wans']], 'healthy_only':True,'existing_sessions':'retain mark; failed WAN sessions normally terminate unless anchored through overlay'},
      'activation_blockers':['AEGIS nft firewall compiler integration and transaction ownership','mark collision verification against QoS/IPS and existing rules','actual conntrack mark preservation and restoration tests','WAN health tied to signed/durable routing state','DHCP, PPPoE, IPv6 and HA integration','kernel network namespace and target-hardware packet tests','management recovery watchdog and confirmed rollback']}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--config',required=True)
    ap.add_argument('--output')
    args=ap.parse_args()
    path=Path(args.config)
    require(path.is_file() and path.stat().st_size<=65536, 'configuration size or path invalid')
    plan=compile_plan(json.loads(path.read_text(encoding='utf-8')))
    result=json.dumps(plan,indent=2,sort_keys=True)+'\n'
    if args.output:
        Path(args.output).write_text(result,encoding='utf-8')
    else: print(result,end='')

if __name__=='__main__':
    try:main()
    except (Invalid,ValueError,KeyError,TypeError) as e:
        raise SystemExit('M31 REJECTED: '+str(e))
