'use strict';
// Guided network bootstrap. Two independently confirmed transactions are used;
// never pretend that network and firewall changes commit atomically.
(() => {
  function create({state,esc,heading,saveNetwork,savePolicy,saveServices,toast,render,refresh}) {
    let draft=null;
    const networkNumber = parts => parts.reduce((a,x)=>(a*256+Number(x))>>>0,0);
    const cidr = value => {const m=/^((?:\d{1,3}\.){3}\d{1,3})\/(\d{1,2})$/.exec(value);return m&&m[1].split('.').every(x=>Number(x)<=255)&&Number(m[2])>=8&&Number(m[2])<=30;};
    const ip = value => /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value)&&value.split('.').every(x=>Number(x)<=255);
    const options=(items,pick)=>items.map(i=>`<option value="${esc(i.id)}" ${i.id===pick?'selected':''}>${esc(i.name)} · ${esc(i.mac||i.id)} · ${esc(i.role)}</option>`).join('');
    function page(){
      const c=state.network?.config;
      if(!c)return '<p>Network inventory unavailable.</p>';
      const ports=c.interfaces.filter(i=>(i.kind||'ethernet')==='ethernet');
      const lan=ports.find(i=>i.role==='lan')||ports[0];
      const wan=ports.find(i=>i.role==='wan'&&i.id!==lan?.id)||ports.find(i=>i.id!==lan?.id);
      const secondary=ports.find(i=>![lan?.id,wan?.id].includes(i.id));
      return heading('First-time network setup','Choose the physical ports and an Internet access profile. All changes require connectivity confirmation.')+
      `<section class="panel"><h2>1 · Select topology and ports</h2><form id="quickstart-form"><div class="form-grid">
      <label>Internet configuration<select name="profile" required><option value="simple">Simple · one WAN</option><option value="balance">Load balancing · two WANs</option><option value="failover">Fail-over · primary and standby WANs</option></select></label>
      <label>LAN port<select name="lan" required>${options(ports,lan?.id)}</select></label>
      <label>Primary WAN<select name="wan1" required>${options(ports,wan?.id)}</select></label>
      <label>Secondary WAN (for dual WAN)<select name="wan2"><option value="">Not used</option>${options(ports,secondary?.id)}</select></label>
      <label>LAN address / prefix<input name="lan_address" required value="${esc(lan?.addresses?.find(a=>a.includes('.'))||'192.168.50.1/24')}" placeholder="192.168.50.1/24"></label>
      <label>WAN 1 IPv4 address / prefix (leave empty for DHCP in simple mode)<input name="wan1_address" placeholder="198.51.100.2/24"></label>
      <label>WAN 1 gateway (required for dual WAN)<input name="wan1_gateway" placeholder="198.51.100.1"></label>
      <label>WAN 2 IPv4 address / prefix<input name="wan2_address" placeholder="203.0.113.2/24"></label>
      <label>WAN 2 gateway<input name="wan2_gateway" placeholder="203.0.113.1"></label>
      <label>Primary WAN preference<input name="primary_weight" type="number" min="1" max="100" value="3"></label>
      <label>DNS upstream IPv4 (optional)<input name="dns" value="1.1.1.1" placeholder="1.1.1.1"></label>
      <label class="checkbox"><input name="dhcp" type="checkbox" checked> Prepare DHCPv4 service for LAN</label>
      <label class="checkbox"><input name="dns_enable" type="checkbox"> Configure DNS after network approval</label>
      </div><p class="notice">Dual WAN uses native SD-WAN, which requires static WAN addresses, two TCP probes per WAN and explicit gateways. The fail-over profile gives standby WAN a lower selection weight; it is NOT a strict zero-use standby policy. Choose two different WAN ports and a LAN port. This wizard makes no changes until submitted.</p>
      <div class="form-actions"><button class="primary" type="submit">Stage topology (rollback protected)</button></div></form></section>`+
      `<section class="panel"><h2>2 · Approve connectivity, then install firewall and NAT</h2><p>After staging, confirm the network revision in the AEGIS pending-configuration banner. Only then apply the matching LAN-forward and WAN masquerade rules. Policy changes have their own confirmation deadline.</p>${draft?`<p class="notice">Wizard plan: ${esc(draft.profile)} · ${esc(draft.lan)} to ${esc(draft.wans.join(', '))}. Confirm each change before continuing.</p><button class="primary" data-action="${draft.phase==='services'?'quickstart-services':'quickstart-security'}" ${state.network.pending||state.snapshot.pending_policy?'disabled':''}>${draft.phase==='services'?'Stage optional DHCPv4 and DNS':'Stage firewall and NAT'}</button>`:'<p>No network plan staged in this browser session.</p>'}</section>`+
      `<section class="panel"><h2>3 · Final verification</h2><p>Verify WAN connectivity, LAN clients, firewall forward counters, NAT translations and SD-WAN health before considering setup complete. Firewall and service transactions are separately confirmed.</p><button data-action="navigate" data-page="sdwan">View SD-WAN health</button> <button data-action="navigate" data-page="firewall">Review firewall</button> <button data-action="navigate" data-page="dhcp">Review DHCPv4</button> <button data-action="navigate" data-page="dns">Review DNS</button></section>`;
    }
    async function apply(fd){
      if(state.network.pending)throw new Error('Confirm or roll back the existing pending network change first.');
      const v=Object.fromEntries(fd),c=structuredClone(state.network.config);
      const dual=v.profile!=='simple';
      if(new Set([v.lan,v.wan1,...(dual?[v.wan2]:[])]).size!==(dual?3:2)||dual&&!v.wan2)throw new Error('LAN and WAN ports must be distinct physical interfaces. Dual WAN needs three ports.');
      if(!cidr(v.lan_address))throw new Error('Provide a valid LAN IPv4 CIDR /8–/30.');
      if(dual&&(!cidr(v.wan1_address)||!cidr(v.wan2_address)||!ip(v.wan1_gateway)||!ip(v.wan2_gateway)))throw new Error('Dual WAN requires static IPv4 CIDRs and numeric gateways for both WANs.');
      if(v.wan1_address&&!cidr(v.wan1_address))throw new Error('Invalid primary WAN IPv4 prefix.');
      if(v.dns&&!ip(v.dns))throw new Error('DNS upstream must be numeric IPv4.');
      const wanIds=[v.wan1,...(dual?[v.wan2]:[])];
      for(const i of c.interfaces){
        if(i.id===v.lan)Object.assign(i,{role:'lan',enabled:true,ipv4_mode:'static',addresses:[v.lan_address],fallback_address:null,dhcp_server:fd.has('dhcp')});
        else if(wanIds.includes(i.id))Object.assign(i,{role:'wan',enabled:true,ipv4_mode:dual||v.wan1_address?'static':'dhcp',addresses:dual||v.wan1_address?[i.id===v.wan1?v.wan1_address:v.wan2_address]:[],fallback_address:null,dhcp_server:false});
      }
      // A previous DHCP-only setting cannot leak onto a port the wizard
      // converts to static addressing (or a different WAN role).
      for(const i of c.interfaces){
        if(!['dhcp','dhcp_fallback'].includes(i.ipv4_mode)){
          i.dhcp_route_distance=null;
          i.dhcp_use_peer_dns=true;
        }
      }
      c.management.interfaces=[v.lan];c.management.allow_wan=false;
      const lanParts=v.lan_address.split('/'),lanMask=Number(lanParts[1]);
      const lanBase=(networkNumber(lanParts[0].split('.')) & ((0xffffffff << (32-lanMask))>>>0))>>>0;
      c.management.allowed_networks=[[24,16,8,0].map(shift=>lanBase>>>shift&255).join('.')+'/'+lanMask];
      const lanName=c.interfaces.find(i=>i.id===v.lan).name;
      const wans=wanIds.map(id=>c.interfaces.find(i=>i.id===id));
      if(dual){
        const weight=Number(v.primary_weight);
        if(!Number.isInteger(weight)||weight<1||weight>100)throw new Error('Primary weight must be 1–100.');
        c.sdwan={enabled:true,lan:[lanName],uplinks:wans.map((w,i)=>({name:w.name,device:w.name,source4:w.addresses[0],gateway4:i===0?v.wan1_gateway:v.wan2_gateway,table:2100+i,weight:v.profile==='failover'?(i===0?100:1):(i===0?weight:1),probes4:[{host:'1.1.1.1',port:443},{host:'9.9.9.9',port:443}]}))};
      } else c.sdwan={enabled:false,lan:[],uplinks:[]};
      // AEGIS validates and rolls back the network transaction on failure.
      await saveNetwork(c);
      draft={profile:v.profile,lan:lanName,lanAddress:v.lan_address,wans:wans.map(w=>w.name),dhcp:fd.has('dhcp'),dns:fd.has('dns_enable')?v.dns:'',revision:c.revision,phase:'security'};
    }
    async function secure(){
      if(!draft)throw new Error('Stage a network plan first.');
      if(state.network.pending)throw new Error('Confirm connectivity for the network change first.');
      const c=state.network.config;
      if(c.revision!==draft.revision)throw new Error('Network configuration changed since the wizard was staged. Restart setup before applying security.');
      const policy=structuredClone(state.snapshot.policy);
      const prefix=draft.lanAddress;
      const mask=Number(prefix.split('/')[1]);
      const ipParts=prefix.split('/')[0].split('.').map(Number);
      const value=ipParts.reduce((a,x)=>(a<<8)|x,0)>>>0;
      const maskBits=(0xffffffff << (32-mask))>>>0;
      const subnet=[24,16,8,0].map(shift=>(value&maskBits)>>>shift&255).join('.')+'/'+mask;
      policy.rules=policy.rules.filter(r=>!r.id.startsWith('quickstart-') && r.id!=='lan-internet');
      policy.nat=policy.nat.filter(r=>!r.id.startsWith('quickstart-') && r.id!=='wan-masquerade');
      for(const w of draft.wans){
        policy.rules.push({id:'quickstart-forward-'+w,name:'Quickstart LAN outbound '+w,chain:'forward',action:'accept',family:'ip',source:subnet,destination:'',in_interface:draft.lan,out_interface:w,protocol:'any',source_ports:[],destination_ports:[],source_port_ranges:[],destination_port_ranges:[],connection_states:[],log:false,enabled:true});
        policy.nat.push({id:'quickstart-masquerade-'+w,kind:'masquerade',source:subnet,destination:'',in_interface:'',out_interface:w,protocol:'any',destination_port:null,to_address:'',to_port:null,enabled:true});
      }
      await savePolicy(policy);
      // Separate service transaction must happen only after firewall confirmation.
      draft.phase='services';
      toast('Firewall/NAT staged. Confirm the policy revision before staging optional services.');
      render();
    }
    async function services(){
      if(!draft||draft.phase!=='services')throw new Error('Stage the network and security changes first.');
      if(state.snapshot.pending_policy||state.network.pending)throw new Error('Confirm the previous revision before configuring services.');
      if(!draft.dhcp&&!draft.dns){draft=null;render();toast('No optional network services selected.');return;}
      const p=structuredClone(state.snapshot.policy);
      if(draft.dhcp){
        const [addr,maskString]=draft.lanAddress.split('/'),mask=Number(maskString);
        if(mask<24||mask>28)throw new Error('Automatic DHCP pools support /24–/28. Use the DHCP page to define a custom pool for other LAN sizes.');
        const gateway=networkNumber(addr.split('.'));
        const subnet=((gateway & ((0xffffffff <<(32-mask))>>>0))>>>0);
        const upper=(subnet+2**(32-mask)-2)>>>0;
        const start=Math.max(subnet+2,Math.min(upper-1,subnet+10));
        const end=Math.min(upper,start+Math.max(3,Math.floor((upper-start)/2)));
        const toIp=n=>[24,16,8,0].map(shift=>n>>>shift&255).join('.');
        if(start>=end||gateway>=start&&gateway<=end)throw new Error('Cannot safely create DHCP range because the gateway overlaps the proposed pool. Configure a custom pool.');
        const pool={interface:draft.lan,start:toIp(start),end:toIp(end),gateway:addr,dns_servers:[draft.dns?addr:'1.1.1.1'],lease_seconds:3600,domain_name:null,ntp_servers:[],classless_routes:[]};
        p.dhcp=p.dhcp.filter(x=>x.interface!==draft.lan);
        p.dhcp.push(pool);p.dhcpv4_enabled=true;
      }
      if(draft.dns){
        p.dns.enabled=true;p.dns.client_enabled=true;p.dns.listen_interfaces=[draft.lan];
        p.dns.upstream_mode='manual';p.dns.upstream_servers=[draft.dns];
        if(draft.dhcp){const pool=p.dhcp.find(x=>x.interface===draft.lan);if(pool)pool.dns_servers=[draft.lanAddress.split('/')[0]];}
      }
      await saveServices(p);
      draft=null;render();toast('DHCP/DNS changes staged. Confirm the service connectivity transaction, then verify client leases and DNS resolution.');
    }
    return {page,apply,secure,services};
  }
  window.AegisQuickstart={create};
})();
