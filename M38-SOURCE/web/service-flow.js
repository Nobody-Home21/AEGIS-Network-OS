'use strict';
// AEGIS service graph. No simulated events, topology, counters, or service states.
// This module ONLY reads the existing authenticated appliance observations. It never
// mutates policy and never claims that a configured path is measured packet traffic.
(() => {
  const html = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const array = value => Array.isArray(value) ? value : [];
  const yes = value => value === true;
  const statusName = value => typeof value === 'string' && value.length < 80 ? value : 'not_observed';
  const goodStates = new Set(['running', 'ready']);
  const faultStates = new Set(['exited', 'stopped', 'failed', 'not_ready', 'not_listening', 'ownership_conflict', 'unexpected_running', 'unexpected_listener', 'not_configured', 'no_enabled_interfaces', 'not_applied']);
  const targetPages = {firewall:'firewall',nat:'firewall',geo:'geo',qos:'qos',inspection:'inspection',dns:'dns',system_dns:'dns',dhcpv4:'dhcp',dhcpv6:'dhcpv6',router_advertisements:'dhcpv6',dhcpv4_relay:'advanced',dhcpv6_relay:'advanced',ssh:'management',ai:'providers',squid:'utm',icap:'utm',clamd:'utm',freshclam:'utm',redis:'utm',management:'management'};
  const text = (v, max=180) => String(v ?? '').slice(0, max);
  function mode(known, live) {
    if (known === 'running' || known === 'ready') return live ? 'running' : 'lab';
    if (faultStates.has(known)) return live ? 'fault' : 'lab';
    return live ? 'unverified' : 'lab';
  }
  function build(snapshot, status, services, extensions, network, dashboard, observation={}) {
    if (!snapshot?.policy || !status || !services) return {available:false,reason:'Required service observations are incomplete.',nodes:[],edges:[],events:[]};
    const p=snapshot.policy,live=yes(status.live_enforcement),extra=extensions?.data||{},nodes=[],edges=[],seen=new Set();
    const extUnavailable=extensions?.error||(!extensions?'Extensions observation pending':null);
    const add=(id,label,lane,health,source,detail,configPage,kind='service')=>{
      if(seen.has(id))return;
      seen.add(id);
      const value={id,label,lane,health,source:source||'Policy configuration',detail:detail||'',page:configPage||targetPages[id]||'services',kind};
      nodes.push(value);
    };
    const addService=(id,label,row,lane,detail)=>{
      if(!yes(row?.enabled))return;
      const raw=statusName(row.state), health=row.unexpected_listener ? (live?'fault':'lab') : mode(raw,live);
      add(id,label,lane,health,'/api/services',detail||row.detail||raw);
    };
    // Management exists because these authenticated requests were answered. The
    // firewall is a mandatory policy engine, NOT a separately toggleable daemon.
    add('management','Management API',0,'running','Authenticated API','This management API answered this observation.','management');
    add('firewall','Firewall policy',1,live?'unverified':'lab','Policy + /api/status',
      live?'Policy is configured for live enforcement. Kernel readback must be examined separately.':'Compiled in controller lab; no host firewall enforcement.','firewall');
    if(array(p.nat).some(r=>yes(r.enabled))) add('nat','NAT rules',1,live?'unverified':'lab','Policy NAT rules','Enabled nftables NAT policy; no individual NAT packet-rate measurements.','firewall');
    for(const [id,label,lane] of [
      ['dns','LAN DNS',1],['system_dns','Router DNS resolver',1],['dhcpv4','DHCPv4 server',1],['dhcpv6','DHCPv6 server',1],
      ['router_advertisements','IPv6 router advertisements',1],['dhcpv4_relay','DHCPv4 relay',1],['dhcpv6_relay','DHCPv6 relay',1]
    ])addService(id,label,services[id==='dns'?'dns_service':id],lane);
    const sensor=statusName(snapshot?.policy?.ips?.enabled ? (observation?.sensor?.status || observation?.sensor?.state || '') : 'disabled');
    if(yes(p.ips?.enabled))add('inspection','Suricata IDS / IPS',2,mode(sensor,live),'Policy + /api/detection',
      'One Suricata sensor; inline NFQUEUE for routed forwarded IPv4/IPv6 only. Sensor status: '+sensor,'inspection');
    if(yes(p.geo?.enabled))add('geo','Geo/IP policy',2,live?'unverified':'lab','Policy + /api/extensions',
      extUnavailable?'Native Geo observation unavailable: '+text(extUnavailable):'Configured Geo policy; ruleset/packet readback is not shown.','geo');
    if(yes(p.qos?.enabled))add('qos','Traffic shaping / QoS',2,live?'unverified':'lab','Policy + /api/extensions',
      extUnavailable?'Native QoS observation unavailable: '+text(extUnavailable):'Configured QoS policy; queue counters are not inferred from graph edges.','qos');
    const utm=p.utm||{},observed=extra.utm?.services||[];
    const serviceChecks=[
      ['squid','Explicit web proxy',yes(utm.enabled)],
      ['icap','Inspection broker (ICAP)',yes(utm.enabled)&&yes(utm.antivirus?.enabled)],
      ['clamd','ClamAV scanning',yes(utm.enabled)&&yes(utm.antivirus?.enabled)],
      ['freshclam','AV signature updater',yes(utm.enabled)&&yes(utm.antivirus?.enabled)&&yes(utm.antivirus?.automatic_updates)],
      ['redis','Verdict metadata cache',yes(utm.enabled)&&yes(utm.redis?.enabled)]
    ];
    for(const [id,label,enabled] of serviceChecks){
      if(!enabled)continue;
      const process=array(observed).find(r=>r.service===id);
      const raw=process ? (process.owned_running===true?'running':process.owned_running===false?'stopped':'not_observed') : 'not_observed';
      let h=mode(raw,live);
      if(id==='squid'&&live&&extra.utm?.proxy_readiness?.ready===false)h='fault';
      add(id,label,id==='squid'?2:3,h,'Policy + /api/extensions',
        process?`Owned process observation: ${raw}${process.pid?'; PID '+process.pid:''}.`:
          extUnavailable?`Observation unavailable: ${text(extUnavailable)}`:'No matching owned process observation.','utm');
    }
    if(yes(p.management?.ssh_enabled)){
      const row=extra.ssh?.service;
      add('ssh','SSH management',0,mode(statusName(row?.state),live),'/api/extensions',
        row?.detail||row?.reason||'SSH is enabled; owned listener observation not confirmed.','management');
    }
    // Advanced process entries are emitted by AEGIS's native compile plan only
    // for enabled config. We never manufacture a process row from a package name.
    if(!extra.advanced){
      // An enabled service must not disappear merely because native observation
      // failed; show its explicitly enabled intent as unverified instead.
      for(const [key,label] of [['time','Time / NTS'],['routing','Dynamic routing'],['ha','High availability'],['logging','Remote logging']]){
        if(p.advanced?.[key]?.enabled===true)add('pending:'+key,label,3,live?'unverified':'lab','Policy advanced switches',
          'Enabled configuration. Native process/ownership observation unavailable; no operation claimed.','advanced');
      }
      if(array(p.advanced?.prefix_delegation).some(r=>r.enabled===true))
        add('pending:pd','DHCPv6 upstream prefix delegation',3,live?'unverified':'lab','Policy advanced switches',
          'Enabled uplink prefix-delegation configuration; native client state unavailable.','advanced');
    }
    for(const row of array(extra.advanced?.services).slice(0,96)) {
      const key=text(row.id,100);
      if(!/^[A-Za-z0-9_.:-]{1,100}$/.test(key))continue;
      if(key==='management-ssh')continue;
      add('advanced:'+key,key.replaceAll('_',' '),3,mode(statusName(row.state),live),'/api/extensions',
        `Compiled native service: ${key}. Observed: ${statusName(row.state)}.`, 'advanced');
    }
    // Configured virtual interfaces are only shown while enabled; the kernel
    // owned/present checks come directly from the extensions observation.
    for(const [key,label] of [['wireguard','WireGuard'],['tunnels','Tunnel'],['vrfs','VRF']]){
      for(const [index,row] of array(p.advanced?.[key]).entries()){
        if(row.enabled!==true)continue;
        const name=String(row.name||'');if(!name||name.length>48)continue;
        const observationRow=array(extra.advanced?.interfaces).find(r=>r.name===name);
        const health=!live?'lab':observationRow?.present===true&&observationRow?.owned===true?'running':observationRow?.present===true&&observationRow?.owned===false?'fault':observationRow?.present===false?'fault':'unverified';
        add('interface:'+key+':'+index,`${label}: ${name}`,3,health,'Policy + /api/extensions',
          observationRow?`Kernel interface present=${observationRow.present}, owned=${observationRow.owned}.`:'Enabled configuration; kernel interface observation missing.','advanced','interface');
      }
    }
    // A provider configuration is not proof of model readiness or requests.
    if(array(snapshot.providers).length>0)add('ai','AI inference (configured)',0,'unverified','/api/snapshot',
      `${snapshot.providers.length} provider(s) configured. This does not establish provider connectivity or continuous autonomous analysis.`,'providers');

    // These are declared software relationships, not measured traversals. If an
    // endpoint disappears, its edge disappears. A faulted endpoint cannot
    // be represented as an active, flowing connection.
    const link=(from,to,label,type='configured')=>{
      if(!seen.has(from)||!seen.has(to))return;
      const a=nodes.find(n=>n.id===from),b=nodes.find(n=>n.id===to);
      edges.push({id:from+'>'+to,from,to,label,type,active:a.health==='running'&&b.health==='running'});
    };
    link('management','firewall','Authenticated policy administration');
    link('firewall','nat','Configured NAT integration');
    link('geo','firewall','Geo drop policy is compiled into firewall');
    link('qos','firewall','Shaping/classification policy');
    link('firewall','inspection','Routed NFQUEUE inspection path');
    link('squid','icap','Configured ICAP adaptation');
    link('icap','clamd','Configured held-object AV scan');
    link('icap','redis','Configured verdict metadata');
    link('clamd','freshclam','Automatic signature update dependency');
    if(services?.system_dns?.mode==='shared')link('dns','system_dns','Observed shared resolver configuration','shared');
    if(services?.dnsmasq?.role==='dns_dhcpv4'&&seen.has('dns')&&seen.has('dhcpv4'))link('dns','dhcpv4','Shared dnsmasq process, distinct protocols','shared');
    if(services?.dhcpv6?.enabled===true&&services?.router_advertisements?.enabled===true)link('dhcpv6','router_advertisements','Independent controls, shared IPv6 engine','shared');
    // AI edges require a recorded, activated provider-origin decision. Merely
    // configuring a model must not create a fictitious AI->firewall action.
    const applied=array(snapshot.proposals).filter(r=>r.status==='active'&&r.provider_id&&array(snapshot.active_actions).some(a=>a.proposal?.id===r.proposal?.id));
    if(applied.length&&seen.has('ai'))link('ai','firewall',`${applied.length} recorded provider-origin active action(s)`,'recorded');
    const events=[];
    for(const r of array(snapshot.proposals).slice(-12).reverse()) {
      if(!r.proposal)continue;
      events.push({id:'proposal:'+text(r.proposal.id,75),time:r.created_at||null,source:r.provider_id?'AI provider '+text(r.provider_id,48):'Operator/local',
        kind:'Decision · '+text(r.status,40),description:`${text(r.proposal.action,55)} · ${text(r.proposal.target,100)}`,origin:r.provider_id?'ai':'policy'});
    }
    for(const e of array(snapshot.evidence).slice(-10).reverse())events.push({id:'evidence:'+text(e.id,75),time:e.timestamp||null,
      source:text(e.source,65),kind:'Observed '+text(e.kind,45),description:text(e.summary,250),origin:'sensor'});
    events.sort((a,b)=>(b.time||0)-(a.time||0));
    const configured=nodes.length, faulty=nodes.filter(n=>n.health==='fault').length, unverified=nodes.filter(n=>n.health==='unverified'||n.health==='lab').length;
    const running=nodes.filter(n=>n.health==='running').length;
    return {available:true,nodes,edges,events:events.slice(0,12),counts:{configured,running,faulty,unverified},
      sampledAt:dashboard?.sampled_at??null,policyRevision:p.revision,live,extUnavailable,
      connections:typeof dashboard?.connections?.count==='number'?dashboard.connections.count:null,
      interfaces:array(dashboard?.interfaces).filter(d=>array(network?.config?.interfaces).some(i=>i.name===d.name&&i.enabled!==false))
        .map(d=>({name:d.name,rx_bps:Number.isFinite(d.rx_bps)?d.rx_bps:null,tx_bps:Number.isFinite(d.tx_bps)?d.tx_bps:null,carrier:d.carrier}))
        .slice(0,24),observedAt:observation.observedAt||null,stale:observation.stale===true};
  }
  function positions(model){
    const lanes=[[],[],[],[]];for(const n of model.nodes)lanes[Math.min(3,Math.max(0,n.lane))].push(n);
    const map=new Map(),max=Math.max(1,...lanes.map(x=>x.length));
    lanes.forEach((lane,idx)=>lane.forEach((n,i)=>map.set(n.id,{x:22+idx*306,y:72+i*94})));
    return {map,width:1242,height:Math.max(410,118+max*94)};
  }
  function graphSvg(model){
    const {map,width,height}=positions(model);const lines=model.edges.map(edge=>{
      const from=map.get(edge.from),to=map.get(edge.to);if(!from||!to)return '';
      let x1=from.x+272,y1=from.y+29,x2=to.x,y2=to.y+29;
      const backward=x2<=x1;
      if(backward){x1=from.x+136;y1=from.y+57;x2=to.x+136;y2=to.y+57;}
      const offset=backward?44:Math.max(30,Math.abs(x2-x1)/2);
      const path=backward?`M${x1} ${y1} C${x1} ${y1+offset} ${x2} ${y2+offset} ${x2} ${y2}`:`M${x1} ${y1} C${x1+offset} ${y1} ${x2-offset} ${y2} ${x2} ${y2}`;
      return `<path class="sf-edge ${edge.active?'sf-connected':'sf-inactive'}" d="${path}" marker-end="url(#sf-arrow)"><title>${html(edge.from+' → '+edge.to+': '+edge.label)} · ${edge.active?'both endpoints observed running':'configured relation, unverified or degraded endpoints'}</title></path>`;
    }).join('');
    const laneTitles=['MANAGEMENT / AI','NETWORK SERVICES','POLICY / INSPECTION','MANAGED COMPONENTS'];
    const columns=laneTitles.map((name,i)=>`<text class="sf-lane-name" x="${24+306*i}" y="33">${html(name)}</text>`).join('');
    const cards=model.nodes.map(node=>{
      const at=map.get(node.id);if(!at)return '';
      return `<g class="sf-node sf-${html(node.health)}" tabindex="0" role="button" aria-label="Inspect ${html(node.label)}" data-action="flow-inspect" data-id="${html(node.id)}" transform="translate(${at.x},${at.y})"><title>${html(node.label+' · '+node.health+' · '+node.detail)}</title><rect width="272" height="62" rx="10"/><text x="14" y="25" class="sf-node-label">${html(node.label.length>29?node.label.slice(0,28)+'…':node.label)}</text><text x="14" y="46" class="sf-node-state">${html(node.health.replaceAll('_',' '))}</text><circle cx="251" cy="20" r="5"/></g>`;
    }).join('');
    return `<svg class="sf-canvas" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" role="group" aria-label="Graph of only enabled AEGIS services with observed states and documented configuration relationships"><defs><marker id="sf-arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0 0 L8 4 L0 8z" fill="#597a94"/></marker></defs>${columns}${lines}${cards}</svg>`;
  }
  function rate(v){if(v===null)return 'Unavailable';const units=['bps','Kbps','Mbps','Gbps','Tbps'];let n=v,i=0;while(n>=1000&&i<units.length-1){n/=1000;i++;}return `${n.toLocaleString(undefined,{maximumFractionDigits:1})} ${units[i]}`;}
  function render(model,selected){
    if(!model?.available)return `<section class="panel"><h2>Service flow unavailable</h2><p>${html(model?.reason||'No authenticated observations received.')}</p></section>`;
    const n=model.nodes.find(n=>n.id===selected)||null;
    const known=model.edges.filter(e=>e.active).length;
    const details=n?`<section class="sf-detail" aria-live="polite"><h3>${html(n.label)}</h3><p><strong>State:</strong> ${html(n.health)} · <strong>Source:</strong> ${html(n.source)}</p><p>${html(n.detail)}</p><p>${html(model.edges.filter(e=>e.from===n.id||e.to===n.id).map(e=>`${e.from} → ${e.to} (${e.label}; ${e.active?'observed endpoints running':'inactive / unverified'})`).join(' · ')||'No recorded configuration relationship.')}</p><button class="compact" data-action="navigate" data-page="${html(n.page)}">Open service configuration</button></section>`:
      `<section class="sf-detail"><p>Select any service to inspect the evidence supporting its current status and relationships.</p></section>`;
    return `<div class="sf-metrics"><div><span>Enabled components</span><strong>${model.counts.configured}</strong></div><div><span>Observed running</span><strong>${model.counts.running}</strong></div><div><span>Fault / stopped</span><strong>${model.counts.faulty}</strong></div><div><span>Not independently verified</span><strong>${model.counts.unverified}</strong></div><div><span>Observed running-to-running links</span><strong>${known}</strong></div><div><span>Tracked connections</span><strong>${html(model.connections??'Unavailable')}</strong></div></div>`+
      `<div class="sf-honesty">${model.stale?'<strong>STALE: Connection interrupted. Service states and counters may no longer be current.</strong> ':''}${model.live?'Live appliance observations':'CONTROLLER LAB · no packet enforcement'}. Poll every 5 seconds while this page is visible; no fabricated packet animation. Connections depict configured integration or recorded actions, <strong>not measured per-edge traffic</strong>. A stopped but enabled service remains visible as degraded. ${model.extUnavailable?`<strong>Extended service observation incomplete:</strong> ${html(model.extUnavailable)}`:''} ${model.sampledAt?`Telemetry sample: ${html(new Date(model.sampledAt*1000).toLocaleString())}`:'Counters not sampled.'}</div>`+
      `<section class="panel sf-panel"><div class="sf-key"><strong>Enabled service topology</strong><span class="sf-legend-key"><i class="sf-key-running"></i>Running</span><span class="sf-legend-key"><i class="sf-key-unverified"></i>Unverified</span><span class="sf-legend-key"><i class="sf-key-fault"></i>Fault</span><span class="sf-legend-key"><i class="sf-key-lab"></i>Lab-only</span><span>Solid = running endpoints; dashed = configured or degraded</span></div><div class="sf-scroll">${graphSvg(model)}</div>${details}</section>`+
      `<div class="columns"><section class="panel"><h2>Observed interface traffic</h2>${model.interfaces.length?`<div class="sf-table">${model.interfaces.map(i=>`<div class="sf-interface"><strong>${html(i.name)}</strong><span>${html(i.carrier===true?'Link detected':i.carrier===false?'No carrier':'Carrier unverified')}</span><span>Rx ${html(rate(i.rx_bps))}</span><span>Tx ${html(rate(i.tx_bps))}</span></div>`).join('')}</div>`:'<p>No enabled interfaces have sampled counters. No rates are inferred.</p>'}<p class="notice">Counters are per observed interface, not summed across bridge members or projected onto service links.</p></section>`+
      `<section class="panel"><h2>Recorded security decisions and observations</h2>${model.events.length?model.events.map(e=>`<div class="sf-event"><strong>${html(e.kind)}</strong><span>${html(e.time?new Date(e.time*1000).toLocaleString():'Time unavailable')}</span><p>${html(e.description)} · ${html(e.source)}</p></div>`).join(''):'<p>No recorded events in the current bounded snapshot.</p>'}<p class="notice">Events originate from policy decision records and evidence. Historical timestamps are preserved; these are not simulated real-time detections.</p></section></div>`;
  }
  window.AegisServiceFlow=Object.freeze({build,render});
})();
