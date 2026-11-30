'use strict';
// M33: typed SD-WAN administrator UI. Every mutation uses the existing
// authenticated, connectivity-confirmed PUT /api/network transaction.
(() => {
  function create({state, heading, table, badge, fact, esc, modal, saveNetwork}) {
    const eligibleLan = c => c.interfaces.filter(i=>i.enabled&&i.role==='lan'&&i.ipv4_mode==='static'&&i.addresses.some(a=>a.includes('.')));
    const eligibleWan = c => c.interfaces.filter(i=>i.enabled&&i.role==='wan'&&i.ipv4_mode==='static'&&i.addresses.some(a=>a.includes('.'))&&!c.management.interfaces.includes(i.id));
    const fmtProbes = probes => (probes||[]).map(p=>`${p.host}:${p.port}`).join(', ');
    const fmt6Probes = probes => (probes||[]).map(p=>`[${p.host}]:${p.port}`).join(', ');
    const numericIPv4 = ip => {
      const parts = ip.split('.');
      return parts.length===4&&parts.every(p=>/^(0|[1-9]\d{0,2})$/.test(p)&&Number(p)<=255);
    };
    function parseProbes(value){
      const parts=value.split(/[\n,]+/).map(x=>x.trim()).filter(Boolean);
      if(parts.length<2||parts.length>4)throw new Error('Each WAN requires 2–4 independent IPv4 TCP probes.');
      const seen=new Set();
      return parts.map(item=>{
        const match=/^([0-9.]+):(\d{1,5})$/.exec(item);
        if(!match||!numericIPv4(match[1])||Number(match[2])<1||Number(match[2])>65535||seen.has(item))throw new Error('Probes must be distinct IPv4:port pairs.');
        seen.add(item);
        return {host:match[1],port:Number(match[2])};
      });
    }
    function parseProbes6(value){
      const parts=value.split(/[\n,]+/).map(x=>x.trim()).filter(Boolean);
      if(parts.length<2||parts.length>4)throw new Error('Each WAN requires 2–4 independent IPv6 TCP probes.');
      const seen=new Set();
      return parts.map(item=>{
        const m=/^\[([0-9a-fA-F:]+)\]:(\d{1,5})$/.exec(item);
        if(!m||!m[1].includes(':')||Number(m[2])<1||Number(m[2])>65535||seen.has(item.toLowerCase())){
          throw new Error('IPv6 probes must use distinct [numeric IPv6]:port pairs.');
        }
        seen.add(item.toLowerCase());return {host:m[1],port:Number(m[2])};
      });
    }
    function valid6(ip){return /^[0-9a-fA-F:]+$/.test(ip)&&ip.includes(':')&&ip.length<=45;}
    function page(){
      const c=state.network.config, cfg=c.sdwan||{enabled:false,lan:[],uplinks:[]}, live=state.status.sdwan||{};
      const items=(cfg.uplinks||[]).map((wan,index)=>{
        const observed=(live.states||[]).find(s=>s.device===wan.device);
        return `<tr><td><strong>${esc(wan.name)}</strong><small>${esc(wan.source4)} → ${esc(wan.gateway4)}</small>${wan.ipv6?`<small>${esc(wan.ipv6.source6)} → ${esc(wan.ipv6.gateway6)}</small>`:''}</td><td>${esc(wan.table)}</td><td>${esc(wan.weight)} / ${esc(cfg.uplinks.reduce((sum,w)=>sum+w.weight,0))} slots</td><td>${observed?badge(observed.up?'Healthy':'Quarantined',observed.up?'good':'neutral'):badge('Not observed')}<small>${observed?`Probes: ${esc(observed.good)} healthy / ${esc(observed.bad)} failed cycles`:'Source-level state only'}</small></td><td>${esc(fmtProbes(wan.probes4))}</td></tr>`;
      });
      return heading('SD-WAN & WAN health','Connection-affine dual-stack routing with optional stable egress via an authenticated overlay.',`<button class="primary" data-action="sdwan-edit">Configure SD-WAN</button>`)+
        `<section class="panel"><h2>Runtime ownership</h2>${fact('Configuration',cfg.enabled?'Enabled, guarded network configuration':'Disabled')}${fact('Kernel data plane',live.active?'Ownership journal present':'Not active / not observed')}${fact('Qualified WANs',live.active?`${live.healthy??0} / ${live.uplinks??0}`:'Not qualified')}${fact('Management protection','Dedicated WAN interfaces; management interface cannot be used')}${fact('IPv6 steering',cfg.ipv6_enabled?'Enabled (independent path health)':'Disabled')}${fact('WireGuard overlays',(cfg.wireguard_overlays||[]).join(', ')||'Not bound')}${fact('Stable egress anchor',cfg.egress_anchor?.tunnel||'Not configured')}${fact('Anchor health',live.dualstack?.anchor_healthy===true?'Verified':cfg.egress_anchor?'Not qualified':'Not applicable')}${live.error?`<p class="notice">${esc(live.error)}</p>`:''}</section>`+
        `<section class="panel"><h2>Configured uplinks</h2>${items.length?table(['Interface / IPv4','Route table','Weight','Observed health','Independent probes'],items):'<p>No active SD-WAN uplinks. Configure two or more static WAN interfaces.</p>'}<p class="notice">New sessions use verified healthy WANs; established NAT sessions retain their original egress identity. A failed original ISP can interrupt its sessions. IPv6 forwarding is permitted only when the separately monitored IPv6 path is enabled. Direct-WAN NAT cannot preserve sessions when the public IP changes. Stable-egress tunnel mode keeps the *public identity* at a separate anchor while underlay roaming is possible; it cannot guarantee survival of arbitrary outages or transport timeouts.</p></section>`;
    }
    function dialog(){
      const c=state.network.config, cfg=c.sdwan||{enabled:false,lan:[],uplinks:[]};
      const lans=eligibleLan(c),wans=eligibleWan(c);
      const known=new Map((cfg.uplinks||[]).map(x=>[x.device,x]));
      // Preserve an established mark index on edits: legacy uplinks first.
      const ordered=[...(cfg.uplinks||[]).map(x=>wans.find(w=>w.name===x.device)).filter(Boolean),
        ...wans.filter(x=>!known.has(x.name))];
      const overlays=(state.snapshot?.policy?.advanced?.wireguard||[]).filter(w=>w.enabled);
      const overlayChoices=overlays.map(w=>`<label class="checkbox"><input name="wireguard_overlays" type="checkbox" value="${esc(w.name)}" ${(cfg.wireguard_overlays||[]).includes(w.name)?'checked':''}> ${esc(w.name)} · managed WireGuard</label>`).join('') || '<p>No enabled native WireGuard tunnels.</p>';
      const anchor=cfg.egress_anchor||{};
      const tunnel=overlays.find(w=>w.name===anchor.tunnel);
      const anchorOptions=['<option value="">Disabled (direct ISP breakout)</option>',...overlays.map(w=>`<option value="${esc(w.name)}" ${w.name===anchor.tunnel?'selected':''}>${esc(w.name)}</option>`)].join('');
      const rows=ordered.map((w,i)=>{
        const old=known.get(w.name),source=old?.source4||w.addresses.find(a=>a.includes('.'))||'';
        const source6=old?.ipv6?.source6||w.addresses.find(a=>a.includes(':'))||'';
        return `<fieldset><legend>WAN ${esc(w.name)} · ${esc(source)}</legend><label class="checkbox"><input type="checkbox" name="wan:${esc(w.name)}:enabled" ${old?'checked':''}> Use this WAN</label><div class="form-grid"><label>Gateway IPv4<input name="wan:${esc(w.name)}:gateway" value="${esc(old?.gateway4||'')}" placeholder="192.0.2.1" maxlength="15"></label><label>Source IPv4 CIDR<input name="wan:${esc(w.name)}:source" value="${esc(source)}" readonly></label><label>Owned routing table<input name="wan:${esc(w.name)}:table" type="number" value="${esc(old?.table??2100+i)}" min="2100" max="2198"></label><label>Weight (1–100)<input name="wan:${esc(w.name)}:weight" type="number" value="${esc(old?.weight??1)}" min="1" max="100"></label><label class="full">Two to four IPv4:TCP-port probes, comma-separated<textarea name="wan:${esc(w.name)}:probes" rows="2" placeholder="1.1.1.1:443, 9.9.9.9:443">${esc(fmtProbes(old?.probes4))}</textarea></label><label>Gateway IPv6 (on-link or link-local)<input name="wan:${esc(w.name)}:gateway6" value="${esc(old?.ipv6?.gateway6||'')}" placeholder="fe80::1" maxlength="45"></label><label>Source IPv6 CIDR<input name="wan:${esc(w.name)}:source6" value="${esc(source6)}" readonly></label><label class="full">Two to four IPv6 probes, comma-separated <textarea name="wan:${esc(w.name)}:probes6" rows="2" placeholder="[2606:4700:4700::1111]:443, [2620:fe::fe]:443">${esc(fmt6Probes(old?.ipv6?.probes6))}</textarea></label></div></fieldset>`;
      }).join('');
      modal('Configure SD-WAN',`<form id="sdwan-form">${
        `<label class="checkbox"><input type="checkbox" name="enabled" ${cfg.enabled?'checked':''}> Enable native connection-aware SD-WAN</label>`}
        <label class="checkbox"><input type="checkbox" name="ipv6_enabled" ${cfg.ipv6_enabled?'checked':''}> Enable independent IPv6 health, routing and NAT66</label>
        <fieldset><legend>Steered LAN interfaces (static IPv4, plus IPv6 if selected)</legend>${lans.map(l=>`<label class="checkbox"><input name="lan" type="checkbox" value="${esc(l.name)}" ${(cfg.lan||[]).includes(l.name)?'checked':''}>${esc(l.name)} · ${esc(l.addresses.join(', '))}</label>`).join('')||'<p>No eligible LANs configured.</p>'}</fieldset>
        ${rows||'<p>Configure at least two static non-management WAN interfaces first.</p>'}
        <fieldset><legend>Optional encrypted site-to-site overlay failover</legend>${overlayChoices}<p>Selected managed WireGuard sockets start quarantined; their native outer-packet marks follow verified WAN health. Only numeric IPv4 peer endpoints are accepted by the native controller.</p></fieldset>
        <fieldset><legend>Stable public egress across ISP changes (requires a separate anchored WireGuard gateway)</legend>
        <label>Dedicated egress-anchor tunnel<select name="anchor:tunnel">${anchorOptions}</select></label>
        <div class="form-grid"><label>Tunnel source IPv4 CIDR<input name="anchor:source4" value="${esc(anchor.source4||tunnel?.addresses?.find(a=>a.includes('.'))||'')}" placeholder="10.250.0.2/30"></label>
        <label>Anchor peer IPv4<input name="anchor:peer4" value="${esc(anchor.peer4||'')}" placeholder="10.250.0.1"></label>
        <label>Tunnel source IPv6 CIDR<input name="anchor:source6" value="${esc(anchor.source6||tunnel?.addresses?.find(a=>a.includes(':'))||'')}" placeholder="fd30:250::2/64"></label>
        <label>Anchor peer IPv6<input name="anchor:peer6" value="${esc(anchor.peer6||'')}" placeholder="fd30:250::1"></label>
        <label>Anchor TCP health port<input name="anchor:probe_port" type="number" min="1" max="65535" value="${esc(anchor.probe_port||15443)}"></label></div>
        <p>Anchor mode blocks all direct LAN Internet breakout. The remote anchor must offer fixed public IPv4/IPv6 and stable NAT, a return path, two TCP health endpoints over the tunnel, and one WireGuard peer with AllowedIPs 0.0.0.0/0 and ::/0, install_routes disabled, keepalive 1–25 seconds.</p></fieldset>
        <p class="notice">Network changes use AEGIS's authenticated guarded transaction, connectivity confirmation and rollback. Existing direct WAN sessions retain WAN marks; switching to anchor mode does not migrate already-established unanchored flows. A fixed anchor identity improves TCP continuity when an ISP changes; arbitrary outage duration and anchor failure can still end sessions.</p>
        <div class="form-actions"><button class="primary" type="submit">Stage guarded SD-WAN update</button></div></form>`);
    }
    async function submit(form, fd){
      const c=structuredClone(state.network.config);
      if(!fd.has('enabled')){c.sdwan={enabled:false,lan:[],uplinks:[]};await saveNetwork(c);return;}
      const lan=fd.getAll('lan'),wans=eligibleWan(c);
      if(lan.length<1||lan.length>16||new Set(lan).size!==lan.length)throw new Error('Choose 1–16 distinct static LANs.');
      const ipv6_enabled=fd.has('ipv6_enabled');
      if(ipv6_enabled&&lan.some(x=>!c.interfaces.find(i=>i.name===x)?.addresses.some(a=>a.includes(':'))))throw new Error('IPv6 steering requires IPv6-addressed LANs.');
      const previous=(c.sdwan?.uplinks||[]).map(w=>w.device);
      const ordered=[...previous.map(n=>wans.find(w=>w.name===n)).filter(Boolean),...wans.filter(w=>!previous.includes(w.name))];
      const uplinks=[];
      for(const w of ordered){
        if(!fd.has(`wan:${w.name}:enabled`))continue;
        const value=key=>String(fd.get(`wan:${w.name}:${key}`)||'').trim();
        const source4=value('source'), gateway4=value('gateway'),table=Number(value('table')),weight=Number(value('weight'));
        if(!w.addresses.includes(source4)||!numericIPv4(gateway4)||!Number.isInteger(table)||table<2100||table>2198||!Number.isInteger(weight)||weight<1||weight>100)throw new Error(`WAN ${w.name} has invalid IPv4 address, gateway, table or weight.`);
        const path={name:w.name,device:w.name,gateway4,source4,table,weight,probes4:parseProbes(value('probes'))};
        if(ipv6_enabled){
          const source6=value('source6'),gateway6=value('gateway6');
          if(!w.addresses.includes(source6)||!source6.includes(':')||!valid6(gateway6))throw new Error(`WAN ${w.name}: IPv6 requires an on-interface source prefix and numeric IPv6 gateway.`);
          path.ipv6={source6,gateway6,probes6:parseProbes6(value('probes6'))};
        }
        uplinks.push(path);
      }
      if(uplinks.length<2||uplinks.length>8)throw new Error('Choose 2–8 static WAN interfaces.');
      if(new Set(uplinks.map(w=>w.table)).size!==uplinks.length)throw new Error('WAN route tables must be distinct.');
      if(uplinks.reduce((sum,w)=>sum+w.weight,0)>256)throw new Error('Weighted WAN selection is capped at 256 slots.');
      if(previous.length&&previous.some((device,i)=>uplinks[i]?.device!==device))throw new Error('Changing an existing WAN identity/order requires a cold boot and explicit recovery. Disable SD-WAN and reconcile existing sessions first.');
      const wireguard_overlays=fd.getAll('wireguard_overlays');
      if(wireguard_overlays.length>8||new Set(wireguard_overlays).size!==wireguard_overlays.length)throw new Error('Choose at most eight distinct WireGuard overlays.');
      const tunnel=String(fd.get('anchor:tunnel')||'').trim();
      let egress_anchor;
      if(tunnel){
        if(!ipv6_enabled)throw new Error('Stable egress requires dual-stack IPv6 SD-WAN.');
        if(!wireguard_overlays.includes(tunnel))throw new Error('The egress anchor must be selected among the managed WireGuard overlays.');
        const field=key=>String(fd.get(`anchor:${key}`)||'').trim();
        const peer4=field('peer4'),peer6=field('peer6'),source4=field('source4'),source6=field('source6'),probe_port=Number(field('probe_port'));
        if(!numericIPv4(peer4)||!valid6(peer6)||!source4.includes('/')||!source6.includes(':')||!Number.isInteger(probe_port)||probe_port<1||probe_port>65535)throw new Error('Invalid fixed anchor source/peer addresses or TCP health port.');
        egress_anchor={tunnel,source4,source6,peer4,peer6,probe_port};
      }
      c.sdwan={enabled:true,lan,uplinks,...(ipv6_enabled?{ipv6_enabled}:{}),...(wireguard_overlays.length?{wireguard_overlays}:{}),...(egress_anchor?{egress_anchor}:{})};
      await saveNetwork(c);
    }
    return {page,dialog,submit,parseProbes,parseProbes6};
  }
  window.AegisSdwanUi={create};
})();
