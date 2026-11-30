'use strict';
// Inert execution of captured actual UI functions. No controller, network, or browser.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const here=__dirname,records=[];
const sha=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
function fixture(){
  return {page:'services',token:'synthetic-unused',snapshot:{policy:{revision:11,interfaces:[{name:'lan0',zone:'lan'}],management:{ssh_enabled:false,ssh:{authorized_keys:[],password_authentication:false}},dns:{enabled:true,client_enabled:true,listen_interfaces:['lan0']},dhcp:[],ips:{enabled:false,interfaces:[]},utm:{enabled:false,antivirus:{enabled:true,automatic_updates:false,update_checks_per_day:12},redis:{enabled:false}},advanced:{time:{enabled:false,servers:[]},dhcp_relay:[],ipv6:[{interface:'lan0',mode:'stateful',lease_seconds:3600,ra_interval:30,router_lifetime:1800,dns_servers:[],enabled:false}],prefix_delegation:[],wireguard:[],tunnels:[],vrfs:[],routing:{enabled:false,router_id:'',local_as:0,bgp:[],ospf:[],originate:[]},ha:{enabled:false,interface:'',local_address:'',peer_address:'',virtual_addresses:[]},logging:{enabled:false,host:''}}}},status:{live_enforcement:false},services:{dns_service:{configured:true,enabled:true,state:'not_observed'},system_dns:{state:'not_observed'},...Object.fromEntries(['dhcpv4','dhcpv6','router_advertisements','dhcpv4_relay','dhcpv6_relay'].map(key=>[key,{configured:false,enabled:false,state:'disabled'}]))},detection:{sensor:{status:'disabled'}}};
}
function extract(text,name,async=false){
  const start=text.indexOf(`  ${async?'async ':''}function ${name}(`);assert(start>=0,name);
  const lineEnd=text.indexOf('\n',start),single=text.slice(start,lineEnd);
  if(single.endsWith('}'))return single;
  const end=text.indexOf('\n  }',lineEnd);assert(end>start,name);
  return text.slice(start,end+4);
}
function app(text,state){
  let sent;
  const api=async(route,method,body)=>{assert.equal(route,'/advanced');assert.equal(method,'PUT');sent=structuredClone(body);return {changed:true};};
  const body=['dhcpv6Enabled','raEnabled'].map(n=>extract(text,n)).concat(['saveAdvancedServices','addressServiceAction','addressServiceSubmit'].map(n=>extract(text,n,true))).join('\n');
  const methods=Function('state','api','serviceChangeResult','splitLines',body+'\nreturn {addressServiceAction,addressServiceSubmit};')(state,api,async()=>{},v=>String(v||'').split(/[\n,]+/).filter(Boolean));
  return {...methods,get sent(){return sent;}};
}
function security(text,state,observations={}){
  let sent;
  const document={getElementById:()=>({close(){}}),addEventListener(){}};
  const window={};
  Function('window','document',text)(window,document);
  const api=async(route,method,body)=>{
    if(method==='PUT'){assert.equal(route,'/advanced');sent=structuredClone(body);return {changed:true};}
    return observations[route]||({'/utm':{status:{services:[]}},'/advanced':{services:[]},'/ssh':{service:{state:'disabled'}}})[route];
  };
  const workspace=window.createSecurityWorkspace({state,api,modal(){},esc:x=>String(x??''),heading:()=>'',badge:x=>String(x),table:(_,rows)=>'<table>'+rows.join('')+'</table>',empty:()=>'',fact:(a,b)=>a+':'+b,toast(){},render(){},refresh:async()=>{},uploadFile(){},serviceChangeResult:async()=>{}});
  return {...workspace,get sent(){return sent;}};
}
const effective=c=>({dhcpv6:c.dhcpv6_enabled??c.ipv6.some(r=>r.enabled!==false&&r.mode!=='slaac'),ra:c.router_advertisements_enabled??c.ipv6.some(r=>r.enabled!==false)});
const values={interface:'lan0',mode:'stateful',lease_seconds:'3600',ra_interval:'30',router_lifetime:'1800',dns_servers:''};
function record(version,name,pass,details={}){records.push({version,name,result:pass?'PASS':'OBSERVED_DEFECT',...details});}
function row(html,id){const start=html.indexOf(`<tr data-observed-service="${id}">`);return start<0?'':html.slice(start,html.indexOf('</tr>',start)+5);}
(async()=>{
  for(const version of ['before','proposed']){
    const a=fs.readFileSync(path.join(here,version+'-web-app.js'),'utf8'),s=fs.readFileSync(path.join(here,version+'-web-security-ui.js'),'utf8');
    for(const mode of ['guided','section','expert']){
      const state=fixture();let c;
      if(mode==='guided'){
        const ui=app(a,state);await ui.addressServiceSubmit({id:'dhcpv6-entry-form',dataset:{index:'0'}},values,new Map([['enabled','on']]));c=ui.sent.config;
      }else{
        const ui=security(s,state),config=structuredClone(state.snapshot.policy.advanced);config.ipv6[0].enabled=true;
        const form={id:mode==='section'?'advanced-section-form':'security-expert',dataset:{revision:'11',section:'ipv6',kind:'advanced'}};
        await ui.submit(form,new Map([['config',JSON.stringify(mode==='section'?config.ipv6:config)]]));c=ui.sent.config;
      }
      const safe=c.ipv6[0].enabled&&c.dhcpv6_enabled===false&&c.router_advertisements_enabled===false;
      record(version,mode+'_legacy_disabled_entry_enable_preserves_switches',safe,{effective_after:effective(c),explicit_after:{dhcpv6:c.dhcpv6_enabled??null,ra:c.router_advertisements_enabled??null}});
      assert.equal(safe,version==='proposed');
    }
    {
      const state=fixture(),ui=app(a,state);await ui.addressServiceAction('dhcpv6-entry-toggle','0',{disabled:false});
      assert.deepEqual(effective(ui.sent.config),{dhcpv6:false,ra:false});record(version,'existing_entry_toggle_control_preserves_switches',true);
    }
    {
      const state=fixture();state.snapshot.policy.advanced.ipv6[0].enabled=true;
      const ui=app(a,state);await ui.addressServiceSubmit({id:'dhcpv6-entry-form',dataset:{index:'0'}},values,new Map());
      const pass=ui.sent.config.dhcpv6_enabled===true&&ui.sent.config.router_advertisements_enabled===true;
      record(version,'guided_legacy_enabled_service_intent_preserved_on_entry_disable',pass,{effective_after:effective(ui.sent.config)});assert.equal(pass,version==='proposed');
    }
    {
      const state=fixture(),ui=security(s,state),config=structuredClone(state.snapshot.policy.advanced);config.ipv6[0].enabled=true;config.dhcpv6_enabled=true;config.router_advertisements_enabled=false;
      await ui.submit({id:'security-expert',dataset:{revision:'11',kind:'advanced'}},new Map([['config',JSON.stringify(config)]]));
      assert.deepEqual(effective(ui.sent.config),{dhcpv6:true,ra:false});record(version,'explicit_full_json_service_switches_remain_authoritative',true);
    }
    {
      const state=fixture(),ui=security(s,state);await ui.load();const html=ui.pages.services();
      const ssh=row(html,'management-ssh'),shown=Boolean(ssh)&&ssh.includes('<td>No</td><td>No</td><td>disabled</td>');
      record(version,'disabled_ssh_is_visible_unconfigured_and_disabled',shown);assert.equal(shown,version==='proposed');
      const empty=['time','routing','ha','logging'].every(key=>row(html,'optional-'+key).includes('<td>No</td><td>No</td><td>disabled</td>'));
      record(version,'factory_singletons_are_not_configured',empty);assert.equal(empty,version==='proposed');
      const transport=row(html,'management').includes('Management console/API');record(version,'management_observation_does_not_imply_https_in_lab',transport);assert.equal(transport,version==='proposed');
    }
    {
      const state=fixture();state.snapshot.policy.management.ssh_enabled=true;state.snapshot.policy.management.ssh.authorized_keys=['synthetic-public-key-marker'];
      const ui=security(s,state,{'/ssh':{service:{state:'not_observed'}},'/advanced':{services:[{id:'management-ssh',state:'not_observed'}]}});await ui.load();
      const html=ui.pages.services();assert.equal((html.match(/data-observed-service="management-ssh"/g)||[]).length,1);assert(row(html,'management-ssh').includes('not_observed'));record(version,'enabled_ssh_has_one_row_and_no_lab_running_claim',true);
    }
    {
      const start=s.indexOf('  const advancedExamples='),end=s.indexOf('\n  };',start);assert(start>0&&end>start);
      const exampleText=s.slice(start+'  const advancedExamples='.length,end+4);
      const examples=Function('return ('+exampleText+');')();
      assert(Object.values(examples).every(value=>(Array.isArray(value)?value:[value]).every(entry=>entry.enabled===false)));
      record(version,'all_optional_examples_are_explicitly_disabled',true,{sections:Object.keys(examples).length});
    }
  }
  const inputs=Object.fromEntries(['before-web-app.js','before-web-security-ui.js','proposed-web-app.js','proposed-web-security-ui.js'].map(name=>[name,sha(fs.readFileSync(path.join(here,name)))]));
  const result={scope:'Inert actual-function JavaScript reproduction and proposed-only controls; no served DOM, network, controller, native enforcement or Cargo',result:'PASS',inputs,records,proposed_passed:records.filter(x=>x.version==='proposed'&&x.result==='PASS').length,observed_before_defects:records.filter(x=>x.version==='before'&&x.result==='OBSERVED_DEFECT').length};
  fs.writeFileSync(path.join(here,'CONTROLS.json'),JSON.stringify(result,null,2)+'\n');console.log(JSON.stringify({result:result.result,proposed_passed:result.proposed_passed,observed_before_defects:result.observed_before_defects}));
})().catch(error=>{console.error(error.stack);process.exitCode=1;});
