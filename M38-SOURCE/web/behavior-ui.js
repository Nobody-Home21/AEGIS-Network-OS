'use strict';
window.createBehaviorWorkspace = ({state, esc, heading, empty, badge, when}) => {
  let filter = 'all', selected = '', offset = 0;
  const pageSize = 8;
  const states = {elevated:'Needs review', monitoring:'Monitoring', warming:'Learning'};
  const filterNames = {all:'All hosts', ...states};
  const featureNames = ['Flow diversity', 'Peer diversity'];
  const nav = (page, label) => `<button class="compact" data-action="navigate" data-page="${page}">${label}</button>`;
  function reset() { filter = 'all'; selected = ''; offset = 0; }
  function act(action, id) {
    if (action === 'behavior-filter' && Object.prototype.hasOwnProperty.call(filterNames, id)) {
      filter = id; selected = ''; offset = 0;
    } else if (action === 'behavior-select') selected = id;
    else if (action === 'behavior-page') {
      offset = Math.max(0, offset + (id === 'next' ? pageSize : -pageSize));
      selected = '';
    } else return false;
    return true;
  }
  function feature(row, index) {
    const mature = row.samples >= 6, series = row.history.map(point => point?.[index]);
    const bars = series.map((value, i) => {
      const x = i * 30 + 5;
      if (value == null) return `<text x="${x+9}" y="49" text-anchor="middle">·</text>`;
      const height = Math.max(1, value / 128 * 42);
      return `<rect class="${i===8?'current':'past'}" x="${x}" y="${50-height}" width="19" height="${height}"><title>${8-i} min before selected window · ${esc(value)} slots</title></rect>`;
    }).join('');
    const threshold = mature && row.threshold[index] <= 128 ? `<line class="cutoff" x1="0" x2="268" y1="${50-row.threshold[index]/128*42}" y2="${50-row.threshold[index]/128*42}"/>` : '';
    return `<div class="bi-feature"><h3>${featureNames[index]}</h3><p><strong>${esc(row.observed[index])}</strong> / 128 slots</p>
      <svg viewBox="0 0 268 56" role="img" aria-label="${featureNames[index]}, oldest to newest: ${esc(series.map(v=>v??'missing').join(', '))}"><line x1="0" x2="268" y1="51" y2="51"/>${bars}${threshold}</svg>
      <small>${mature?`Baseline ${esc(row.median[index])} · Review at ${esc(row.threshold[index])}`:`${esc(row.samples)} of 6 reference minutes`}</small></div>`;
  }
  function detail(row) {
    const evidence = state.snapshot.evidence.filter(e => e.source === 'suricata' && e.kind === 'flow'
      && e.src_ip === row.host && Math.floor(e.timestamp / 60) * 60 === row.window_start)
      .sort((a,b)=>b.timestamp-a.timestamp || a.id.localeCompare(b.id));
    const flags = featureNames.filter((_,i) => row.flags & (1 << i));
    return `<section class="panel bi-detail"><div class="panel-head"><div><span class="bi-kicker">HOST DETAIL</span>
      <h2 class="mono">${esc(row.host)}</h2></div>${badge(states[row.state],row.flags?'warn':'neutral')}</div>
      <p class="bi-summary">${flags.length?`${flags.join(' and ')} crossed the host’s review threshold.`:row.state==='warming'?'Collecting the host’s reference minutes.':'Both measurements are within the host’s review thresholds.'}</p>
      <p class="small subtle">One-minute window beginning ${esc(when(row.window_start))}</p>
      <div class="bi-features">${feature(row,0)}${feature(row,1)}</div>
      <p class="small subtle">Each chart spans nine minutes. Dots indicate missing observations. Dashed lines mark review thresholds within the chart range.</p>
      <h3>Supporting flows</h3>${evidence.length?`<ul class="bi-events">${evidence.slice(0,6).map(e=>`<li><span class="mono">${esc(e.dst_ip)}</span><time>${esc(when(e.timestamp))}</time><small>${esc(e.summary)}</small><code>${esc(e.id)}</code></li>`).join('')}</ul><p class="small subtle">Showing ${Math.min(6,evidence.length)} of ${evidence.length} retained flows in this window.</p>`:empty('No matching flows retained','The minute summary can outlast its original flow records.')}
      <div class="actions">${nav('evidence','Evidence log')}${nav('defense','Defense queue')}</div></section>`;
  }
  function responsePanel(status, model) {
    const response = status.autonomous_response;
    if (response?.schema !== 1) return '';
    const sample = status.telemetry?.flow_sample;
    let mode = 'Monitoring for corroboration';
    if (status.mutation_blocked) mode = 'Recovery required';
    else if (status.frozen) mode = 'Frozen';
    else if (response.last_pass_failed) mode = 'Response pass failed · retry pending';
    else if (status.pending_policy) mode = 'Awaiting policy confirmation';
    else if (status.autonomy_mode !== 'autonomous') mode = 'Autonomous mode off';
    else if (!model.enabled) mode = 'Learning paused';
    else if (status.live_enforcement && (!sample?.present || sample.reader_error || model.as_of - sample.last_poll > 10)) mode = 'Waiting for flow sensor';
    else if (!model.active) mode = 'Waiting for host traffic';
    const decisions = response.decisions.map(d => `<details class="auto-decision"><summary><strong class="mono">${esc(d.host)}</strong> · ${esc(d.zone)} · ${esc(d.status)} <time>${esc(when(d.time))}</time></summary>
      <p>${esc(d.reason)}</p><p>${esc(d.explanation)}${d.expires_at?' · Expires '+esc(when(d.expires_at)):''}</p>
      <ul aria-label="Cited alert receipts">${d.evidence_ids.map(id=>`<li><code>${esc(id)}</code></li>`).join('')}</ul></details>`).join('');
    return `<section class="panel auto-response"><div class="panel-head"><h2>Autonomous response</h2>${badge(mode,mode==='Monitoring for corroboration'?'neutral':'warn')}</div>
      <p><strong>${esc(response.active)} active host blocks</strong> · ${status.live_enforcement?'Appliance enforcement':'Lab simulation'}</p>
      <p class="small subtle">A learned deviation needs at least ${esc(response.quorum)} fresh alerts spanning multiple IDS signatures and destinations. Host blocks expire within ${esc(response.ttl)} seconds.</p>
      ${response.retry_after?`<p class="small subtle">Provider timeout. An eligible batch may retry after ${esc(when(response.retry_after))}.</p>`:''}
      ${decisions || '<p class="small subtle">No behavioral response decisions retained.</p>'}</section>`;
  }
  function render() {
    const head = heading('Threat intelligence','Review changes in host behavior against each host’s own traffic history.',
      state.snapshot.providers.length?'<button data-action="analyze">Analyze fresh evidence</button>':nav('providers','AI providers'));
    const report = state.status?.behavior;
    if (!report || report.schema !== 1) return head + empty('Behavior telemetry unavailable','This controller did not supply host readings.');
    const freshness = state.behaviorStale ? '<p class="banner" role="status">Refresh failed. Showing the last received observation.</p>' : '';
    const response = responsePanel(state.status, report);
    if (!report.enabled) return head + freshness + response + empty('Behavior learning is paused','Enable adaptive learning in Defense → Learning to collect flow observations.') + nav('learning','Learning settings');
    const cache = state.status.behavior_cache;
    const cacheNote = cache === 'write_failed' ? '<p class="notice">Checkpoint write failed. Host learning continues in memory.</p>' : cache === 'relearning' ? '<p class="notice">The previous checkpoint could not be reused. Learning from fresh observations.</p>' : '';
    const sample = state.status?.telemetry?.flow_sample;
    const stream = sample ? `<p class="small subtle">Flow input · ${sample.reader_error?'Read failed':!sample.present?'File unavailable':report.as_of-sample.last_poll>10?'Last poll stale':'Sampled'} · ${esc(sample.excluded_records)} excluded records · ${esc(sample.skipped_bytes)} skipped bytes since controller start.</p>` : '';
    const rows = report.rows.filter(r => filter === 'all' || r.state === filter);
    offset = Math.min(offset, Math.max(0, Math.floor((rows.length-1)/pageSize)*pageSize));
    const visible = rows.slice(offset,offset+pageSize);
    const row = selected ? visible.find(r=>r.host===selected) : visible[0];
    const metrics = [[report.elevated,'Need review'],[report.monitoring,'Monitoring'],[report.warming,'Learning'],[report.stale,'Inactive']];
    const list = visible.map(r=>`<button class="bi-host" data-action="behavior-select" data-id="${esc(r.host)}" aria-pressed="${r.host===row?.host}"><strong class="mono">${esc(r.host)}</strong><span>${esc(states[r.state])}</span></button>`).join('');
    return head + freshness + response + `<div class="bi-metrics">${metrics.map(([n,label])=>`<div><span>${label}</span><strong>${esc(n)}</strong></div>`).join('')}</div>
      <div class="bi-grid"><section class="panel"><div class="panel-head"><h2>Observed hosts</h2><span class="small subtle">${esc(report.active)} active</span></div>
      <div class="bi-filters" role="group" aria-label="Host filter">${Object.entries(filterNames).map(([key,label])=>`<button class="compact" aria-pressed="${key===filter}" data-action="behavior-filter" data-id="${key}">${label}</button>`).join('')}</div>
      ${list || empty(report.active?'No hosts match this filter':'Waiting for flow observations',report.active?'Select another filter.':'The local model learns from Suricata flow records.')}
      ${rows.length>pageSize?`<div class="bi-pager"><button class="compact" data-action="behavior-page" data-id="prev" ${offset===0?'disabled':''}>Previous</button><span>${offset+1}–${offset+visible.length} of ${rows.length}</span><button class="compact" data-action="behavior-page" data-id="next" ${offset+visible.length>=rows.length?'disabled':''}>Next</button></div>`:''}
      <p class="small subtle">Observed ${esc(when(report.as_of))}</p>${stream}${cacheNote}${report.capacity_skips?`<p class="notice">${esc(report.capacity_skips)} flow observations skipped at the ${esc(report.host_limit)}-host capacity limit.</p>`:''}</section>
      ${row?detail(row):`<section class="panel">${empty(selected?'Selected host is no longer in this view':'Host detail',selected?'Select a host to inspect its current window.':'Select an observed host to inspect its history and supporting flows.')}</section>`}</div>
      <details class="info-note"><summary>How Aegis learns and prioritizes</summary><p>The appliance hashes flow IDs and destination addresses into separate 128-slot counters. Occupied slots estimate diversity. Repeated observations set the same bits. Six observed minutes in the previous eight establish a reference. A large deviation from the median flags a minute for review. High-severity evidence keeps first priority in model requests.</p></details>`;
  }
  return {reset, act, render};
};
