(()=>{
 function el(id){return document.getElementById(id);}
 function setText(id,v){
  const n=el(id); if(!n)return;
  const next=v==null?'':String(v);
  if(n.textContent===next)return;
  n.textContent=next;
 }
 function clearTable(t){if(!t)return;t.replaceChildren();}
 function addRow(t,cells,header){
  if(!t)return;
  const tr=document.createElement('tr');
  cells.forEach(c=>{
   const td=document.createElement(header?'th':'td');
   if(c instanceof Node)td.appendChild(c);else td.textContent=c;
   tr.appendChild(td);
  });
  t.appendChild(tr);
 }
 function fp(v){ try{ return JSON.stringify(v); }catch(_){ return String(v); } }

 let lastID='', timer=null, lastCommit='', allCommits=[], historyCommits=[], busy=false;
 let userPicked=false, loadGen=0;
 let fpStatus='', fpDiff='', fpHistory='', fpAudit='';
 let auditPage=1, auditPages=0, auditTotal=0;
 const AUDIT_PAGE_SIZE=15;
 const BUSY=new Set(['INITIALIZING','CAPTURING','COMMITTING','PUSHING','VALIDATING','ACTIVATING','VERIFYING','RECOVERING','ROLLING_BACK']);

 function isLegacyRollbackMsg(msg){ return /^rollback to\s+sgc-/i.test(String(msg||'').trim()); }

 function isRollbackClone(c, all){
  if(!c) return true;
  if(isLegacyRollbackMsg(c.message)) return true;
  if(!c.parent_id || !c.manifest_hash) return false;
  const p=(all||[]).find(x=>x.id===c.parent_id);
  return !!(p && p.manifest_hash && p.manifest_hash===c.manifest_hash);
 }

 function effectiveStatus(c, all){
  const active=(all||[]).find(x=>x.status==='active');
  if(!active) return c.status||'-';
  if(active.id===c.id) return 'active';
  if(active.parent_id===c.id) return 'active';
  if(isLegacyRollbackMsg(active.message) && String(active.message).indexOf(c.id)>=0) return 'active';
  if(active.manifest_hash && c.manifest_hash && active.manifest_hash===c.manifest_hash) return 'active';
  if(c.status==='active') return 'superseded';
  return c.status||'-';
 }

 function commitLabel(c){
  if(!c)return 'none';
  const msg=String(c.message||'').trim();
  const st=effectiveStatus(c, allCommits);
  return `“${msg||'(no message)'}” · ${(c.id||'').slice(0,14)} · ${st}`;
 }

 function setProgress(pct, label, show){
  const wrap=el('stateguard-progress-wrap');
  const bar=el('stateguard-progress-bar');
  const meter=el('stateguard-progress-meter');
  if(!wrap||!bar)return;
  if(show===false){ if(!wrap.hidden) wrap.hidden=true; return; }
  wrap.hidden=false;
  const n=Math.max(0,Math.min(100,Number(pct)||0));
  const w=n.toFixed(1)+'%';
  if(bar.style.width!==w) bar.style.width=w;
  const cls='meter-fill '+(n>=100?'level-good':'');
  if(bar.className!==cls) bar.className=cls;
  if(meter){ meter.setAttribute('aria-valuenow',n.toFixed(0)); meter.setAttribute('aria-valuetext',(label||'')+' '+n.toFixed(0)+'%'); }
  setText('stateguard-progress-pct', n.toFixed(0)+'%');
  if(label)setText('stateguard-progress-label', label);
 }

 function setBtnBusy(btn, on, idleText, busyText){
  if(!btn)return;
  if(on){
   btn.disabled=true;
   btn.replaceChildren();
   const spin=document.createElement('span');
   spin.className='progress-icon';
   spin.setAttribute('aria-hidden','true');
   btn.append(spin, document.createTextNode(busyText||'Working…'));
  }else{
   btn.disabled=false;
   btn.textContent=idleText||'Rollback to selected';
  }
 }

 function setRollbackStatus(nodeOrText){
  const n=el('stateguard-rollback-status');
  if(!n)return;
  if(nodeOrText==null||nodeOrText===''){ n.textContent=''; return; }
  n.textContent=nodeOrText;
 }

 async function loadStateGuard(force){
  if(typeof selectedID==='undefined'||!selectedID)return;
  if(typeof page!=='undefined'&&page!=='details')return;
  if(!el('detail-stateguard'))return;
  if(location.hash && location.hash!=='#detail-stateguard' && !force)return;
  const my=++loadGen;
  const switched=lastID!==selectedID;
  if(switched){
   lastID=selectedID;
   userPicked=false;
   fpStatus=fpDiff=fpHistory=fpAudit='';
   auditPage=1; auditPages=0; auditTotal=0;
  }
  try{
   const data=await api('GET',`/api/instances/${selectedID}/stateguard`);
   if(my!==loadGen)return null;
   renderStateGuard(data, force||switched);
   renderOverviewCharts(data);
   // Soft poll: refetch tables when status fingerprint changes (or first load / switch).
   // DOM rebuild inside loadHistory/loadAudit is still fingerprint-gated — avoids flicker during ROLLING_BACK.
   const sFp=fp({life:(data.settings||{}).lifecycle, cap:(data.settings||{}).last_capture_at, ver:(data.settings||{}).last_verify_at, cur:(data.settings||{}).current_commit_id, err:(data.settings||{}).error_message, diff:data.pending_diff});
   const needTables=force||switched||sFp!==fpStatus;
   fpStatus=sFp;
   if(needTables){
    await Promise.all([loadHistory(), loadAudit()]);
   }
   return data;
  }catch(e){
   if(my!==loadGen)return null;
   setText('stateguard-status', e.message||'Unable to load StateGuard');
   setText('stateguard-badge','Error');
   return null;
  }
 }

 function fmtBytes(n){
  n=Number(n||0);
  if(n<0)return 'Unlimited';
  if(!n)return '0 B';
  if(n<1024)return n+' B';
  if(n<1048576)return (Math.round(n/1024*10)/10)+' KiB';
  if(n>=1073741824)return (Math.round(n/1073741824*10)/10)+' GiB';
  return (Math.round(n/1048576*10)/10)+' MiB';
 }

 function activeCommitLabel(data, s){
  const cur=data&&data.current_commit;
  let id=(cur&&cur.id)||(s&&s.current_commit_id)||'';
  if(!id && data&&data.repository&&data.repository.head_commit_id) id=data.repository.head_commit_id;
  if(!id)return 'none yet';
  let msg=cur&&cur.message?String(cur.message).trim():'';
  if(!msg){
   const fromHist=(historyCommits||[]).find(c=>c.id===id)||(allCommits||[]).find(c=>c.id===id);
   if(fromHist&&fromHist.message) msg=String(fromHist.message).trim();
  }
  const short=id.length>18?id.slice(0,14)+'…':id;
  return msg?`“${msg}” · ${short}`:short;
 }

 function countByStatus(changes){
  const out={added:0,modified:0,deleted:0,other:0};
  (changes||[]).forEach(c=>{
   const st=String(c.status||'').toLowerCase();
   if(st==='added')out.added++;
   else if(st==='modified')out.modified++;
   else if(st==='deleted')out.deleted++;
   else out.other++;
  });
  return out;
 }

 function svgEl(name, attrs){
  const n=document.createElementNS('http://www.w3.org/2000/svg', name);
  Object.entries(attrs||{}).forEach(([k,v])=>n.setAttribute(k, String(v)));
  return n;
 }

 function setPieArc(arc, pct){
  if(!arc)return;
  const p=Math.max(0, Math.min(100, Number(pct)||0));
  arc.style.strokeDasharray=`${p} ${100-p}`;
  arc.style.strokeDashoffset='25';
 }

 function plainLife(life){
  const m={
   UNINITIALIZED:'Not set up', READY:'Ready', PROTECTED:'Protected',
   DRIFT_DETECTED:'Drift detected', ERROR:'Error', QUARANTINED:'Quarantined',
   CAPTURING:'Capturing', ACTIVATING:'Activating', VERIFYING:'Verifying',
   RECOVERING:'Healing', ROLLING_BACK:'Rolling back', PENDING_APPROVAL:'Needs approval',
   COMMITTING:'Committing', PUSHING:'Pushing', VALIDATING:'Validating', DISABLED:'Disabled'
  };
  return m[life]||String(life||'Unknown').replaceAll('_',' ');
 }

 function renderOverviewCharts(data){
  const s=(data&&data.settings)||{};
  const diff=(data&&data.pending_diff)||{};
  const changes=diff.changes||[];
  const counts=countByStatus(changes);
  const total=changes.length;
  const life=s.lifecycle||'UNINITIALIZED';
  const integrity=String((data&&data.integrity_status)||'unknown').toLowerCase();
  const active=activeCommitLabel(data, s);

  setText('stateguard-chart-diff-total', String(total));
  setText('stateguard-chart-diff-note', total? 'vs baseline' : 'in sync');

  const stack=el('stateguard-chart-diff');
  if(stack){
   stack.replaceChildren();
   const parts=[
    {cls:'a', n:counts.added},
    {cls:'m', n:counts.modified},
    {cls:'d', n:counts.deleted}
   ];
   const sum=Math.max(1, parts.reduce((a,p)=>a+p.n,0));
   parts.forEach(p=>{
    if(!p.n)return;
    const seg=document.createElement('span');
    seg.className=p.cls;
    seg.style.flex=String(p.n/sum);
    stack.appendChild(seg);
   });
  }
  const legend=el('stateguard-chart-diff-legend');
  if(legend){
   legend.replaceChildren();
   [
    ['#3ecf8e', '+'+counts.added],
    ['#f0b429', '~'+counts.modified],
    ['#ff7586', '-'+counts.deleted]
   ].forEach(([color,label])=>{
    const span=document.createElement('span');
    const i=document.createElement('i');
    i.style.background=color;
    span.append(i, document.createTextNode(label));
    legend.appendChild(span);
   });
  }

  let tone='muted', trustLabel=integrity;
  let heroTitle=plainLife(life), heroBadge=life, next='Capture → Commit when ready';
  if(integrity==='clean'||integrity==='trusted'){
   tone='ok'; trustLabel='Trusted';
   heroTitle='Clean trusted state';
   heroBadge='OK';
   next='Watching';
  }else if(integrity==='drift'||life==='DRIFT_DETECTED'||total>0){
   tone='warn'; trustLabel='Drift';
   heroTitle=total===1? '1 file drifted' : `${total} files drifted`;
   heroBadge='Drift';
   next='Review Changes → Commit / Heal / Rollback';
  }else if(integrity==='error'||life==='ERROR'||life==='QUARANTINED'){
   tone='bad'; trustLabel='Error';
   heroTitle='Needs attention';
   heroBadge='Error';
   next=s.error_message||'Check Audit';
  }else if(BUSY.has(life)){
   tone='warn'; trustLabel='Busy';
   heroTitle=plainLife(life);
   heroBadge='Busy';
   next='Wait…';
  }else if(life==='UNINITIALIZED'){
   heroTitle='Not initialized';
   heroBadge='Setup';
   next='Initialize → Capture';
  }else if(life==='READY'||life==='PENDING_APPROVAL'){
   trustLabel='Ready';
   heroTitle=plainLife(life);
   next=total? 'Commit pending changes' : 'Capture after changes';
  }

  const hero=el('stateguard-hero');
  if(hero) hero.dataset.tone=tone;
  setText('stateguard-hero-badge', heroBadge.replaceAll('_',' '));
  setText('stateguard-hero-title', heroTitle);
  setText('stateguard-hero-sub', active);
  setText('stateguard-hero-next', next);
  setText('stateguard-chart-integrity-note', trustLabel==='Drift'? `${total} pending` : 'healthy');
  setText('stateguard-integrity', trustLabel);
  setText('stateguard-lifecycle', plainLife(life));

  const used=Number(data.storage_used_bytes||s.storage_bytes||0);
  const lim=Number(data.storage_limit_bytes||0);
  setText('stateguard-chart-storage-value', fmtBytes(used));
  let pct=0, capText='Unlimited';
  if(lim<0){ pct=used?6:0; }
  else if(lim>0){ pct=Math.max(0, Math.min(100, Math.round(used/lim*100))); capText=`${fmtBytes(lim)} · ${pct}%`; }
  else { pct=used?6:0; capText='not set'; }
  setText('stateguard-chart-storage-cap', capText);
  const bar=el('stateguard-chart-storage-bar');
  const meter=el('stateguard-chart-storage-meter');
  if(bar){
   bar.style.width=pct+'%';
   bar.className='meter-fill '+(pct>=90?'level-crit':pct>=70?'level-warn':'level-good');
  }
  if(meter) meter.setAttribute('aria-valuenow', String(pct));
 }

 function renderStateGuard(data, full){
  const s=(data&&data.settings)||{};
  const repo=data&&data.repository;
  const diff=(data&&data.pending_diff)||{};
  const cur=data&&data.current_commit;
  const life=s.lifecycle||'UNINITIALIZED';
  if(full || !userPicked){
   lastCommit=cur&&cur.id?cur.id:(s.current_commit_id||lastCommit||'');
  }
  const reqMsg=(diff.requested_message||'').trim();
  setText('stateguard-badge', life);
  setText('stateguard-status', s.enabled?'StateGuard enabled · '+ (s.mode||'-') : 'StateGuard ready · host-enforced trusted state');
  setText('stateguard-lifecycle', life);
  setText('stateguard-mode', s.mode||'-');
  setText('stateguard-integrity', data.integrity_status||'unknown');
  // Overview always shows the true active commit — not the rollback radio selection.
  setText('stateguard-commit', activeCommitLabel(data, s));
  setText('stateguard-repo', repo&&repo.local_path?repo.local_path:'-');
  setText('stateguard-last-capture', s.last_capture_at?new Date(s.last_capture_at).toLocaleString():'-');
  setText('stateguard-storage', fmtBytes(data.storage_used_bytes||s.storage_bytes||0)+' used');
  setText('stateguard-limit', fmtBytes(data.storage_limit_bytes||0));
  setText('stateguard-requested-msg', reqMsg||'-');
  // Only sync form controls on full load — avoids cursor/jump on soft refresh.
  if(full){
   if(el('stateguard-enabled'))el('stateguard-enabled').checked=!!s.enabled;
   if(el('stateguard-mode-select')&&s.mode)el('stateguard-mode-select').value=s.mode;
   if(el('stateguard-interval')&&s.interval_seconds)el('stateguard-interval').value=s.interval_seconds;
   if(reqMsg && el('stateguard-commit-msg')){
    const box=el('stateguard-commit-msg');
    if(!box.value || box.dataset.fromGuest==='1'){ box.value=reqMsg; box.dataset.fromGuest='1'; }
   }
  }
  const dFp=fp(diff.changes||[]);
  if(full || dFp!==fpDiff){
   fpDiff=dFp;
   const table=el('stateguard-diff');
   clearTable(table);
   addRow(table,['Path','Status','Old hash','New hash'],true);
   const changes=diff.changes||[];
   if(!changes.length)addRow(table,['No pending changes','','','']);
   changes.forEach(c=>addRow(table,[c.path||'-',c.status||'-',(c.old_hash||'').slice(0,12), (c.new_hash||'').slice(0,12)]));
  }
  if(!busy && BUSY.has(life)){
   setProgress(35, life.replaceAll('_',' ')+'…', true);
  }else if(!busy && life==='ERROR'){
   setProgress(100, 'Error', true);
  }else if(!busy){
   // Soft poll used to leave the bar stuck at 35% after CAPTURING/ACTIVATING finished.
   setProgress(0,'',false);
  }
 }

 function setSelectedCommit(c, fromUser){
  if(fromUser) userPicked=true;
  if(!c||!c.id){ lastCommit=''; setText('stateguard-selected-label','none'); return; }
  lastCommit=c.id;
  setText('stateguard-selected-label', commitLabel(c));
 }

 function preferCommitId(){
  if(userPicked && lastCommit && historyCommits.some(c=>c.id===lastCommit)) return lastCommit;
  let prefer=lastCommit;
  const active=allCommits.find(c=>c.status==='active');
  if(active){
   if(isLegacyRollbackMsg(active.message)){
    prefer=String(active.message).replace(/^rollback to\s+/i,'').trim()||prefer;
   }else if(isRollbackClone(active, allCommits) && active.parent_id){
    prefer=active.parent_id;
   }else if(historyCommits.some(c=>c.id===active.id)){
    prefer=active.id;
   }else if(active.manifest_hash){
    const orig=historyCommits.find(c=>c.manifest_hash===active.manifest_hash);
    if(orig) prefer=orig.id;
   }
  }
  return prefer;
 }

 function stabilizeWrap(node){
  const wrap=node&&node.closest&&node.closest('.table-wrap');
  if(!wrap)return ()=>{};
  const h=wrap.offsetHeight;
  if(h>0) wrap.style.minHeight=h+'px';
  return ()=>{ requestAnimationFrame(()=>{ wrap.style.minHeight=''; }); };
 }

 async function loadHistory(){
  const table=el('stateguard-history');
  if(!table)return;
  try{
   const data=await api('GET',`/api/instances/${selectedID}/stateguard/history`);
   const commits=data.commits||[];
   const next=commits.filter(c=>!isRollbackClone(c, commits));
   const hFp=fp(next.map(c=>({id:c.id,st:effectiveStatus(c,commits),m:c.message,a:c.author,t:c.created_at})));
   allCommits=commits;
   historyCommits=next;
   if(hFp===fpHistory){
    const cur=historyCommits.find(c=>c.id===lastCommit);
    if(cur) setText('stateguard-selected-label', commitLabel(cur));
    return;
   }
   fpHistory=hFp;
   const keep=selectedHistoryCommit();
   const release=stabilizeWrap(table);
   const frag=document.createDocumentFragment();
   const head=document.createElement('tr');
   ['','ID','Message','Status','Author','When'].forEach(t=>{ const th=document.createElement('th'); th.textContent=t; head.appendChild(th); });
   frag.appendChild(head);
   if(!historyCommits.length){
    const tr=document.createElement('tr');
    ['','No commits yet','','','',''].forEach(t=>{ const td=document.createElement('td'); td.textContent=t; tr.appendChild(td); });
    frag.appendChild(tr);
    clearTable(table);
    table.appendChild(frag);
    release();
    if(!userPicked) setSelectedCommit(null);
    return;
   }
   let prefer=preferCommitId();
   if(keep && historyCommits.some(c=>c.id===keep)) prefer=keep;
   let selected=null;
   historyCommits.forEach(c=>{
    const radio=document.createElement('input');
    radio.type='radio';radio.name='sg-commit';radio.value=c.id;
    radio.setAttribute('aria-label', (c.message||c.id||'commit'));
    if(c.id===prefer){ radio.checked=true; selected=c; }
    radio.onchange=()=>setSelectedCommit(c, true);
    const tr=document.createElement('tr');
    tr.style.cursor='pointer';
    tr.onclick=(e)=>{ if(e.target===radio)return; radio.checked=true; setSelectedCommit(c, true); };
    const status=document.createElement('span');
    status.className='badge';
    status.textContent=effectiveStatus(c, allCommits);
    [radio,(c.id||'').slice(0,14),c.message||'',status,c.author||'',c.created_at?new Date(c.created_at).toLocaleString():'-'].forEach(cell=>{
     const td=document.createElement('td');
     if(cell instanceof Node)td.appendChild(cell); else td.textContent=cell;
     tr.appendChild(td);
    });
    frag.appendChild(tr);
   });
   clearTable(table);
   table.appendChild(frag);
   release();
   if(!selected){
    selected=historyCommits.find(c=>effectiveStatus(c, allCommits)==='active')||historyCommits[0];
    const radio=table.querySelector(`input[name="sg-commit"][value="${selected.id}"]`)||table.querySelector('input[name="sg-commit"]');
    if(radio)radio.checked=true;
   }
   setSelectedCommit(selected, false);
  }catch(e){/* ignore until initialized */}
 }

 function fmtAuditDetail(raw){
  if(!raw)return '';
  let d=raw;
  if(typeof raw==='string'){
   try{ d=JSON.parse(raw); }catch(_){ return raw; }
  }
  if(!d||typeof d!=='object')return String(raw);
  if(d.message&&d.to) return `→ “${d.message}” (${String(d.to).slice(0,14)})`;
  if(d.to_message) return `→ “${d.to_message}”`;
  if(d.local_path) return String(d.local_path);
  if(d.commit_id) return String(d.commit_id).slice(0,14);
  if(d.text) return d.text;
  const keys=['from','to','new_commit','commit_id','message','artifact','kid','local_path','mode','enabled'];
  const parts=[];
  keys.forEach(k=>{ if(d[k]!=null&&d[k]!=='') parts.push(`${k}=${String(d[k]).slice(0,28)}`); });
  return parts.join(' · ')||'';
 }

 function syncAuditPager(){
  const pager=el('stateguard-audit-pager');
  const label=el('stateguard-audit-pager-label');
  const prev=el('stateguard-audit-prev');
  const next=el('stateguard-audit-next');
  if(!pager)return;
  const show=auditTotal>0;
  pager.hidden=!show;
  const from=auditTotal?((auditPage-1)*AUDIT_PAGE_SIZE)+1:0;
  const to=Math.min(auditPage*AUDIT_PAGE_SIZE, auditTotal);
  if(label){
   label.textContent=auditTotal
    ?`Showing ${from}–${to} of ${auditTotal} · Page ${auditPage} of ${Math.max(auditPages,1)} · ${AUDIT_PAGE_SIZE}/page · last 30 days`
    :'No audit events in the last 30 days';
  }
  if(prev)prev.disabled=auditPage<=1;
  if(next)next.disabled=auditPage>=auditPages||auditPages<=1;
 }

 async function loadAudit(){
  const table=el('stateguard-audit');
  if(!table)return;
  try{
   const data=await api('GET',`/api/instances/${selectedID}/stateguard/audit?page=${auditPage}&limit=${AUDIT_PAGE_SIZE}`);
   const events=data.events||[];
   auditPage=data.page||1;
   auditPages=data.pages||0;
   auditTotal=data.total||0;
   const aFp=fp({page:auditPage,total:auditTotal,events:events.map(e=>({id:e.id,at:e.at,a:e.action,r:e.result,d:e.detail}))});
   if(aFp===fpAudit){ syncAuditPager(); return; }
   fpAudit=aFp;
   const release=stabilizeWrap(table);
   const frag=document.createDocumentFragment();
   const head=document.createElement('tr');
   // Use "Event" not "Action" — columns.js hides headers named Action/Actions (row buttons).
   ['When','Event','Result','Detail','Actor'].forEach(t=>{ const th=document.createElement('th'); th.textContent=t; head.appendChild(th); });
   frag.appendChild(head);
   if(!events.length){
    const tr=document.createElement('tr');
    ['No audit events in the last 30 days','','','',''].forEach(t=>{ const td=document.createElement('td'); td.textContent=t; tr.appendChild(td); });
    frag.appendChild(tr);
   }else{
    events.forEach(e=>{
     const action=String(e.action||'-').replace(/^stateguard\./,'');
     const tr=document.createElement('tr');
     [e.at?new Date(e.at).toLocaleString():'-', action, e.result||'-', fmtAuditDetail(e.detail), e.actor||'-'].forEach(t=>{
      const td=document.createElement('td'); td.textContent=t; tr.appendChild(td);
     });
     frag.appendChild(tr);
    });
   }
   clearTable(table);
   table.appendChild(frag);
   release();
   syncAuditPager();
  }catch(e){}
 }

 function selectedHistoryCommit(){
  const r=document.querySelector('input[name="sg-commit"]:checked');
  return r?r.value:lastCommit;
 }

 function kick(){
  if(timer)clearTimeout(timer);
  timer=setTimeout(()=>loadStateGuard(true),80);
 }

 function sleep(ms){ return new Promise(r=>setTimeout(r,ms)); }

 async function waitWorker(label, startedISO){
  const started=startedISO?Date.parse(startedISO):Date.now();
  const max=40;
  for(let i=0;i<max;i++){
   const pct=Math.min(92, 12+i*(80/max));
   setProgress(pct, label+'…', true);
   await sleep(900);
   // Soft poll — do not force-rebuild tables every tick (was causing page/table flicker).
   const data=await loadStateGuard(false);
   const s=(data&&data.settings)||{};
   const life=s.lifecycle||'';
   if(life==='ERROR'){
    setProgress(100, 'Failed', true);
    throw new Error(s.error_message||'StateGuard error');
   }
   if(!BUSY.has(life)){
    const cap=s.last_capture_at?Date.parse(s.last_capture_at):0;
    const ver=s.last_verify_at?Date.parse(s.last_verify_at):0;
    if(label==='Capture' || label==='Capture / Diff'){
     if(cap>=started-500){ await loadStateGuard(true); return data; }
    }else if(label==='Verify'){
     if(ver>=started-500){ await loadStateGuard(true); return data; }
    }else{
     await loadStateGuard(true);
     return data;
    }
   }
  }
  setProgress(100, 'Done (timed out waiting)', true);
  await loadStateGuard(true);
  return null;
 }

 async function msg(fn, okText, opts){
  if(busy)return;
  busy=true;
  const wait=!!(opts&&opts.wait);
  const label=(opts&&opts.label)||okText||'Working';
  const btn=opts&&opts.button;
  const idle=opts&&opts.idleText;
  const started=new Date().toISOString();
  setText('stateguard-message', '');
  const msgEl=el('stateguard-message');
  if(btn){
   setBtnBusy(btn, true, idle, label+'…');
   if(msgEl) msgEl.textContent='';
  }else if(msgEl){
   const spin=document.createElement('span');
   spin.className='progress-icon';
   spin.setAttribute('aria-hidden','true');
   msgEl.replaceChildren(spin, document.createTextNode(' '+label+'…'));
  }
  if(opts&&opts.rollbackStatus) setRollbackStatus(label+'…');
  setProgress(8, label+'…', true);
  try{
   await fn();
   setProgress(28, label+'…', true);
   if(wait){
    await waitWorker(label, started);
   }else{
    await sleep(350);
    await loadStateGuard(true);
   }
   setProgress(100, 'Done', true);
   setText('stateguard-message', okText||'Done');
   if(opts&&opts.rollbackStatus) setRollbackStatus('Done');
   if(btn){
    btn.disabled=true;
    btn.textContent='Done';
    await sleep(900);
    setBtnBusy(btn, false, idle||'Rollback to selected');
   }else{
    await sleep(900);
   }
  }catch(e){
   setProgress(100, 'Failed', true);
   setText('stateguard-message', e.message||String(e));
   if(opts&&opts.rollbackStatus) setRollbackStatus(e.message||'Failed');
   if(btn) setBtnBusy(btn, false, idle||'Rollback to selected');
  }finally{
   busy=false;
   setTimeout(()=>{
    if(!busy){
     const life=(el('stateguard-lifecycle')||{}).textContent||'';
     if(!BUSY.has(life)) setProgress(0,'',false);
     const st=el('stateguard-rollback-status');
     if(st&&st.textContent==='Done') st.textContent='';
    }
   }, 2800);
  }
 }

 document.addEventListener('DOMContentLoaded',()=>{
  if(el('stateguard-init'))el('stateguard-init').onclick=()=>msg(()=>api('POST',`/api/instances/${selectedID}/stateguard/init`,{}), 'Initialized', {wait:true, label:'Initialize'});
  if(el('stateguard-capture'))el('stateguard-capture').onclick=()=>msg(()=>api('POST',`/api/instances/${selectedID}/stateguard/capture`,{}), 'Capture complete', {wait:true, label:'Capture'});
  if(el('stateguard-commit'))el('stateguard-commit').onclick=()=>msg(async()=>{
    const message=(el('stateguard-commit-msg')&&el('stateguard-commit-msg').value)||'StateGuard trusted state';
    const c=await api('POST',`/api/instances/${selectedID}/stateguard/commit`,{message});
    lastCommit=c.id||lastCommit;
    userPicked=true;
    if(el('stateguard-commit-msg'))el('stateguard-commit-msg').dataset.fromGuest='0';
  }, 'Committed', {label:'Commit'});
  if(el('stateguard-push'))el('stateguard-push').onclick=()=>msg(async()=>{
    const commit_id=selectedHistoryCommit();
    if(!commit_id)throw new Error('Select or create a commit first');
    await api('POST',`/api/instances/${selectedID}/stateguard/push`,{commit_id});
  }, 'Pushed & signed', {label:'Push & sign'});
  if(el('stateguard-activate'))el('stateguard-activate').onclick=()=>msg(async()=>{
    const commit_id=selectedHistoryCommit();
    if(!commit_id)throw new Error('Select a signed commit');
    await api('POST',`/api/instances/${selectedID}/stateguard/activate`,{commit_id});
  }, 'Activated', {wait:true, label:'Activate'});
  if(el('stateguard-verify'))el('stateguard-verify').onclick=()=>msg(()=>api('POST',`/api/instances/${selectedID}/stateguard/verify`,{}), 'Verify complete', {wait:true, label:'Verify'});
  if(el('stateguard-heal'))el('stateguard-heal').onclick=()=>msg(()=>api('POST',`/api/instances/${selectedID}/stateguard/heal`,{}), 'Heal complete', {wait:true, label:'Heal'});
  if(el('stateguard-rollback'))el('stateguard-rollback').onclick=()=>{
    const commit_id=selectedHistoryCommit();
    const c=historyCommits.find(x=>x.id===commit_id)||allCommits.find(x=>x.id===commit_id);
    const pretty=c&&c.message?`“${c.message}”`:(commit_id||'').slice(0,14);
    return msg(async()=>{
      if(!commit_id)throw new Error('Select a commit');
      await api('POST',`/api/instances/${selectedID}/stateguard/rollback`,{commit_id});
    }, `Done · restored ${pretty}`, {
      wait:true,
      label:'Rollback',
      button: el('stateguard-rollback'),
      idleText:'Rollback to selected',
      rollbackStatus:true
    });
  };
  if(el('stateguard-save-settings'))el('stateguard-save-settings').onclick=()=>msg(async()=>{
    await api('PUT',`/api/instances/${selectedID}/stateguard/settings`,{
      enabled: !!(el('stateguard-enabled')&&el('stateguard-enabled').checked),
      mode: el('stateguard-mode-select')?el('stateguard-mode-select').value:'monitor',
      interval_seconds: el('stateguard-interval')?Number(el('stateguard-interval').value||3600):3600
    });
  }, 'Settings saved', {label:'Save settings'});
  if(el('stateguard-refresh'))el('stateguard-refresh').onclick=()=>loadStateGuard(true);
  if(el('stateguard-audit-prev'))el('stateguard-audit-prev').onclick=async()=>{
   if(auditPage<=1)return;
   auditPage-=1; fpAudit=''; await loadAudit();
  };
  if(el('stateguard-audit-next'))el('stateguard-audit-next').onclick=async()=>{
   if(auditPage>=auditPages)return;
   auditPage+=1; fpAudit=''; await loadAudit();
  };
  addEventListener('hashchange',()=>{ auditPage=1; fpAudit=''; kick(); });
  kick();
  // Soft poll — only when panel visible; rebuild tables only if data changed.
  setInterval(()=>{
   if(busy)return;
   if(typeof page==='undefined'||page!=='details')return;
   if(location.hash!=='#detail-stateguard')return;
   loadStateGuard(false);
  },12000);
 });
 window.loadStateGuard=()=>loadStateGuard(true);
})();
