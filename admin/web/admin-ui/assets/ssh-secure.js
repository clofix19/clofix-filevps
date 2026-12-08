(()=>{
 const HISTORY_PAGE_SIZE=20;
 let selectedChallenge='', otpTimer=null, otpExpires=0, lastSnap='', loading=false, bound=false;
 let historyPage=1, historyPages=0, historyTotal=0, historyLoading=false, lastHistorySnap='';
 let denyDefaults=[], denyRules=[], denyEditIndex=-1, denyFilter='';

 const DENY_LEGACY_MAP=[
  {re:/\\brm\\s\+\(-\[a-zA-Z\]\*f/i, plain:'rm -rf /'},
  {re:/\\brm\\s\+-rf\\s\+\//i, plain:'rm -rf /'},
  {re:/\\bmkfs/i, plain:'mkfs'},
  {re:/\\bdd\\s\+/i, plain:'dd'},
  {re:/\\bchmod\\s\+777/i, plain:'chmod 777 /'},
  {re:/\\bchown\\s\+-R/i, plain:'chown -R'},
  {re:/\\bpasswd\\b/i, plain:'passwd'},
  {re:/\\busermod\\b/i, plain:'usermod'},
  {re:/\\bvisudo\\b/i, plain:'visudo'},
  {re:/\\bcrontab\\s\+-e/i, plain:'crontab -e'},
  {re:/\\bsystemctl\\s\+\(disable\|stop\|mask\)/i, plain:['systemctl disable','systemctl stop','systemctl mask']},
  {re:/\\bshutdown\\b\|\\breboot\\b\|\\bpoweroff\\b\|\\bhalt\\b/i, plain:['shutdown','reboot','poweroff','halt']},
  {re:/\\bwipefs\\b\|\\bblkdiscard\\b/i, plain:['wipefs','blkdiscard']},
  {re:/\\bcurl\\b.*\|\\s\*\(ba\)\?sh/i, plain:'curl | sh'},
  {re:/\\bwget\\b.*\|\\s\*\(ba\)\?sh/i, plain:'wget | sh'},
  {re:/:\(\)\\s\*\{\\s*:\|:&\\s*\}/i, plain:':(){ :|:& };:'}
 ];

 const DENY_CATEGORIES=[
  {id:'destructive', label:'Destructive / disk', tone:'bad', match:/^(rm|mkfs|dd|wipefs|blkdiscard|chmod|chown)\b/i},
  {id:'privilege', label:'Privilege / identity', tone:'warn', match:/^(passwd|usermod|visudo|sudo)\b/i},
  {id:'schedule', label:'Schedule / services', tone:'warn', match:/^(crontab|systemctl)\b/i},
  {id:'power', label:'Power', tone:'bad', match:/^(shutdown|reboot|poweroff|halt)\b/i},
  {id:'pipe', label:'Remote code', tone:'info', match:/^(curl|wget)\b|^\s*:/i},
  {id:'custom', label:'Custom', tone:'info', match:null}
 ];

 function looksLikeDenyRegex(s){
  s=String(s||'');
  if(s.startsWith('\\'))return true;
  return /[\[\](){}|^$*+?\\]/.test(s);
 }
 function simplifyDenyRule(raw){
  const s=String(raw||'').trim();
  if(!s)return [];
  if(!looksLikeDenyRegex(s))return [s];
  for(const m of DENY_LEGACY_MAP){
   if(m.re.test(s)){
    return Array.isArray(m.plain)?m.plain.slice():[m.plain];
   }
  }
  return [s];
 }
 function simplifyDenyRules(list){
  const out=[], seen={};
  (list||[]).forEach(raw=>{
   simplifyDenyRule(raw).forEach(p=>{
    p=String(p||'').trim();
    if(!p||seen[p])return;
    seen[p]=true; out.push(p);
   });
  });
  return out;
 }
 function denyCategoryFor(rule){
  const s=String(rule||'').trim();
  if(looksLikeDenyRegex(s))return DENY_CATEGORIES.find(c=>c.id==='custom');
  for(const c of DENY_CATEGORIES){
   if(c.match && c.match.test(s))return c;
  }
  return DENY_CATEGORIES.find(c=>c.id==='custom');
 }
 function denyDisplayLabel(rule){
  const s=String(rule||'').trim();
  if(!looksLikeDenyRegex(s))return s;
  const plain=simplifyDenyRule(s);
  if(plain.length===1 && plain[0]!==s)return plain[0];
  if(s.length>42)return s.slice(0,39)+'…';
  return s;
 }

 function el(id){return document.getElementById(id);}
 function clearTable(table){if(!table)return;while(table.firstChild)table.removeChild(table.firstChild);}
 function addRow(table, cells, head){
  if(!table)return;
  const tr=document.createElement('tr');
  cells.forEach(c=>{
   const td=document.createElement(head?'th':'td');
   if(c instanceof Node)td.append(c); else td.textContent=c==null?'':String(c);
   tr.append(td);
  });
  table.append(tr);
 }
 function setText(id, text){
  const n=el(id); if(!n)return;
  const next=text==null?'':String(text);
  if(n.textContent!==next)n.textContent=next;
 }
 function setBadge(id, text, cls){
  const n=el(id); if(!n)return;
  if(n.textContent!==text)n.textContent=text;
  if(n.className!==cls)n.className=cls;
 }
 function onSSHSecurePanel(){return (location.hash||'')==='#detail-ssh-secure';}
 function renderConnectXBanner(cfg, titleId, usageId){
  const c=cfg||{};
  if(titleId)setText(titleId, 'Client');
  const n=el(usageId);
  if(n){
   const cmd=c.usage||c.client_command||'clofix <key>';
   if(n.dataset.cmd!==cmd){
    n.dataset.cmd=cmd;
    n.replaceChildren();
    const code=document.createElement('code');
    code.textContent=cmd;
    n.append(code, document.createTextNode(' — paste the pairing key, then enter the dashboard OTP.'));
   }
  }
 }
 window.renderConnectXBanner=renderConnectXBanner;
 window.loadConnectXClientConfig=async function loadConnectXClientConfig(force){
  if(!force&&window.__cxClientCfg)return window.__cxClientCfg;
  try{
   const out=await api('GET','/api/connectx/client-config');
   window.__cxClientCfg=(out&&out.connectx)||null;
  }catch(_){ window.__cxClientCfg=window.__cxClientCfg||null; }
  return window.__cxClientCfg;
 };
 async function copyText(text, msgId, okMsg){
  try{
   await navigator.clipboard.writeText(text||'');
   if(msgId)setText(msgId, okMsg||'Copied.');
  }catch(_){
   if(msgId)setText(msgId, 'Clipboard unavailable — select and copy manually.');
  }
 }
 function showOTP(code){
  const val=el('ssh-secure-otp-value');
  const row=el('ssh-secure-otp-row');
  const copy=el('ssh-secure-otp-copy');
  if(val){
   val.hidden=false;
   val.textContent=code;
   val.style.display='block';
   val.style.fontSize='28px';
   val.style.letterSpacing='0.35em';
   val.style.fontWeight='700';
   val.style.padding='12px 16px';
  }
  if(row)row.hidden=false;
  if(copy)copy.hidden=false;
 }
 function hideOTP(){
  const val=el('ssh-secure-otp-value');
  const row=el('ssh-secure-otp-row');
  const copy=el('ssh-secure-otp-copy');
  if(val){val.hidden=true;val.textContent='';}
  if(row)row.hidden=true;
  if(copy)copy.hidden=true;
 }
 function snap(data){
  const st=data.status||{}, conn=data.connection||{};
  const keys=st.connectx_pairing||(data.connectx&&data.connectx.pairing_keys)||[];
  return JSON.stringify({
   en:!!st.enabled,
   wl:st.write_layer_status||'',
   fa:st.failed_attempts||0,
   cmd:conn.command||'',
   k:keys.map(k=>[k.id,k.status,k.key,k.expires_at]),
   p:(st.pending_challenges||[]).map(c=>[c.id,c.username,c.source_ip,c.auth_method,c.status,!!c.has_otp]),
   s:(st.administrative_sessions||st.active_sessions||[]).map(x=>[x.id,x.status,x.username,x.source_ip,x.at||x.expires_at,x.write_layer])
  });
 }

 async function loadSSHSecure(force){
  if(typeof selectedID==='undefined'||!selectedID)return;
  if(loading)return;
  loading=true;
  try{
   const data=await api('GET',`/api/instances/${selectedID}/ssh-secure`);
   const next=snap(data);
   if(!force && next===lastSnap)return;
   lastSnap=next;
   renderSSHSecure(data);
   if(onSSHSecurePanel()){
    await loadConnectXPolicy();
    await loadHistory(false);
   }
  }catch(e){
   setText('ssh-secure-status', e.message||'Unable to load Secure SSH status');
  }finally{
   loading=false;
  }
 }

 async function loadHistory(force){
  if(typeof selectedID==='undefined'||!selectedID)return;
  if(!el('ssh-secure-history'))return;
  if(historyLoading)return;
  historyLoading=true;
  try{
   const out=await api('GET',`/api/instances/${selectedID}/ssh-secure/history?page=${historyPage}&limit=${HISTORY_PAGE_SIZE}`);
   const events=out.events||[];
   const next=JSON.stringify({
    page:out.page, pages:out.pages, total:out.total,
    rows:events.map(e=>[e.id,e.at,e.action,e.result,e.actor,e.source_ip||''])
   });
   if(!force && next===lastHistorySnap)return;
   lastHistorySnap=next;
   historyPage=out.page||1;
   historyPages=out.pages||0;
   historyTotal=out.total||0;
   renderHistory(events, out.retention_days||30);
  }catch(e){
   const htable=el('ssh-secure-history');
   clearTable(htable);
   addRow(htable,['When','Action','Result','Actor','Source IP'],true);
   addRow(htable,[e.message||'Unable to load history','','','','']);
   if(el('ssh-secure-history-pager'))el('ssh-secure-history-pager').hidden=true;
  }finally{
   historyLoading=false;
  }
 }

 function renderHistory(events, retentionDays){
  const htable=el('ssh-secure-history');
  clearTable(htable);
  addRow(htable,['When','Action','Result','Actor','Source IP'],true);
  if(!events.length)addRow(htable,['No Secure SSH events in the last '+retentionDays+' days.','','','','']);
  events.forEach(e=>addRow(htable,[e.at?new Date(e.at).toLocaleString():'-',e.action,e.result,e.actor,e.source_ip||'']));

  const failedNote=(el('ssh-secure-failed')&&el('ssh-secure-failed').textContent)||'';
  const failedCount=failedNote.match(/^(\d+)/);
  setText('ssh-secure-failed',
   (failedCount?failedCount[1]:'0')+' failed attempts · last '+retentionDays+' days (older logs auto-deleted)');

  const pager=el('ssh-secure-history-pager');
  const label=el('ssh-secure-history-pager-label');
  const prev=el('ssh-secure-history-prev');
  const next=el('ssh-secure-history-next');
  if(pager){
   const show=historyTotal>0;
   pager.hidden=!show;
   if(show){
    const from=historyTotal?((historyPage-1)*HISTORY_PAGE_SIZE)+1:0;
    const to=Math.min(historyPage*HISTORY_PAGE_SIZE, historyTotal);
    if(label)label.textContent=`Showing ${from}–${to} of ${historyTotal} · Page ${historyPage} of ${Math.max(historyPages,1)} · ${HISTORY_PAGE_SIZE}/page`;
    if(prev)prev.disabled=historyPage<=1;
    if(next)next.disabled=historyPage>=historyPages||historyPages<=1;
   }
  }
 }

 function renderSSHSecure(data){
  const st=data.status||{}, conn=data.connection||{};
  const cx=(data.connectx&&data.connectx.client_config)||data.connectx||{};
  if(cx.usage||cx.client_command||cx.route){
   window.__cxClientCfg=Object.assign({}, window.__cxClientCfg||{}, cx);
   renderConnectXBanner(window.__cxClientCfg,'ssh-secure-banner-title','ssh-secure-config-cf');
   renderConnectXBanner(window.__cxClientCfg,'vps-term-banner-title','vps-term-config-cf');
  }
  const enabled=!!st.enabled;
  if(!el('ssh-secure-status'))return;
  setBadge('ssh-secure-badge', enabled?'OTP Required':'Disabled', 'badge '+(enabled?'RUNNING':'STOPPED'));
  setText('ssh-secure-status', enabled
   ?'ConnectX: copy opaque CF-… key, run clofix, then Generate OTP from a pending challenge.'
   :'Secure access is disabled.');
  setText('ssh-secure-connection', conn.command||cx.usage||cx.client_command||'clofix <key>');
  if(el('ssh-secure-toggle'))el('ssh-secure-toggle').textContent=enabled?'Disable Secure SSH':'Enable Secure SSH';
  setText('ssh-secure-write-status', 'Write layer: '+(st.write_layer_status||'locked')+' · active, Unauthorized, Expired · last 24h');
  setText('ssh-secure-failed', (st.failed_attempts||0)+' failed attempts · last 30 days (older logs auto-deleted)');

  const keys=st.connectx_pairing||(data.connectx&&data.connectx.pairing_keys)||[];
  const ktable=el('ssh-secure-pairing');
  if(ktable){
   clearTable(ktable);
   addRow(ktable,['Key','Status','Route','Created','Expires','Actions'],true);
   if(!keys.length)addRow(ktable,['No ConnectX pairing keys yet. Generate one above.','','','','','']);
   keys.forEach(k=>{
    const actions=document.createElement('div');
    actions.className='inline-fields';
    if(k.can_show){
     const show=document.createElement('button');
     show.type='button';show.className='small-btn secondary';show.textContent='Show';
     show.onclick=async()=>{
      try{
       const out=await api('GET',`/api/instances/${selectedID}/ssh-secure/pairing/${encodeURIComponent(k.id)}`);
       const full=((out.pairing&&out.pairing.key)||'').trim();
       if(!full){setText('ssh-secure-pairing-message','Key not available');return;}
       const val=el('ssh-secure-pairing-new-value');
       const row=el('ssh-secure-pairing-new-row');
       if(val)val.textContent=full;
       if(row)row.hidden=false;
       setText('ssh-secure-pairing-message','Key revealed — copy now.');
      }catch(e){setText('ssh-secure-pairing-message', e.message);}
     };
     actions.append(show);
    }
    const del=document.createElement('button');
    del.type='button';del.className='danger small-btn';del.textContent='Delete';
    del.onclick=async()=>{
     try{
      await api('DELETE',`/api/instances/${selectedID}/ssh-secure/pairing/${encodeURIComponent(k.id)}`);
      setText('ssh-secure-pairing-message','Pairing key deleted');
      lastSnap='';
      await loadSSHSecure(true);
     }catch(e){setText('ssh-secure-pairing-message', e.message);}
    };
    actions.append(del);
    addRow(ktable,[
     k.key||('CF-••••'+(k.admin_route||'')),
     k.status||'-',
     k.admin_route||'-',
     k.created_at?new Date(k.created_at).toLocaleString():'-',
     k.expires_at?new Date(k.expires_at).toLocaleString():'-',
     actions
    ]);
   });
  }

  const blocks=(data.connectx&&data.connectx.ip_blocks)||[];
  const btable=el('ssh-secure-ip-blocks');
  if(btable){
   clearTable(btable);
   addRow(btable,['IP','Status','Fails','Strike','Remaining','Last fail','Actions'],true);
   if(!blocks.length)addRow(btable,['No blocked or watched client IPs.','','','','','','']);
   blocks.forEach(b=>{
    const actions=document.createElement('div');
    actions.className='inline-fields';
    const allow=document.createElement('button');
    allow.type='button';allow.className='small-btn primary';allow.textContent='Allow';
    allow.onclick=async()=>{
     try{
      await api('POST',`/api/instances/${selectedID}/ssh-secure/ip-blocks/allow`,{ip:b.ip});
      setText('ssh-secure-ip-blocks-message','Allowed '+b.ip+' — client may retry.');
      lastSnap='';
      await loadSSHSecure(true);
     }catch(e){setText('ssh-secure-ip-blocks-message', e.message);}
    };
    actions.append(allow);
    addRow(btable,[
     b.ip||'-',
     b.status||'-',
     String(b.failures??0),
     String(b.strike??0),
     b.remaining||((b.status==='blocked')?'…':'-'),
     b.last_fail_at?new Date(b.last_fail_at).toLocaleString():'-',
     actions
    ]);
   });
  }

  const pending=st.pending_challenges||[];
  const ptable=el('ssh-secure-pending');
  clearTable(ptable);
  addRow(ptable,['Challenge','User','Source IP','Auth','Status','Actions'],true);
  if(!pending.length)addRow(ptable,['No pending SSH authentication requests.','','','','','']);
  pending.forEach(c=>{
   const actions=document.createElement('div');
   actions.className='inline-fields';
   const btn=document.createElement('button');
   btn.type='button';btn.className='small-btn';
   btn.textContent=selectedChallenge===c.id?'Selected':'Select';
   if(selectedChallenge===c.id)btn.disabled=true;
   btn.onclick=()=>{
    selectedChallenge=c.id;
    if(el('ssh-secure-otp-btn'))el('ssh-secure-otp-btn').disabled=false;
    setText('ssh-secure-otp-message','Challenge '+c.id+' selected');
   };
   const copy=document.createElement('button');
   copy.type='button';copy.className='small-btn secondary';copy.textContent='Copy ID';
   copy.onclick=()=>copyText(c.id,'ssh-secure-otp-message','Challenge ID copied.');
   actions.append(btn, copy);
   addRow(ptable,[c.id,c.username,c.source_ip,c.auth_method,c.status,actions]);
  });
  if(pending.length && !pending.some(c=>c.id===selectedChallenge))selectedChallenge=pending[0].id;
  if(el('ssh-secure-otp-btn'))el('ssh-secure-otp-btn').disabled=!pending.length;

  const sessions=st.administrative_sessions||st.active_sessions||[];
  const stable=el('ssh-secure-sessions');
  clearTable(stable);
  addRow(stable,['ID','Status','User','Source IP','Expires','Write layer','Actions'],true);
  if(!sessions.length)addRow(stable,['No administrative SSH sessions yet.','','','','','','']);
  sessions.forEach(s=>{
   let status=s.status||'-';
   if(status==='expired'||status==='idle_ended')status='Expired';
   if(status==='denied')status='Unauthorized';
   const isActive=status==='active'&&(s.kind==='session'||!s.kind);
   let action='-';
   if(isActive){
    const rev=document.createElement('button');
    rev.type='button';rev.className='danger small-btn';rev.textContent='Kill session';
    rev.onclick=async()=>{
     try{
      const out=await api('POST',`/api/instances/${selectedID}/ssh-secure/sessions/${s.id}/revoke`,{});
      setText('ssh-secure-otp-message', out&&out.relay_killed?'Session killed — live tunnel closed.':'Session revoked.');
      lastSnap='';await loadSSHSecure(true);
     }catch(e){setText('ssh-secure-otp-message', e.message);}
    };
    action=rev;
   }
   const exp=s.expires_at;
   addRow(stable,[
    s.id,
    status,
    s.username||'-',
    s.source_ip||'-',
    exp?new Date(exp).toLocaleString():'-',
    s.write_layer||(status==='Unauthorized'||status==='Expired'?'locked':'-'),
    action
   ]);
  });
 }

 function ensureDenyEditable(){
  if(!Array.isArray(denyRules))denyRules=[];
  const profileEl=el('zt-deny-profile');
  // Editing the table implies a managed list.
  if(profileEl && profileEl.value==='strict'){
   profileEl.value='custom';
  }
 }

 function renderDenyList(){
  const root=el('ssh-secure-deny-smart');
  if(!root)return;
  while(root.firstChild)root.removeChild(root.firstChild);
  const profile=((el('zt-deny-profile')||{}).value||'custom');
  const total=(denyRules||[]).length;
  setBadge('ssh-secure-deny-count', String(total), 'badge '+(profile==='off'?'STOPPED':total?'RUNNING':'STOPPED'));
  if(profile==='off'){
   const empty=document.createElement('div');
   empty.className='cx-deny-empty';
   empty.textContent='Command policy is Off. Switch to Managed deny list to edit rules.';
   root.append(empty);
   return;
  }
  if(!total){
   const empty=document.createElement('div');
   empty.className='cx-deny-empty';
   empty.textContent='No blocked commands yet. Add one below, or Reset defaults.';
   root.append(empty);
   return;
  }
  const q=String(denyFilter||'').trim().toLowerCase();
  const grouped=new Map();
  DENY_CATEGORIES.forEach(c=>grouped.set(c.id,{cat:c, items:[]}));
  (denyRules||[]).forEach((pat, idx)=>{
   const label=denyDisplayLabel(pat);
   if(q && !label.toLowerCase().includes(q) && !String(pat).toLowerCase().includes(q))return;
   const cat=denyCategoryFor(label);
   grouped.get(cat.id).items.push({pat, label, idx, regex:looksLikeDenyRegex(pat)});
  });
  let shown=0;
  DENY_CATEGORIES.forEach(c=>{
   const bucket=grouped.get(c.id);
   if(!bucket || !bucket.items.length)return;
   shown+=bucket.items.length;
   const group=document.createElement('div');
   group.className='cx-deny-group';
   group.dataset.tone=c.tone||'info';
   const head=document.createElement('div');
   head.className='cx-deny-group-head';
   const title=document.createElement('strong');
   title.textContent=c.label;
   const count=document.createElement('span');
   count.textContent=bucket.items.length+' rule'+(bucket.items.length===1?'':'s');
   head.append(title, count);
   const chips=document.createElement('div');
   chips.className='cx-deny-chips';
   bucket.items.forEach(item=>{
    const chip=document.createElement('div');
    chip.className='cx-deny-chip';
    if(item.regex)chip.dataset.kind='regex';
    if(denyEditIndex===item.idx)chip.dataset.editing='1';
    chip.title=item.pat;
    const code=document.createElement('code');
    code.textContent=item.label;
    const edit=document.createElement('button');
    edit.type='button';edit.className='cx-deny-edit';edit.textContent='Edit';
    edit.setAttribute('aria-label','Edit '+item.label);
    edit.onclick=()=>{
     ensureDenyEditable();
     denyEditIndex=item.idx;
     const input=el('ssh-secure-deny-input');
     if(input){input.value=item.pat;input.focus();input.select();}
     const addBtn=el('ssh-secure-deny-add');
     if(addBtn)addBtn.textContent='Update';
     renderDenyList();
     setText('ssh-secure-deny-message','Editing '+item.label+' — change text, then Update, then Save.');
    };
    const del=document.createElement('button');
    del.type='button';del.textContent='×';
    del.setAttribute('aria-label','Remove '+item.label);
    del.onclick=()=>{
     ensureDenyEditable();
     denyRules=denyRules.filter((_,i)=>i!==item.idx);
     if(denyEditIndex===item.idx){
      denyEditIndex=-1;
      const addBtn=el('ssh-secure-deny-add'); if(addBtn)addBtn.textContent='Add';
      const input=el('ssh-secure-deny-input'); if(input)input.value='';
     }else if(denyEditIndex>item.idx)denyEditIndex-=1;
     renderDenyList();
     setText('ssh-secure-deny-message','Removed '+item.label+' — click Save deny list.');
    };
    chip.append(code, edit, del);
    chips.append(chip);
   });
   group.append(head, chips);
   root.append(group);
  });
  if(!shown){
   const empty=document.createElement('div');
   empty.className='cx-deny-empty';
   empty.textContent=q?'No rules match this filter.':'No blocked commands yet.';
   root.append(empty);
  }
 }

 function upsertDenyFromInput(){
  const profile=((el('zt-deny-profile')||{}).value||'custom');
  if(profile==='off'){
   setText('ssh-secure-deny-message','Turn Command policy to Managed deny list first');
   return;
  }
  ensureDenyEditable();
  const input=el('ssh-secure-deny-input');
  const raw=((input&&input.value)||'').trim();
  if(!raw){setText('ssh-secure-deny-message','Enter a pattern first');return;}
  if(!Array.isArray(denyRules))denyRules=[];
  const plain=simplifyDenyRules([raw]);
  const value=plain[0]||raw;
  if(denyEditIndex>=0 && denyEditIndex<denyRules.length){
   denyRules[denyEditIndex]=value;
   if(plain.length>1)plain.slice(1).forEach(p=>{if(!denyRules.includes(p))denyRules.push(p);});
   setText('ssh-secure-deny-message','Updated '+denyDisplayLabel(value)+' — click Save deny list.');
  }else{
   let added=0;
   plain.forEach(p=>{
    if(denyRules.includes(p))return;
    denyRules.push(p); added++;
   });
   if(!added){setText('ssh-secure-deny-message','Already in deny list');return;}
   setText('ssh-secure-deny-message','Added '+added+' command'+(added===1?'':'s')+' — click Save deny list.');
  }
  denyEditIndex=-1;
  if(input)input.value='';
  const addBtn=el('ssh-secure-deny-add');
  if(addBtn)addBtn.textContent='Add';
  renderDenyList();
 }

 function resetDenyDefaults(){
  denyRules=(denyDefaults&&denyDefaults.length)?denyDefaults.slice():[];
  denyEditIndex=-1;
  const profileEl=el('zt-deny-profile');
  if(profileEl)profileEl.value='custom';
  const addBtn=el('ssh-secure-deny-add');
  if(addBtn)addBtn.textContent='Add';
  const input=el('ssh-secure-deny-input');
  if(input)input.value='';
  renderDenyList();
  setText('ssh-secure-deny-message','Loaded suggested defaults into the list — click Save deny list to apply. Only this list is enforced.');
 }

 function applyRootLoginUI(enabled){
  const on=!!enabled;
  const sel=el('zt-root-login');
  if(sel)sel.value=on?'1':'0';
  setBadge('ssh-secure-root-login-badge', on?'Root On':'Root Off', 'badge '+(on?'RUNNING':'FAILED'));
 }
 function ztLines(id){return String(((el(id)||{}).value)||'').split(/\n/).map(s=>String(s||'').trim()).filter(Boolean);}
 function ztSetLines(id, arr){const n=el(id); if(n)n.value=(arr||[]).join('\n');}
 function ztVal(id, fallback){const n=el(id); return n?n.value:(fallback==null?'':String(fallback));}
 function ztSet(id, v){const n=el(id); if(n)n.value=String(v);}
 function ztOn(id){return ztVal(id,'0')==='1';}
 function ztSetOn(id, on){ztSet(id, on?'1':'0');}

 function switchConnectXTab(name){
  const tab=String(name||'keys');
  document.querySelectorAll('#ssh-secure-tabs .cx-tab').forEach(btn=>{
   const on=btn.getAttribute('data-cx-tab')===tab;
   btn.setAttribute('aria-selected', on?'true':'false');
  });
  document.querySelectorAll('#detail-ssh-secure [data-cx-panel]').forEach(panel=>{
   panel.hidden=panel.getAttribute('data-cx-panel')!==tab;
  });
 }

 function switchZeroTrustTab(name){
  const tab=String(name||'session');
  document.querySelectorAll('#ssh-secure-zt-tabs .cx-subtab').forEach(btn=>{
   const on=btn.getAttribute('data-cx-zt')===tab;
   btn.setAttribute('aria-selected', on?'true':'false');
  });
  document.querySelectorAll('#detail-ssh-secure [data-cx-zt-panel]').forEach(panel=>{
   panel.hidden=panel.getAttribute('data-cx-zt-panel')!==tab;
  });
 }

 function collectZeroTrustFromUI(){
  let profile=ztVal('zt-deny-profile','custom');
  const rules=Array.isArray(denyRules)?denyRules.map(x=>String(x||'').trim()).filter(Boolean):[];
  if(profile==='strict'){profile='custom'; ztSet('zt-deny-profile','custom');}
  return {
   session:{
    idle_minutes:Number(ztVal('zt-idle-minutes',15)),
    max_sessions:Number(ztVal('zt-max-sessions',3)),
    max_duration_minutes:Number(ztVal('zt-max-duration',60)),
    auto_expiry:ztOn('zt-auto-expiry'),
    reauth_minutes:Number(ztVal('zt-reauth',0)),
    single_device:ztOn('zt-single-device'),
    session_resume:ztOn('zt-session-resume'),
    force_disconnect:true
   },
   access:{
    root_login:ztOn('zt-root-login'),
    bind_source_ip:ztOn('zt-bind-ip'),
    allowed_cidrs:ztLines('zt-allowed-cidrs'),
    guest_users:ztLines('zt-guest-users'),
    jit_minutes:Number(ztVal('zt-jit',30)),
    otp_mode:ztVal('zt-otp-mode','always'),
    admin_approval:ztVal('zt-admin-approval','always'),
    schedule:ztVal('zt-schedule',''),
    geo_mode:ztVal('zt-geo-mode','off'),
    geo_countries:ztLines('zt-geo-countries'),
    new_device_reauth:ztOn('zt-new-device')
   },
   commands:{
    profile:profile==='off'?'off':'custom',
    deny_extra:profile==='off'?[]:rules,
    builtins_enabled:false,
    strict_mode:false,
    shell_access:ztOn('zt-shell-access'),
    privilege_escalation:true,
    package_install:true,
    service_mgmt:true,
    firewall_mod:true,
    user_mgmt:true,
    system_reboot:true
   },
   network:{
    allowed_sources:ztLines('zt-net-sources'),
    rate_limit_per_min:Number(ztVal('zt-rate-limit',30)),
    connect_timeout_sec:Number(ztVal('zt-connect-timeout',60)),
    concurrent_limit:Number(ztVal('zt-net-concurrent',3)),
    relay_only:true,
    direct_guest_ssh:ztVal('zt-direct-ssh','disabled'),
    suspicious_action:ztVal('zt-suspicious','block'),
    network_isolation:true
   },
   auth:{
    otp_expiry_minutes:Number(ztVal('zt-otp-expiry',5)),
    otp_attempts:Number(ztVal('zt-otp-attempts',5)),
    otp_reuse_never:true,
    pairing_expiry_minutes:Number(ztVal('zt-pair-expiry',5)),
    pairing_one_time:true,
    fail_lockout_attempts:Number(ztVal('zt-fail-attempts',5)),
    lockout_minutes:Number(ztVal('zt-lockout-mins',15)),
    credential_reverify:ztOn('zt-cred-reverify'),
    device_verification:ztVal('zt-device-verify','optional')
   },
   files:{
    upload_allow:ztOn('zt-upload'),
    download_allow:ztOn('zt-download'),
    max_file_mb:Number(ztVal('zt-max-file-mb',50)),
    restricted_paths:ztLines('zt-restricted-paths'),
    sensitive_mode:ztVal('zt-sensitive','block'),
    executable_upload:ztOn('zt-exec-upload'),
    overwrite_allow:ztOn('zt-overwrite'),
    audit_ops:ztOn('zt-file-audit')
   },
   audit:{
    login_audit:true,
    session_audit:true,
    approval_history:ztOn('zt-aud-approval'),
    command_audit:ztOn('zt-aud-cmd'),
    file_audit:ztOn('zt-aud-file'),
    policy_history:ztOn('zt-aud-policy'),
    admin_activity:ztOn('zt-aud-admin'),
    tamper_evident:true,
    retention_days:Number(ztVal('zt-aud-retention',30))
   }
  };
 }

 function applyZeroTrustToUI(zt, denyDefaultsIn){
  zt=zt||{};
  const s=zt.session||{}, a=zt.access||{}, c=zt.commands||{}, n=zt.network||{}, au=zt.auth||{}, f=zt.files||{}, ad=zt.audit||{};
  ztSet('zt-idle-minutes', s.idle_minutes||15);
  ztSet('zt-max-sessions', s.max_sessions||3);
  ztSet('zt-max-duration', s.max_duration_minutes||60);
  ztSetOn('zt-auto-expiry', s.auto_expiry!==false);
  ztSet('zt-reauth', s.reauth_minutes||0);
  ztSetOn('zt-single-device', !!s.single_device);
  ztSetOn('zt-session-resume', !!s.session_resume);
  applyRootLoginUI(a.root_login!==false);
  ztSetOn('zt-bind-ip', !!a.bind_source_ip);
  ztSetLines('zt-allowed-cidrs', a.allowed_cidrs||[]);
  ztSetLines('zt-guest-users', a.guest_users||[]);
  ztSet('zt-jit', a.jit_minutes||30);
  ztSet('zt-otp-mode', a.otp_mode||'always');
  ztSet('zt-admin-approval', a.admin_approval||'always');
  ztSet('zt-schedule', a.schedule||'');
  ztSet('zt-geo-mode', a.geo_mode||'off');
  ztSetLines('zt-geo-countries', a.geo_countries||[]);
  ztSetOn('zt-new-device', !!a.new_device_reauth);
  let profile=c.profile||'custom';
  if(profile==='strict')profile='custom';
  denyDefaults=Array.isArray(denyDefaultsIn)?denyDefaultsIn.slice():denyDefaults;
  const extras=Array.isArray(c.deny_extra)?c.deny_extra.slice():[];
  let simplifiedNote='';
  // Only the saved custom list — never auto-inject suggested defaults.
  if(extras.length){
   const hadRegex=extras.some(looksLikeDenyRegex);
   denyRules=simplifyDenyRules(extras);
   if(hadRegex){profile='custom'; simplifiedNote='Legacy regex converted to plain commands — Save Zero Trust to keep.';}
  }else denyRules=[];
  if(profile!=='off')profile='custom';
  ztSet('zt-deny-profile', profile);
  ztSetOn('zt-builtins', false);
  ztSetOn('zt-strict', false);
  ztSetOn('zt-shell-access', c.shell_access!==false);
  ztSetOn('zt-priv-esc', true);
  ztSetOn('zt-pkg', true);
  ztSetOn('zt-svc', true);
  ztSetOn('zt-fw', true);
  ztSetOn('zt-usermgmt', true);
  ztSetOn('zt-reboot', true);
  ztSetLines('zt-net-sources', n.allowed_sources||[]);
  ztSet('zt-rate-limit', n.rate_limit_per_min||30);
  ztSet('zt-connect-timeout', n.connect_timeout_sec||60);
  ztSet('zt-net-concurrent', n.concurrent_limit||3);
  ztSet('zt-direct-ssh', n.direct_guest_ssh||'disabled');
  ztSet('zt-suspicious', n.suspicious_action||'block');
  ztSet('zt-otp-expiry', au.otp_expiry_minutes||5);
  ztSet('zt-otp-attempts', au.otp_attempts||5);
  ztSet('zt-pair-expiry', au.pairing_expiry_minutes||5);
  ztSet('zt-fail-attempts', au.fail_lockout_attempts||5);
  ztSet('zt-lockout-mins', au.lockout_minutes||15);
  ztSetOn('zt-cred-reverify', au.credential_reverify!==false);
  ztSet('zt-device-verify', au.device_verification||'optional');
  ztSetOn('zt-upload', !!f.upload_allow);
  ztSetOn('zt-download', !!f.download_allow);
  ztSet('zt-max-file-mb', f.max_file_mb||50);
  ztSetLines('zt-restricted-paths', f.restricted_paths||[]);
  ztSet('zt-sensitive', f.sensitive_mode||'block');
  ztSetOn('zt-exec-upload', !!f.executable_upload);
  ztSetOn('zt-overwrite', !!f.overwrite_allow);
  ztSetOn('zt-file-audit', f.audit_ops!==false);
  ztSetOn('zt-aud-approval', ad.approval_history!==false);
  ztSetOn('zt-aud-cmd', !!ad.command_audit);
  ztSetOn('zt-aud-file', ad.file_audit!==false);
  ztSetOn('zt-aud-policy', ad.policy_history!==false);
  ztSetOn('zt-aud-admin', ad.admin_activity!==false);
  ztSet('zt-aud-retention', ad.retention_days||30);
  denyEditIndex=-1;
  renderDenyList();
  if(simplifiedNote)setText('ssh-secure-deny-message',simplifiedNote);
 }

 async function loadConnectXPolicy(){
  if(!selectedID)return;
  try{
   const out=await api('GET',`/api/instances/${selectedID}/connectx/policy`);
   applyZeroTrustToUI(out&&out.zt, out&&out.deny_defaults);
  }catch(_){}
 }

 async function saveConnectXPolicy(){
  const zt=collectZeroTrustFromUI();
  const out=await api('PUT',`/api/instances/${selectedID}/connectx/policy`,{zt});
  applyZeroTrustToUI(out&&out.zt, out&&out.deny_defaults);
  const rules=((out&&out.zt&&out.zt.commands&&out.zt.commands.deny_extra)||[]).length;
  setText('ssh-secure-policy-message','Zero Trust saved · idle '+(((out.zt||{}).session||{}).idle_minutes||zt.session.idle_minutes)+'m · '+rules+' deny rules');
  setText('ssh-secure-deny-message','Deny list saved ('+rules+' rule'+(rules===1?'':'s')+').');
 }

 function startCountdown(seconds){
  otpExpires=Date.now()+seconds*1000;
  if(otpTimer)clearInterval(otpTimer);
  const label=el('ssh-secure-otp-countdown');
  if(label)label.hidden=false;
  otpTimer=setInterval(()=>{
   const left=Math.max(0,Math.ceil((otpExpires-Date.now())/1000));
   if(label)label.textContent='OTP expires in '+left+'s';
   if(left<=0){
    clearInterval(otpTimer);otpTimer=null;
    hideOTP();
    if(label)label.textContent='OTP expired';
    lastSnap='';
    loadSSHSecure(true).catch(()=>{});
   }
  },250);
 }

 async function generateOTP(challengeId){
  if(!challengeId || challengeId==='-')throw new Error('No pending challenge');
  const out=await api('POST',`/api/instances/${selectedID}/ssh-secure/otp`,{challenge_id:challengeId});
  const code=String(out&&out.otp||'').trim();
  if(!code)throw new Error('OTP missing from server response');
  showOTP(code);
  setText('ssh-secure-otp-message', 'OTP ready — copy into the clofix client (shown once).');
  startCountdown(out.expires_in_seconds||300);
  lastSnap='';
  lastHistorySnap='';
  try{
   const data=await api('GET',`/api/instances/${selectedID}/ssh-secure`);
   lastSnap=snap(data);
   renderSSHSecure(data);
   showOTP(code);
   setText('ssh-secure-otp-message', 'OTP ready — copy into the clofix client (shown once).');
  }catch(_){}
  return out;
 }

 async function issuePairing(){
  const out=await api('POST',`/api/instances/${selectedID}/ssh-secure/pairing`,{});
  const key=((out.pairing&&out.pairing.key)||'').trim();
  if(!key)throw new Error('pairing key missing');
  const val=el('ssh-secure-pairing-new-value');
  const row=el('ssh-secure-pairing-new-row');
  if(val)val.textContent=key;
  if(row)row.hidden=false;
  setText('ssh-secure-pairing-message','Copy key and run: clofix <key>  then Generate OTP here.');
  lastSnap='';
  await loadSSHSecure(true);
  if(val)val.textContent=key;
  if(row)row.hidden=false;
  return out;
 }

 function bind(){
  if(bound)return; bound=true;
  if(el('ssh-secure-toggle'))el('ssh-secure-toggle').onclick=async()=>{
   const currentlyOn=el('ssh-secure-badge')&&el('ssh-secure-badge').textContent==='OTP Required';
   try{
    await api('POST',`/api/instances/${selectedID}/ssh-secure`,{enabled:!currentlyOn});
    setText('ssh-secure-toggle-message','Update queued');
    lastSnap='';
    setTimeout(()=>loadSSHSecure(true),800);
   }catch(e){setText('ssh-secure-toggle-message', e.message);}
  };
  if(el('ssh-secure-otp-btn'))el('ssh-secure-otp-btn').onclick=async()=>{
   try{await generateOTP(selectedChallenge);}
   catch(e){setText('ssh-secure-otp-message', e.message);}
  };
  if(el('ssh-secure-pairing-issue'))el('ssh-secure-pairing-issue').onclick=async()=>{
   try{await issuePairing();}
   catch(e){setText('ssh-secure-pairing-message', e.message);}
  };
  if(el('ssh-secure-pairing-new-copy'))el('ssh-secure-pairing-new-copy').onclick=async()=>{
   const key=(el('ssh-secure-pairing-new-value')&&el('ssh-secure-pairing-new-value').textContent)||'';
   if(!key){setText('ssh-secure-pairing-message','Generate a pairing key first');return;}
   await copyText(key,'ssh-secure-pairing-message','Pairing key copied.');
  };
  if(el('ssh-secure-otp-copy'))el('ssh-secure-otp-copy').onclick=async()=>{
   const code=(el('ssh-secure-otp-value')&&el('ssh-secure-otp-value').textContent)||'';
   if(!code){setText('ssh-secure-otp-message','Generate OTP first');return;}
   await copyText(code,'ssh-secure-otp-message','OTP copied.');
  };
  if(el('ssh-secure-connection-copy'))el('ssh-secure-connection-copy').onclick=async()=>{
   const cmd=(el('ssh-secure-connection')&&el('ssh-secure-connection').textContent)||'';
   if(!cmd||cmd==='SSH port unavailable')return;
   await copyText(cmd,'ssh-secure-toggle-message','SSH command copied.');
  };
  if(el('ssh-secure-history-prev'))el('ssh-secure-history-prev').onclick=async()=>{
   if(historyPage<=1)return;
   historyPage-=1; lastHistorySnap=''; await loadHistory(true);
  };
  if(el('ssh-secure-history-next'))el('ssh-secure-history-next').onclick=async()=>{
   if(historyPage>=historyPages)return;
   historyPage+=1; lastHistorySnap=''; await loadHistory(true);
  };
  if(el('ssh-secure-policy-save'))el('ssh-secure-policy-save').onclick=async()=>{
   try{await saveConnectXPolicy();}
   catch(e){setText('ssh-secure-policy-message', e.message||'Save failed');}
  };
  if(el('ssh-secure-deny-save'))el('ssh-secure-deny-save').onclick=async()=>{
   try{await saveConnectXPolicy();}
   catch(e){setText('ssh-secure-deny-message', e.message||'Save failed');}
  };
  document.querySelectorAll('#ssh-secure-tabs .cx-tab').forEach(btn=>{
   btn.addEventListener('click',()=>switchConnectXTab(btn.getAttribute('data-cx-tab')));
  });
  document.querySelectorAll('#ssh-secure-zt-tabs .cx-subtab').forEach(btn=>{
   btn.addEventListener('click',()=>switchZeroTrustTab(btn.getAttribute('data-cx-zt')));
  });
  switchConnectXTab('keys');
  switchZeroTrustTab('session');
  if(el('ssh-secure-deny-add'))el('ssh-secure-deny-add').onclick=()=>upsertDenyFromInput();
  if(el('ssh-secure-deny-reset'))el('ssh-secure-deny-reset').onclick=()=>resetDenyDefaults();
  if(el('ssh-secure-deny-input'))el('ssh-secure-deny-input').addEventListener('keydown',(ev)=>{
   if(ev.key==='Enter'){ev.preventDefault();upsertDenyFromInput();}
  });
  if(el('ssh-secure-deny-filter'))el('ssh-secure-deny-filter').addEventListener('input',(ev)=>{
   denyFilter=((ev&&ev.target&&ev.target.value)||'').trim();
   renderDenyList();
  });
  if(el('zt-deny-profile'))el('zt-deny-profile').addEventListener('change',()=>{
   const profile=((el('zt-deny-profile')||{}).value||'custom');
   if(profile==='off'){/* keep list for editing; enforcement off until Save */}
   renderDenyList();
  });
 }

 document.addEventListener('DOMContentLoaded',()=>{
  bind();
  const kick=()=>{
   if(typeof selectedID==='undefined'||!selectedID||!onSSHSecurePanel())return;
   loadSSHSecure(false);
  };
  kick();
  addEventListener('hashchange',()=>{ lastSnap=''; lastHistorySnap=''; historyPage=1; kick(); });
  setInterval(()=>{ if(onSSHSecurePanel())loadSSHSecure(false); },4000);
 });

 window.loadSSHSecure=()=>loadSSHSecure(true);
})();
