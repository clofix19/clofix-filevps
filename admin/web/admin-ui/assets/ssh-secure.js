(()=>{
 const HISTORY_PAGE_SIZE=20;
 let selectedChallenge='', otpTimer=null, otpExpires=0, lastSnap='', loading=false, bound=false;
 let historyPage=1, historyPages=0, historyTotal=0, historyLoading=false, lastHistorySnap='';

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
  return JSON.stringify({
   en:!!st.enabled,
   wl:st.write_layer_status||'',
   fa:st.failed_attempts||0,
   cmd:conn.command||'',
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
   if(onSSHSecurePanel())await loadHistory(false);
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
  const enabled=!!st.enabled;
  if(!el('ssh-secure-status'))return;
  setBadge('ssh-secure-badge', enabled?'OTP Required':'Disabled', 'badge '+(enabled?'RUNNING':'STOPPED'));
  setText('ssh-secure-status', enabled
   ?'SSH protection: host gateway + dashboard OTP. Select a pending challenge and Generate SSH OTP.'
   :'Secure SSH Access is disabled.');
  setText('ssh-secure-connection', conn.command||'SSH port unavailable');
  if(el('ssh-secure-toggle'))el('ssh-secure-toggle').textContent=enabled?'Disable Secure SSH':'Enable Secure SSH';
  setText('ssh-secure-write-status', 'Write layer: '+(st.write_layer_status||'locked')+' · active, Unauthorized, Expired · last 24h');
  setText('ssh-secure-failed', (st.failed_attempts||0)+' failed attempts · last 30 days (older logs auto-deleted)');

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
  addRow(stable,['ID','Status','User','Source IP','When','Write layer','Actions'],true);
  if(!sessions.length)addRow(stable,['No administrative SSH sessions yet.','','','','','','']);
  sessions.forEach(s=>{
   let status=s.status||'-';
   if(status==='expired'||status==='idle_ended')status='Expired';
   if(status==='denied')status='Unauthorized';
   const isActive=status==='active'&&(s.kind==='session'||!s.kind);
   let action='-';
   if(isActive){
    const rev=document.createElement('button');
    rev.type='button';rev.className='danger small-btn';rev.textContent='Revoke';
    rev.onclick=async()=>{
     try{await api('POST',`/api/instances/${selectedID}/ssh-secure/sessions/${s.id}/revoke`,{});lastSnap='';await loadSSHSecure(true);}
     catch(e){setText('ssh-secure-otp-message', e.message);}
    };
    action=rev;
   }
   const when=s.at||s.created_at||s.expires_at;
   addRow(stable,[
    s.id,
    status,
    s.username||'-',
    s.source_ip||'-',
    when?new Date(when).toLocaleString():'-',
    s.write_layer||(status==='Unauthorized'||status==='Expired'?'locked':'-'),
    action
   ]);
  });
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
  setText('ssh-secure-otp-message', 'OTP ready — copy and enter in the SSH client (shown once).');
  startCountdown(out.expires_in_seconds||120);
  lastSnap='';
  lastHistorySnap='';
  try{
   const data=await api('GET',`/api/instances/${selectedID}/ssh-secure`);
   lastSnap=snap(data);
   renderSSHSecure(data);
   showOTP(code);
   setText('ssh-secure-otp-message', 'OTP ready — copy and enter in the SSH client (shown once).');
  }catch(_){}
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
