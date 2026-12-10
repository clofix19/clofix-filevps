(()=>{
 if(page!=='dns')return;
 let zone=null,editing=null,certTargets={alb:[],apps:[],docker:[]},certs=null;

 function targets(){return zone&&zone.targets||[];}
 function selectedTarget(){
  const resource=$('dns-record-resource').value,id=$('dns-record-target').value;
  return targets().find(item=>item.resource===resource&&item.id===id)||null;
 }
 function recordPort(){
  const map=$('dns-record-port-map'),custom=$('dns-record-port');
  return Number((map.hidden?custom:map).value)||0;
 }
 function fillPorts(selected){
  const resource=$('dns-record-resource').value,map=$('dns-record-port-map'),custom=$('dns-record-port'),label=$('dns-record-port-label');
  const keep=selected!=null?Number(selected):recordPort();
  if(resource==='manual'){
   map.hidden=true;custom.hidden=false;if(label)label.htmlFor='dns-record-port';
   custom.value=String(keep||0);
   return;
  }
  custom.hidden=true;map.hidden=false;if(label)label.htmlFor='dns-record-port-map';
  const item=selectedTarget(),ports=item?.ports||[];
  map.replaceChildren();
  map.add(new Option('No SRV port','0'));
  ports.forEach(p=>map.add(new Option(p.label||String(p.port),String(p.port))));
  if(keep&&![...map.options].some(o=>o.value===String(keep)))map.add(new Option('Current · '+keep,String(keep)));
  if(keep&&[...map.options].some(o=>o.value===String(keep)))map.value=String(keep);
  else if(item?.port)map.value=String(item.port);
  else map.value='0';
 }
 function fillTargets(){
  const resource=$('dns-record-resource').value,sel=$('dns-record-target'),keep=sel.value;
  sel.replaceChildren();
  const items=targets().filter(item=>item.resource===resource);
  if(resource==='manual'){
   sel.add(new Option('Enter address below',''));
   sel.disabled=true;
   $('dns-record-value').required=true;
   fillPorts();
   return;
  }
  sel.disabled=false;
  $('dns-record-value').required=false;
  if(!items.length){sel.add(new Option('No '+resource+' targets found',''));fillPorts(0);return;}
  items.forEach(item=>sel.add(new Option(`${item.label} · ${item.port?item.name+':'+item.port:item.name}`,item.id)));
  if([...sel.options].some(o=>o.value===keep))sel.value=keep;
  applyTarget();
 }
 function applyTarget(){
  const item=selectedTarget();
  if(!item){fillPorts(0);return;}
  $('dns-record-type').value=item.type||'CNAME';
  $('dns-record-value').value=item.value||'';
  syncRecordType();
  if(!$('dns-record-name').value.trim()&&item.label){
   $('dns-record-name').placeholder=item.label.replace(/[^A-Za-z0-9-]+/g,'-').replace(/^-|-$/g,'').toLowerCase();
  }
  fillPorts(editing&&editing.resource===item.resource&&editing.resource_id===item.id?editing.port:item.port);
 }
 const typeHints={A:['192.0.2.10','IPv4 address'],AAAA:['2001:db8::10','IPv6 address'],CNAME:['app.example.com','Hostname this name points to'],TXT:['v=spf1 include:_spf.example.com ~all','Text, up to 255 characters'],MX:['10 mail.example.com','Priority, then mail server hostname'],SRV:['10 5 443 app.example.com','Priority, weight, port, target hostname'],CAA:['0 issue "letsencrypt.org"','Flags, tag (issue, issuewild or iodef), quoted value'],NS:['ns1.example.com','Nameserver hostname (delegates this name)'],PTR:['host.example.com','Hostname for reverse lookup']};
 const valueOnlyTypes=['MX','SRV','CAA','NS','PTR'];
 function syncRecordType(){
  const t=$('dns-record-type')?.value,h=typeHints[t]||['',''];
  if(!t)return;
  $('dns-record-value').placeholder=h[0];
  if($('dns-record-value-hint'))$('dns-record-value-hint').textContent=h[1];
  const valueOnly=valueOnlyTypes.includes(t);
  if(valueOnly&&$('dns-record-resource').value!=='manual'){$('dns-record-resource').value='manual';fillTargets();$('dns-record-type').value=t;}
  if(valueOnly){$('dns-record-port').value='0';}
  $('dns-record-port').disabled=valueOnly;
  if($('dns-record-port-map'))$('dns-record-port-map').disabled=valueOnly;
  const fo=['A','AAAA','CNAME'].includes(t);
  if($('dns-record-failover-block')){$('dns-record-failover-block').hidden=!fo;if(!fo&&$('dns-record-failover-on')?.checked){$('dns-record-failover-on').checked=false;syncFailoverFields();}}
 }
 function recordZones(){
  const main=zone?.zone?.domain||'clofix.internal';
  return [{name:main,verified:true,main:true},...(zone?.domains||[])];
 }
 function zoneOf(name){
  return recordZones().filter(z=>name===z.name||name.endsWith('.'+z.name)).sort((a,b)=>b.name.length-a.name.length)[0]||recordZones()[0];
 }
 function fillZones(selected){
  const sel=$('dns-record-zone');if(!sel)return;
  sel.replaceChildren();
  recordZones().forEach(z=>sel.add(new Option(z.name+(z.main?' · CloFix zone':z.verified?'':' · pending verification'),z.name)));
  sel.value=selected&&[...sel.options].some(o=>o.value===selected)?selected:sel.options[0]?.value||'';
  updateFqdn();
 }
 function updateFqdn(){
  const out=$('dns-record-fqdn');if(!out)return;
  const z=$('dns-record-zone')?.value||'',n=($('dns-record-name')?.value||'').trim().toLowerCase().replace(/\.$/,'');
  out.textContent=!n?'':n==='@'||n===z?z:n.endsWith('.'+z)?n:n+'.'+z;
 }
 function renderDomains(){
  const table=$('dns-domain-table');if(!table)return;
  const canMirror=!!zone?.can_mirror;
  if($('dns-domain-mirror-field'))$('dns-domain-mirror-field').hidden=!canMirror;
  if($('dns-domain-mirror-hint'))$('dns-domain-mirror-hint').textContent='www.'+(zone?.zone?.domain||'clofix.internal')+' also answers as www.your-domain';
  table.replaceChildren();
  row(table,['Domain','Status','Nameservers · set at your registrar','All CloFix names','Actions'],true);
  const items=zone?.domains||[],msg=$('dns-domain-message');
  const main=zone?.zone?.domain||'clofix.internal';
  const mainSt=document.createElement('span');mainSt.className='badge RUNNING';mainSt.textContent='Active · CloFix zone';
  const mainActions=document.createElement('div');mainActions.className='row-actions';
  const settings=document.createElement('a');settings.className='secondary small-btn';settings.href='#dns-zone';settings.textContent='Zone settings';
  const mainAdd=document.createElement('button');mainAdd.type='button';mainAdd.className='small-btn';mainAdd.textContent='Add record';
  mainAdd.onclick=()=>{openRecordCreate();fillZones(main);};
  mainActions.append(settings,mainAdd);
  row(table,[main,mainSt,'-','Built in',mainActions]);
  items.forEach(d=>{
   const st=document.createElement('span');st.className='badge '+(d.verified?'RUNNING':'STARTING');st.textContent=d.verified?(d.delegated?'Active · nameservers OK':'Active'):'Pending';
   if(d.check_error)st.title=d.check_error;
   const txt=document.createElement('div');
   (d.nameservers||[]).forEach(n=>{const c=document.createElement('code');c.textContent=n;txt.append(c,document.createElement('br'));});
   if(!d.verified){const t=document.createElement('small');t.className='muted';t.textContent='or TXT '+d.verify_name+' = "'+d.verify_value+'"';txt.append(t);}
   if(d.check_error&&!d.delegated){const e=document.createElement('small');e.className='muted';e.textContent=(d.verified?'':' · ')+d.check_error;if(d.verified)txt.append(e);else txt.append(document.createElement('br'),e);}
   const mirror=document.createElement('input');mirror.type='checkbox';mirror.checked=!!d.mirror;mirror.disabled=!canMirror;
   mirror.setAttribute('aria-label','Add all CloFix names under '+d.name);
   mirror.onchange=async()=>{mirror.disabled=true;try{await api('PUT','/api/dns/domains/'+encodeURIComponent(d.name),{mirror:mirror.checked});msg.textContent=(mirror.checked?'All CloFix names now answer under ':'Stopped mirroring names under ')+d.name+'.';await loadDNS();}catch(e){mirror.checked=!mirror.checked;msg.textContent=e.message;}finally{mirror.disabled=!canMirror;}};
   const actions=document.createElement('div');actions.className='row-actions';
   if(!d.delegated){
    const v=document.createElement('button');v.type='button';v.className='small-btn';v.textContent=d.verified?'Check nameservers':'Verify';
    v.onclick=async()=>{v.disabled=true;try{const res=await api('POST','/api/dns/domains/'+encodeURIComponent(d.name)+'/verify');const r=res.domain||{};msg.textContent=r.delegated?d.name+': nameservers point here.':r.verified?d.name+' is active. '+(r.check_error||''):(r.check_error||'Not verified yet.');await loadDNS();}catch(e){msg.textContent=e.message;}finally{v.disabled=false;}};
    actions.append(v);
   }
   const add=document.createElement('button');add.type='button';add.className='small-btn';add.textContent='Add record';
   add.onclick=()=>{openRecordCreate();fillZones(d.name);};
   const del=document.createElement('button');del.type='button';del.className='danger small-btn';del.textContent='Delete';
   del.onclick=async()=>{if(!window.confirm('Delete '+d.name+' and all its manual records?'))return;del.disabled=true;try{const res=await api('DELETE','/api/dns/domains/'+encodeURIComponent(d.name));msg.textContent='Deleted '+d.name+(res.records?' and '+res.records+' record(s).':'.');await loadDNS();}catch(e){msg.textContent=e.message;}finally{del.disabled=false;}};
   actions.append(add,del);
   row(table,[d.name,st,txt,mirror,actions]);
  });
 }
 function closeRecordDialog(){
  $('dns-record-dialog')?.close();
 }
 function clearRecordForm(){
  editing=null;
  $('dns-record-id').value='';
  $('dns-record-form')?.reset();
  if($('dns-record-ttl'))$('dns-record-ttl').value='60';
  if($('dns-record-port'))$('dns-record-port').value='0';
  if($('dns-record-save'))$('dns-record-save').textContent='Add record';
  if($('dns-record-title'))$('dns-record-title').textContent='Add DNS record';
  if($('dns-record-message'))$('dns-record-message').textContent='';
  setFailoverForm(null);
  fillZones();
  fillTargets();
  syncRecordType();
 }
 function setFailoverForm(rec){
  const on=!!(rec&&(rec.failover||rec.health)),h=rec&&rec.health||{};
  if(!$('dns-record-failover-on'))return;
  $('dns-record-failover-on').checked=on;
  $('dns-record-failover-block').open=on;
  $('dns-record-role').value=rec&&rec.failover||'primary';
  $('dns-record-check').value=on?(h.type||''):'tcp';
  $('dns-record-check-port').value=h.port||0;
  $('dns-record-check-path').value=h.path||'';
  $('dns-record-check-interval').value=h.interval||10;
  $('dns-record-check-fall').value=h.fall||3;
  $('dns-record-check-rise').value=h.rise||2;
  $('dns-record-pool').value=rec&&rec.pool||'';
  syncFailoverFields();
 }
 function syncFailoverFields(){
  const on=$('dns-record-failover-on')?.checked;
  document.querySelectorAll('#dns-record-failover-fields input,#dns-record-failover-fields select').forEach(el=>el.disabled=!on);
  const http=['http','https'].includes($('dns-record-check')?.value);
  if($('dns-record-check-path'))$('dns-record-check-path').disabled=!on||!http;
 }
 function failoverBody(){
  if(!$('dns-record-failover-on')?.checked)return {};
  const type=$('dns-record-check').value,out={failover:$('dns-record-role').value,pool:$('dns-record-pool').value.trim()};
  if(type)out.health={type,port:Number($('dns-record-check-port').value)||0,path:$('dns-record-check-path').value.trim(),interval:Number($('dns-record-check-interval').value)||0,fall:Number($('dns-record-check-fall').value)||0,rise:Number($('dns-record-check-rise').value)||0};
  return out;
 }
 function openRecordCreate(){
  clearRecordForm();
  $('dns-record-dialog')?.showModal();
 }
 function editRecord(rec){
  editing=rec;
  $('dns-record-id').value=rec.id;
  $('dns-record-resource').value=rec.resource||'manual';
  fillTargets();
  if(rec.resource_id)$('dns-record-target').value=rec.resource_id;
  applyTarget();
  const rz=zoneOf(rec.name||'');
  fillZones(rz.name);
  $('dns-record-name').value=rec.name===rz.name?'@':(rec.name||'').endsWith('.'+rz.name)?rec.name.slice(0,-(rz.name.length+1)):(rec.name||'');
  updateFqdn();
  $('dns-record-type').value=rec.type||'A';
  $('dns-record-value').value=rec.value||'';
  $('dns-record-ttl').value=rec.ttl||60;
  $('dns-record-description').value=rec.description||'';
  fillPorts(rec.port||0);
  setFailoverForm(rec);
  syncRecordType();
  if($('dns-record-save'))$('dns-record-save').textContent='Save record';
  if($('dns-record-title'))$('dns-record-title').textContent='Edit DNS record';
  if($('dns-record-message'))$('dns-record-message').textContent='';
  $('dns-record-dialog')?.showModal();
 }
 function displayValue(rec){return rec.port?`${rec.value} :${rec.port}`:rec.value;}
 function renderOverview(){
  const box=$('dns-overview-stats'),o=zone.overview||{};
  $('dns-overview-note').textContent=zone.note||'';
  box.replaceChildren();
  [['Zone',o.domain],['Records',o.records],['Automatic',o.automatic],['Manual',o.manual],['Selectable targets',targets().length]].forEach(([label,value])=>{
   const card=document.createElement('div');
   card.className='stat-card';
   card.innerHTML=`<span>${label}</span><strong>${value??'-'}</strong>`;
   box.append(card);
  });
 }
 function renderZone(){
  const z=zone.zone||{};
  if($('dns-zone-ns')&&document.activeElement!==$('dns-zone-ns'))$('dns-zone-ns').value=(z.nameservers||[]).join(', ');
  if($('dns-zone-ns'))$('dns-zone-ns').placeholder=(zone.nameservers||[]).join(', ');
  $('dns-zone-ttl').value=z.ttl||60;
  $('dns-zone-publish').value=z.publish_address||'';
  $('dns-auto-vps').checked=!!z.auto_vps;
  $('dns-auto-lb').checked=!!z.auto_lb;
  if($('dns-auto-cks'))$('dns-auto-cks').checked=!!z.auto_cks;
  $('dns-auto-db').checked=!!z.auto_db;
  $('dns-auto-app').checked=!!z.auto_app;
  $('dns-auto-worker').checked=!!z.auto_worker;
 }
 function renderRecords(){
  const table=$('dns-record-table');
  table.replaceChildren();
  row(table,['Name','Type','Value','Port','TTL','Source','Resource','Health','Description','Actions'],true);
  const all=zone.records||[],filter=$('dns-record-filter');
  if(filter){
   const keep=filter.value||recordZones()[0].name,counts={};
   all.forEach(r=>{const z=zoneOf(r.name).name;counts[z]=(counts[z]||0)+1;});
   filter.replaceChildren();
   recordZones().forEach(z=>filter.add(new Option(`${z.name} (${counts[z.name]||0})`+(z.main||z.verified?'':' · pending'),z.name)));
   filter.value=[...filter.options].some(o=>o.value===keep)?keep:recordZones()[0].name;
  }
  const selected=filter?.value||'';
  const records=selected?all.filter(r=>zoneOf(r.name).name===selected):all;
  if(!records.length){row(table,[selected&&selected!==recordZones()[0].name?'No records in '+selected+' yet. Press Add record.':'No DNS records yet. Create a VPS, load balancer, CKS cluster, database or app, or add a record.','','','','','','','','','']);return;}
  const pageMsg=$('dns-record-page-message');
  for(const rec of records){
   const actions=document.createElement('div');
   actions.className='row-actions';
   if(rec.source==='manual'){
    const edit=document.createElement('button');
    edit.type='button';edit.className='small-btn';edit.textContent='Edit';
    edit.onclick=()=>editRecord(rec);
    const del=document.createElement('button');
    del.type='button';del.className='danger small-btn';del.textContent='Delete';
    del.onclick=async()=>{del.disabled=true;try{await api('DELETE',`/api/dns/records/${encodeURIComponent(rec.id)}`);if(pageMsg)pageMsg.textContent='Record deleted.';clearRecordForm();closeRecordDialog();await loadDNS();}catch(e){if(pageMsg)pageMsg.textContent=e.message;}finally{del.disabled=false;}};
    actions.append(edit,del);
   }
   row(table,[rec.name,rec.type,displayValue(rec),rec.port||'-',rec.ttl,rec.source,rec.resource_id?`${rec.resource} · ${rec.resource_id}`:rec.resource,healthLabel(rec),rec.description||'-',actions]);
  }
  fillTargets();
 }
 let certRaw={alb:[],apps:[],docker:[]};
 const certResource={vps:'vps',docker:'docker',cks:'cks','managed-app':'app',alb:'lb'};
 const certEmpty={vps:'No VPS with an address yet',docker:'No Docker apps yet - deploy one first',cks:'No CKS clusters yet',
  'managed-app':'No managed apps yet - deploy one first',alb:'No ALB yet - create an HTTP load balancer'};
 const certPortHint={vps:'Empty or 80 = guest HTTP, 443 = guest HTTPS, or a published host port',docker:'Empty = first published port',
  cks:'Empty = cluster HTTP ingress','managed-app':'Empty = app port',alb:'ALB listener is used'};
 function zoneDomain(){return zone?.zone?.domain||zone?.overview?.domain||'clofix.internal';}
 function certInZone(d){const z=zoneDomain();return d===z||d.endsWith('.'+z);}
 function certItems(target){
  if(target==='alb')return certTargets.alb;
  const res=certResource[target],names={};
  (zone?.records||[]).forEach(r=>{if(r.resource===res&&r.resource_id)(names[r.resource_id]=names[r.resource_id]||new Set()).add(r.name);});
  (certs?.items||[]).forEach(c=>{if(c.target===target)(names[c.resource_id]=names[c.resource_id]||new Set()).add(c.domain);});
  return (zone?.targets||[]).filter(t=>t.resource===res).map(t=>{
   const extra=target==='managed-app'?(certTargets.apps.find(a=>a.id===t.id)?.domains||[]):target==='docker'?(certTargets.docker.find(a=>a.id===t.id)?.domains||[]):[];
   return {id:t.id,name:t.label||t.id,domains:[...new Set([t.name,...(names[t.id]||[]),...extra])].filter(Boolean)};
  });
 }
 function fillCertResources(){
  const target=$('dns-cert-target')?.value||'vps',sel=$('dns-cert-resource');
  if(!sel)return;
  const keep=sel.value;
  sel.replaceChildren();
  const items=certItems(target);
  const port=$('dns-cert-port');
  if(port){port.disabled=target==='alb';if(target==='alb')port.value='';port.placeholder=certPortHint[target]||'';}
  if($('dns-cert-port-hint'))$('dns-cert-port-hint').textContent=certPortHint[target]||'';
  if(!items.length){
   sel.add(new Option(certEmpty[target]||'No resources',''));
   fillCertDomains();
   return;
  }
  items.forEach(item=>sel.add(new Option(item.name===item.id?item.id:`${item.name} · ${item.id}`,item.id)));
  if([...sel.options].some(o=>o.value===keep))sel.value=keep;
  fillCertDomains();
 }
 function fillCertDomains(){
  const target=$('dns-cert-target')?.value||'vps',id=$('dns-cert-resource')?.value,dom=$('dns-cert-domain'),list=$('dns-cert-domain-list');
  if(!dom||!list)return;
  const item=certItems(target).find(x=>x.id===id);
  const domains=item?.domains||[];
  list.replaceChildren();
  domains.forEach(d=>{const o=document.createElement('option');o.value=d;list.append(o);});
  if(!dom.dataset.touched)dom.value=domains[0]||'';
 }
 function renderCertificates(){
  const table=$('dns-cert-table');if(!table)return;
  const status=$('dns-cert-status');
  if(status){
   const st=certs?.settings||{};
   if(certs?.acme_email_configured)status.textContent='Let\'s Encrypt '+(st.staging?'staging':'production')+' is ready ('+st.email+'). Auto renew is '+(st.auto_renew===false?'off':'on, '+st.renew_days+' days before expiry')+'. *.'+zoneDomain()+' names use the CloFix CA.';
   else status.textContent='*.'+zoneDomain()+' names are issued by the CloFix internal CA. For public names, set a Let\'s Encrypt email below.';
   status.className='message';
  }
  if($('dns-cert-note')&&certs?.note)$('dns-cert-note').textContent=certs.note;
  renderACMESettings();
  row(table,['Domain','Target','Resource','Port','Issuer','State','Expires','Renews','Auto-renew','Error','Actions'],true);
  const items=certs?.items||[];
  if(!items.length){row(table,['No certificates yet. Select a resource, enter a domain, then request one.','','','','','','','','','','']);return;}
  const globalAuto=certs?.settings?.auto_renew!==false;
  items.forEach(c=>{
   const actions=document.createElement('div');actions.className='row-actions';
   const renew=document.createElement('button');renew.type='button';renew.className='small-btn';
   renew.textContent=c.state==='issued'?'Renew now':'Retry';
   renew.onclick=async()=>{renew.disabled=true;try{const res=await api('POST',`/api/certificates/${encodeURIComponent(c.domain)}/renew`);$('dns-cert-message').textContent=res?.queued?'Let\'s Encrypt renewal started for '+c.domain+'. Refresh in a minute.':'Renewed '+c.domain+'.';await loadCertificates();}catch(e){$('dns-cert-message').textContent=e.message;}finally{renew.disabled=false;}};
   actions.append(renew);
   const auto=document.createElement('input');auto.type='checkbox';auto.checked=!c.no_auto_renew;auto.disabled=!globalAuto;
   auto.title=globalAuto?'Renew this certificate automatically':'Auto renew is off in Let\'s Encrypt settings';
   auto.setAttribute('aria-label','Auto renew '+c.domain);
   auto.onchange=async()=>{auto.disabled=true;try{await api('PUT',`/api/certificates/${encodeURIComponent(c.domain)}/auto-renew`,{auto_renew:auto.checked});$('dns-cert-message').textContent=(auto.checked?'Auto renew on for ':'Auto renew off for ')+c.domain+'.';await loadCertificates();}catch(e){auto.checked=!auto.checked;$('dns-cert-message').textContent=e.message;}finally{auto.disabled=!globalAuto;}};
   const issuer=c.issuer==='internal'?'CloFix CA':c.issuer==='acme'?(c.staging?'Let\'s Encrypt (staging)':'Let\'s Encrypt'):'-';
   const renews=c.no_auto_renew||!globalAuto?'off':c.state==='failed'&&c.next_attempt?'retry '+new Date(c.next_attempt).toLocaleString():c.renew_after?new Date(c.renew_after).toLocaleDateString():'-';
   const del=document.createElement('button');del.type='button';del.className='danger small-btn';del.textContent='Delete';
   del.onclick=async()=>{if(!window.confirm('Delete certificate for '+c.domain+'?'))return;del.disabled=true;try{await api('DELETE',`/api/certificates/${encodeURIComponent(c.domain)}`);$('dns-cert-message').textContent='Certificate removed.';await loadCertificates();}catch(e){$('dns-cert-message').textContent=e.message;}finally{del.disabled=false;}};
   actions.append(del);
   const state=document.createElement('span');state.className='badge '+(c.state==='issued'?'RUNNING':c.state==='failed'?'FAILED':'STARTING');state.textContent=c.state||'-';
   const link=document.createElement('a');link.href='https://'+c.domain+'/';link.target='_blank';link.rel='noopener';link.textContent=c.domain;
   row(table,[c.state==='issued'?link:c.domain,c.target,c.resource_id||'-',c.port||'default',issuer,state,c.expires?new Date(c.expires).toLocaleDateString():'-',renews+(c.renewals?' · renewed '+c.renewals+'×':''),auto,c.error||'-',actions]);
  });
 }
 function renderACMESettings(){
  const st=certs?.settings;if(!st||!$('dns-acme-form'))return;
  const form=$('dns-acme-form');
  if(!form.dataset.dirty){
   $('dns-acme-email').value=st.email||'';
   $('dns-acme-env').value=st.staging?'staging':'production';
   $('dns-acme-days').value=st.renew_days||30;
   $('dns-acme-auto').checked=st.auto_renew!==false;
  }
  if($('dns-acme-email-hint'))$('dns-acme-email-hint').textContent=st.email_from_env?'From CLOFIX_ACME_EMAIL':'';
  form.querySelectorAll('input,select,button').forEach(el=>{el.disabled=!st.can_edit;});
  if(!st.can_edit)$('dns-acme-message').textContent='Only platform administrators can change these settings.';
 }
 async function ensureCertDomain(target,resourceId,domain){
  if(certInZone(domain)||!['alb','managed-app'].includes(target))return;
  if(target==='alb'){
   const b=certRaw.alb.find(x=>x.id===resourceId);
   if(!b)throw new Error('ALB not found.');
   if((b.domains||[]).includes(domain))return;
   await api('PUT','/api/load-balancers/'+resourceId,{...b,domains:[...(b.domains||[]),domain]});
   return;
  }
  const a=certRaw.apps.find(x=>x.id===resourceId);
  if(!a)throw new Error('Managed app not found.');
  if((a.domains||[]).includes(domain))return;
  await api('PUT',`/api/managed-apps/${resourceId}/domains`,{domains:[...(a.domains||[]),domain]});
 }
 async function loadCertificates(){
  if(!$('dns-cert-table'))return;
  const settled=await Promise.allSettled([
   api('GET','/api/load-balancers'),
   api('GET','/api/managed-apps'),
   api('GET','/api/certificates'),
   api('GET','/api/docker/applications'),
  ]);
  const lbs=settled[0].status==='fulfilled'?(Array.isArray(settled[0].value)?settled[0].value:[]):[];
  const apps=settled[1].status==='fulfilled'?(Array.isArray(settled[1].value)?settled[1].value:[]):[];
  const dockerApps=settled[3].status==='fulfilled'?(Array.isArray(settled[3].value)?settled[3].value:[]):[];
  if(settled[2].status!=='fulfilled')throw settled[2].reason||new Error('Could not load certificates');
  certRaw.alb=lbs.filter(b=>(b.mode||'http')!=='nlb'&&!b.deleting);
  certRaw.apps=apps;
  certRaw.docker=dockerApps;
  certTargets.alb=certRaw.alb.map(b=>({id:b.id,name:b.name||b.id,domains:b.domains||[]}));
  certTargets.apps=certRaw.apps.map(a=>({id:a.id,name:a.name||a.id,domains:a.domains||[]}));
  certTargets.docker=certRaw.docker.map(a=>({id:a.id,name:a.name||a.id,domains:a.domain?[a.domain]:[]}));
  certs=settled[2].value;fillCertResources();renderCertificates();
  const err=[];
  if(settled[0].status==='rejected')err.push('load balancers: '+settled[0].reason.message);
  if(settled[1].status==='rejected')err.push('managed apps: '+settled[1].reason.message);
  if(settled[3].status==='rejected')err.push('docker apps: '+settled[3].reason.message);
  if(err.length&&$('dns-cert-message'))$('dns-cert-message').textContent='Partial load · '+err.join(' · ');
 }
 async function loadDNS(){
  zone=await api('GET','/api/dns');
  try{await loadSecurity();}catch(e){secMessage(e.message);}
  renderOverview();renderZone();renderDomains();renderRecords();
  try{await loadCertificates();}catch(e){if($('dns-cert-message'))$('dns-cert-message').textContent=e.message;}
 }

 let security=null,activity=null,fwEditing=null;
 const lines=v=>String(v||'').split(/[\n,]+/).map(s=>s.trim()).filter(Boolean);
 const num=id=>Number($(id).value)||0;
 const when=t=>t&&!String(t).startsWith('0001')?new Date(t).toLocaleString():'-';
 function secMessage(msg){['dns-resolver-message','dns-blocklist-message','dns-protection-message','dns-fw-page-message'].forEach(id=>{if($(id))$(id).textContent=msg;});}
 function healthRow(id){return (activity&&activity.health||[]).find(h=>h.id===id);}
 function healthLabel(rec){
  if(!rec.failover&&!rec.health)return '-';
  const h=healthRow(rec.id),role=rec.failover||'primary';
  if(!h)return role+' · pending';
  return `${role} · ${h.status}${h.serving?' · serving':' · standby'}`;
 }
 async function loadSecurity(){
  const [sec,act]=await Promise.all([api('GET','/api/dns/security'),api('GET','/api/dns/activity')]);
  security=sec;activity=act;
  renderSecurity();renderActivity();
 }
 function renderSecurity(){
  const s=security.security,r=s.resolver,rl=s.rate_limit,d=s.ddos,b=s.blocklist;
  $('dns-res-enabled').checked=!!r.enabled;$('dns-res-dnssec').value=r.dnssec;$('dns-res-cache').value=r.cache_size;
  $('dns-res-upstreams').value=(r.upstreams||[]).join('\n');$('dns-res-allowed').value=(r.allowed_clients||[]).join('\n');$('dns-res-trusted').value=(r.trusted_forwarders||[]).join('\n');
  $('dns-res-anchors').textContent='Root trust anchors: '+(security.trust_anchors||[]).join(' · ');
  $('dns-rl-enabled').checked=!!rl.enabled;$('dns-rl-qps').value=rl.qps_per_ip;$('dns-rl-burst').value=rl.burst;$('dns-rl-v4').value=rl.ipv4_prefix;$('dns-rl-v6').value=rl.ipv6_prefix;$('dns-rl-action').value=rl.action;$('dns-rl-slip').value=rl.slip;
  $('dns-dd-enabled').checked=!!d.enabled;$('dns-dd-any').checked=!!d.refuse_any;$('dns-dd-global').value=d.global_qps;$('dns-dd-rrl').value=d.rrl_per_answer;$('dns-dd-udp').value=d.max_udp_no_edns;$('dns-dd-workers').value=d.udp_workers;
  $('dns-dd-banafter').value=d.ban_after;$('dns-dd-banmin').value=d.ban_minutes;$('dns-dd-tcpmax').value=d.tcp_max_conns;$('dns-dd-tcpip').value=d.tcp_per_ip;$('dns-dd-tcpidle').value=d.tcp_idle_seconds;
  $('dns-bl-enabled').checked=!!b.enabled;$('dns-bl-response').value=b.response;$('dns-bl-hours').value=b.refresh_hours;
  $('dns-bl-summary').textContent=`${security.blocklist_domains||0} domains blocked from feeds and custom domains. Last refresh: ${when(b.last_refresh)}${security.refreshing?' · refreshing now…':''}. Feeds are cached on disk, so a provider outage keeps the last good list.`;
  const feeds=$('dns-bl-feeds');feeds.replaceChildren();
  row(feeds,['Feed','Domains','Last refresh','Status','State','Actions'],true);
  if(!(b.feeds||[]).length)row(feeds,['No feeds. Add one to block known malicious domains.','','','','','']);
  (b.feeds||[]).forEach(f=>{
   const name=document.createElement('span');name.innerHTML=`${esc(f.name)}<br><small class="muted">${esc(f.url)}</small>`;
   const body=on=>({name:f.name,url:f.url,enabled:on});
   row(feeds,[name,f.enabled?f.count:'-',when(f.last_refresh),f.error?('Error: '+f.error):(f.enabled?'OK':'-'),f.enabled?'Active':'Disabled',
    blActions('/api/dns/blocklist/feeds/'+encodeURIComponent(f.id),f.enabled,body,()=>openFeed(f),'feed '+f.name)]);
  });
  const entries=$('dns-bl-entries');entries.replaceChildren();
  row(entries,['Domain','Action','Note','State','Updated','Actions'],true);
  const list=[...(b.entries||[])].sort((x,y)=>x.domain.localeCompare(y.domain));
  if(!list.length)row(entries,['No custom domains.','','','','','']);
  list.forEach(e=>{
   const body=on=>({domain:e.domain,action:e.action,note:e.note||'',enabled:on});
   row(entries,[e.domain,e.action==='allow'?'Allow':'Block',e.note||'-',e.enabled?'Active':'Disabled',when(e.updated),
    blActions('/api/dns/blocklist/entries/'+encodeURIComponent(e.id),e.enabled,body,()=>openEntry(e),e.domain)]);
  });
  renderFirewall();
 }
 function blActions(path,enabled,body,edit,label){
  const msg=$('dns-blocklist-message'),box=document.createElement('div');box.className='row-actions';
  const btn=(text,cls,fn)=>{const b=document.createElement('button');b.type='button';b.className=cls;b.textContent=text;b.onclick=async()=>{b.disabled=true;try{await fn();}catch(err){msg.textContent=err.message;b.disabled=false;}};return b;};
  box.append(
   btn('Edit','small-btn',async()=>edit()),
   btn(enabled?'Disable':'Activate','small-btn',async()=>{security=await api('PUT',path,body(!enabled));renderSecurity();msg.textContent=`${label} ${enabled?'disabled':'activated'}.`;}),
   btn('Delete','danger small-btn',async()=>{if(!confirm(`Delete ${label}?`))throw new Error('Delete cancelled.');security=await api('DELETE',path);renderSecurity();msg.textContent=`${label} deleted.`;})
  );
  return box;
 }
 function openEntry(e){
  $('dns-entry-id').value=e?e.id:'';$('dns-entry-domain').value=e?e.domain:'';$('dns-entry-action').value=e?e.action:'block';
  $('dns-entry-note').value=e?e.note||'':'';$('dns-entry-enabled').checked=e?!!e.enabled:true;
  $('dns-entry-title').textContent=e?'Edit domain':'Add domain';$('dns-entry-save').textContent=e?'Save domain':'Add domain';$('dns-entry-message').textContent='';
  $('dns-entry-dialog').showModal();
 }
 function openFeed(f){
  $('dns-feed-id').value=f?f.id:'';$('dns-feed-name').value=f?f.name:'';$('dns-feed-url').value=f?f.url:'';$('dns-feed-enabled').checked=f?!!f.enabled:true;
  $('dns-feed-title').textContent=f?'Edit feed':'Add feed';$('dns-feed-save').textContent=f?'Save feed':'Add feed';$('dns-feed-message').textContent='';
  $('dns-feed-dialog').showModal();
 }
 function esc(v){return String(v??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
 function securityPayload(){
  const s=JSON.parse(JSON.stringify(security.security));
  s.resolver={enabled:$('dns-res-enabled').checked,dnssec:$('dns-res-dnssec').value,cache_size:num('dns-res-cache'),upstreams:lines($('dns-res-upstreams').value),allowed_clients:lines($('dns-res-allowed').value),trusted_forwarders:lines($('dns-res-trusted').value)};
  s.rate_limit={enabled:$('dns-rl-enabled').checked,qps_per_ip:num('dns-rl-qps'),burst:num('dns-rl-burst'),ipv4_prefix:num('dns-rl-v4'),ipv6_prefix:num('dns-rl-v6'),action:$('dns-rl-action').value,slip:num('dns-rl-slip')};
  s.ddos={enabled:$('dns-dd-enabled').checked,refuse_any:$('dns-dd-any').checked,global_qps:num('dns-dd-global'),rrl_per_answer:num('dns-dd-rrl'),max_udp_no_edns:num('dns-dd-udp'),udp_workers:num('dns-dd-workers'),ban_after:num('dns-dd-banafter'),ban_minutes:num('dns-dd-banmin'),tcp_max_conns:num('dns-dd-tcpmax'),tcp_per_ip:num('dns-dd-tcpip'),tcp_idle_seconds:num('dns-dd-tcpidle')};
  s.blocklist.enabled=$('dns-bl-enabled').checked;s.blocklist.response=$('dns-bl-response').value;s.blocklist.refresh_hours=num('dns-bl-hours');
  delete s.blocklist.feeds;delete s.blocklist.entries;
  return s;
 }
 async function saveSecurity(msgId,okText){
  const msg=$(msgId);
  try{security=await api('PUT','/api/dns/security',securityPayload());renderSecurity();if(msg)msg.textContent=okText;}
  catch(e){if(msg)msg.textContent=e.message;}
 }
 function renderFirewall(){
  const table=$('dns-fw-table');if(!table)return;table.replaceChildren();
  row(table,['Priority','Name','Match','Action','Types','Clients','Hits','State','Actions'],true);
  const rules=[...(security.security.firewall.rules||[])].sort((a,b)=>a.priority-b.priority);
  if(!rules.length){row(table,['No rules. Without rules only the malicious blocklist filters queries.','','','','','','','','']);return;}
  rules.forEach(r=>{
   const actions=document.createElement('div');actions.className='row-actions';
   const edit=document.createElement('button');edit.type='button';edit.className='small-btn';edit.textContent='Edit';edit.onclick=()=>openRule(r);
   const del=document.createElement('button');del.type='button';del.className='danger small-btn';del.textContent='Delete';
   del.onclick=async()=>{del.disabled=true;try{security=await api('DELETE','/api/dns/firewall/rules/'+encodeURIComponent(r.id));renderSecurity();$('dns-fw-page-message').textContent='Rule deleted.';}catch(e){$('dns-fw-page-message').textContent=e.message;del.disabled=false;}};
   actions.append(edit,del);
   const action=r.action==='redirect'?`redirect → ${r.redirect_to}`:r.action;
   row(table,[r.priority,r.name||'-',r.match,action,(r.qtypes||[]).join(', ')||'all',(r.client_cidrs||[]).join(', ')||'all',(security.rule_hits||{})[r.id]||0,r.enabled?'On':'Off',actions]);
  });
 }
 function openRule(r){
  fwEditing=r||null;
  $('dns-fw-id').value=r?r.id:'';$('dns-fw-name').value=r?r.name||'':'';$('dns-fw-priority').value=r?r.priority:100;
  $('dns-fw-match').value=r?r.match:'';$('dns-fw-action').value=r?r.action:'block';$('dns-fw-redirect').value=r?r.redirect_to||'':'';
  $('dns-fw-qtypes').value=r?(r.qtypes||[]).join(', '):'';$('dns-fw-clients').value=r?(r.client_cidrs||[]).join(', '):'';$('dns-fw-enabled').checked=r?!!r.enabled:true;
  $('dns-fw-title').textContent=r?'Edit firewall rule':'Add firewall rule';$('dns-fw-save').textContent=r?'Save rule':'Add rule';$('dns-fw-message').textContent='';
  $('dns-fw-dialog').showModal();
 }
 function renderActivity(){
  const c=activity.counters||{},box=$('dns-activity-stats');if(!box)return;box.replaceChildren();
  [['Queries',c.queries],['Forwarded',c.forwarded],['From cache',c.cached],['Firewall blocks',c.blocked_firewall],['Malicious blocked',c.blocked_malicious],['Rate limited',c.rate_limited],['DDoS dropped',c.dropped_ddos],['DNSSEC secure',c.dnssec_secure],['DNSSEC bogus',c.dnssec_bogus],['SERVFAIL',c.servfail],['Failover answers',c.failovers],['Cache entries',activity.cache_entries]].forEach(([label,value])=>{
   const card=document.createElement('div');card.className='stat-card';card.innerHTML=`<span>${label}</span><strong>${value??0}</strong>`;box.append(card);
  });
  const ev=$('dns-event-table');ev.replaceChildren();row(ev,['Time','Client','Name','Type','Reason'],true);
  const events=activity.events||[];
  if(!events.length)row(ev,['No blocked or limited queries yet.','','','','']);
  events.slice(0,100).forEach(e=>row(ev,[new Date(e.at).toLocaleTimeString(),e.client||'-',e.name,e.type,e.reason]));
  const bans=$('dns-ban-table');bans.replaceChildren();row(bans,['Client','Banned until','Reason','Actions'],true);
  if(!(activity.bans||[]).length)row(bans,['No banned clients.','','','']);
  (activity.bans||[]).forEach(b=>{
   const un=document.createElement('button');un.type='button';un.className='small-btn';un.textContent='Unban';
   un.onclick=async()=>{un.disabled=true;try{await api('DELETE','/api/dns/bans/'+encodeURIComponent(b.ip));await refreshActivity();}catch(e){$('dns-protection-message').textContent=e.message;un.disabled=false;}};
   row(bans,[b.ip,new Date(b.until).toLocaleString(),b.reason,un]);
  });
  const ht=$('dns-health-table');ht.replaceChildren();row(ht,['Name','Type','Value','Role','Pool','Status','Answering','Detail','Checked'],true);
  const rows=activity.health||[];
  if(!rows.length)row(ht,['No failover records. Edit a record and open "Health check & failover" to add one.','','','','','','','','']);
  rows.forEach(h=>row(ht,[h.name,h.type,h.value,h.role,h.pool||'default',h.status,h.serving?'Yes':'Standby',h.detail||'-',when(h.checked)]));
 }
 async function refreshActivity(){
  if(document.hidden||!security)return;
  try{activity=await api('GET','/api/dns/activity');renderActivity();if(zone&&!$('dns-record-dialog')?.open)renderRecords();if(activity.refreshing!==security.refreshing){security=await api('GET','/api/dns/security');renderSecurity();}}catch(e){}
 }
 setInterval(refreshActivity,10000);
 $('dns-record-failover-on')?.addEventListener('change',()=>{syncFailoverFields();if($('dns-record-failover-on').checked)$('dns-record-failover-block').open=true;});
 $('dns-record-check')?.addEventListener('change',syncFailoverFields);
 $('dns-resolver-form')?.addEventListener('submit',e=>{e.preventDefault();saveSecurity('dns-resolver-message','Resolver saved. Cache flushed.');});
 $('dns-protection-form')?.addEventListener('submit',e=>{e.preventDefault();saveSecurity('dns-protection-message','Protection settings saved.');});
 $('dns-blocklist-form')?.addEventListener('submit',e=>{e.preventDefault();saveSecurity('dns-blocklist-message','Blocking saved. Changed feeds refresh in the background.');});
 $('dns-bl-refresh')?.addEventListener('click',async()=>{
  const msg=$('dns-blocklist-message');
  try{await api('POST','/api/dns/blocklist/refresh');msg.textContent='Refreshing feeds in the background…';security.refreshing=true;renderSecurity();}catch(e){msg.textContent=e.message;}
 });
 $('dns-entry-add')?.addEventListener('click',()=>openEntry(null));
 $('dns-entry-close')?.addEventListener('click',()=>$('dns-entry-dialog').close());
 $('dns-entry-form')?.addEventListener('submit',async e=>{
  e.preventDefault();const id=$('dns-entry-id').value;
  const body={domain:$('dns-entry-domain').value.trim(),action:$('dns-entry-action').value,note:$('dns-entry-note').value.trim(),enabled:$('dns-entry-enabled').checked};
  try{
   security=id?await api('PUT','/api/dns/blocklist/entries/'+encodeURIComponent(id),body):await api('POST','/api/dns/blocklist/entries',body);
   renderSecurity();$('dns-entry-dialog').close();$('dns-blocklist-message').textContent=id?'Domain updated.':'Domain added.';
  }catch(err){$('dns-entry-message').textContent=err.message;}
 });
 $('dns-feed-add')?.addEventListener('click',()=>openFeed(null));
 $('dns-feed-close')?.addEventListener('click',()=>$('dns-feed-dialog').close());
 $('dns-feed-form')?.addEventListener('submit',async e=>{
  e.preventDefault();const id=$('dns-feed-id').value;
  const body={name:$('dns-feed-name').value.trim(),url:$('dns-feed-url').value.trim(),enabled:$('dns-feed-enabled').checked};
  try{
   security=id?await api('PUT','/api/dns/blocklist/feeds/'+encodeURIComponent(id),body):await api('POST','/api/dns/blocklist/feeds',body);
   renderSecurity();$('dns-feed-dialog').close();$('dns-blocklist-message').textContent=id?'Feed updated.':'Feed added. Active feeds download in the background.';
  }catch(err){$('dns-feed-message').textContent=err.message;}
 });
 $('dns-fw-add')?.addEventListener('click',()=>openRule(null));
 $('dns-fw-close')?.addEventListener('click',()=>$('dns-fw-dialog').close());
 $('dns-fw-cancel')?.addEventListener('click',()=>$('dns-fw-dialog').close());
 $('dns-fw-form')?.addEventListener('submit',async e=>{
  e.preventDefault();const msg=$('dns-fw-message'),id=$('dns-fw-id').value;
  const body={name:$('dns-fw-name').value.trim(),priority:Number($('dns-fw-priority').value)||0,match:$('dns-fw-match').value.trim(),action:$('dns-fw-action').value,redirect_to:$('dns-fw-redirect').value.trim(),qtypes:lines($('dns-fw-qtypes').value).map(s=>s.toUpperCase()),client_cidrs:lines($('dns-fw-clients').value),enabled:$('dns-fw-enabled').checked};
  try{
   security=id?await api('PUT','/api/dns/firewall/rules/'+encodeURIComponent(id),body):await api('POST','/api/dns/firewall/rules',body);
   renderSecurity();$('dns-fw-dialog').close();$('dns-fw-page-message').textContent=id?'Rule updated.':'Rule added.';
  }catch(err){msg.textContent=err.message;}
 });

 $('dns-record-add')?.addEventListener('click',()=>{openRecordCreate();fillZones($('dns-record-filter')?.value);});
 $('dns-record-filter')?.addEventListener('change',renderRecords);
 $('dns-record-close')?.addEventListener('click',()=>{clearRecordForm();closeRecordDialog();});
 $('dns-record-cancel')?.addEventListener('click',()=>{clearRecordForm();closeRecordDialog();});
 $('dns-record-resource')?.addEventListener('change',fillTargets);
 $('dns-record-target')?.addEventListener('change',applyTarget);
 $('dns-zone-form')?.addEventListener('submit',async e=>{
  e.preventDefault();const msg=$('dns-zone-message');
  try{
   zone=await api('PUT','/api/dns/zone',{nameservers:($('dns-zone-ns')?.value||'').split(/[\s,]+/).filter(Boolean),ttl:Number($('dns-zone-ttl').value)||60,publish_address:$('dns-zone-publish').value.trim(),auto_vps:$('dns-auto-vps').checked,auto_lb:$('dns-auto-lb').checked,auto_cks:$('dns-auto-cks')?$('dns-auto-cks').checked:true,auto_db:$('dns-auto-db').checked,auto_app:$('dns-auto-app').checked,auto_worker:$('dns-auto-worker').checked});
   msg.textContent='Zone saved. Automatic records refreshed from live inventory.';
   renderOverview();renderZone();renderDomains();renderRecords();
  }catch(err){msg.textContent=err.message;}
 });
 $('dns-record-form')?.addEventListener('submit',async e=>{
  e.preventDefault();const msg=$('dns-record-message'),pageMsg=$('dns-record-page-message');
  const resource=$('dns-record-resource').value,target=$('dns-record-target').value,id=$('dns-record-id').value.trim();
  const body={name:$('dns-record-name').value.trim(),type:$('dns-record-type').value,value:$('dns-record-value').value.trim(),port:recordPort(),ttl:Number($('dns-record-ttl').value)||0,description:$('dns-record-description').value.trim(),resource,resource_id:resource==='manual'?'':target,zone:$('dns-record-zone')?.value||'',...failoverBody()};
  try{
   if(id){
    await api('PUT',`/api/dns/records/${encodeURIComponent(id)}`,body);
    if(pageMsg)pageMsg.textContent='Record updated.';
   }else{
    await api('POST','/api/dns/records',body);
    if(pageMsg)pageMsg.textContent=resource==='manual'?'Manual record added.':'Record added for the selected '+resource+'.';
   }
   clearRecordForm();
   closeRecordDialog();
   await loadDNS();
  }catch(err){if(msg)msg.textContent=err.message;}
 });
 $('dns-record-type')?.addEventListener('change',syncRecordType);
 $('dns-record-zone')?.addEventListener('change',updateFqdn);
 $('dns-record-name')?.addEventListener('input',updateFqdn);
 $('dns-domain-add')?.addEventListener('click',()=>{
  $('dns-domain-form')?.reset();
  if($('dns-domain-dialog-message'))$('dns-domain-dialog-message').textContent='';
  renderDomains();
  $('dns-domain-dialog')?.showModal();
  $('dns-domain-name')?.focus();
 });
 $('dns-domain-close')?.addEventListener('click',()=>$('dns-domain-dialog')?.close());
 $('dns-domain-form')?.addEventListener('submit',async e=>{
  e.preventDefault();const msg=$('dns-domain-dialog-message'),btn=$('dns-domain-save');
  const name=($('dns-domain-name').value||'').trim().toLowerCase().replace(/\.$/,'');
  if(!name||!name.includes('.')||name.includes(' ')){msg.textContent='Enter a domain such as example.com.';return;}
  btn.disabled=true;
  try{
   const res=await api('POST','/api/dns/domains',{name,mirror:!!zone?.can_mirror&&$('dns-domain-mirror').checked});
   const d=res.domain||{};
   const ns=(d.nameservers||[]).join(', ');
   $('dns-domain-dialog')?.close();
   $('dns-domain-message').textContent=name+' added. At the registrar where you bought it, set the nameservers to: '+ns+'. Then press '+(d.verified?'Check nameservers':'Verify')+'.'+(d.mirror?' All CloFix names also answer under '+name+'.':'');
   await loadDNS();
  }catch(err){msg.textContent=err.message;}
  finally{btn.disabled=false;}
 });
 $('dns-cert-target')?.addEventListener('change',fillCertResources);
 $('dns-cert-resource')?.addEventListener('change',()=>{$('dns-cert-domain').dataset.touched='';fillCertDomains();});
 $('dns-cert-domain')?.addEventListener('input',e=>{e.target.dataset.touched=e.target.value?'1':'';});
 $('dns-acme-form')?.addEventListener('input',()=>{$('dns-acme-form').dataset.dirty='1';});
 $('dns-acme-form')?.addEventListener('submit',async e=>{
  e.preventDefault();const msg=$('dns-acme-message'),btn=$('dns-acme-save');
  const days=parseInt($('dns-acme-days').value||'30',10);
  if(!(days>=1&&days<=60)){msg.textContent='Renew days must be 1-60 (certificates last 90 days).';return;}
  const staging=$('dns-acme-env').value==='staging';
  if(!staging&&!window.confirm('Use Let\'s Encrypt production? It has rate limits (5 failed validations per hour per name). Test with Staging first if DNS or port 80 is not ready.'))return;
  btn.disabled=true;
  try{
   certs.settings=await api('PUT','/api/certificates/settings',{email:$('dns-acme-email').value.trim(),staging,auto_renew:$('dns-acme-auto').checked,renew_days:days});
   $('dns-acme-form').dataset.dirty='';
   msg.textContent='Saved. '+(certs.settings.email?'Let\'s Encrypt '+(staging?'staging':'production')+' account: '+certs.settings.email+'.':'No email set; public names cannot be issued.');
   await loadCertificates();
  }catch(err){msg.textContent=err.message;}
  finally{btn.disabled=false;}
 });
 $('dns-cert-form')?.addEventListener('submit',async e=>{
  e.preventDefault();const msg=$('dns-cert-message'),btn=$('dns-cert-save');
  const target=$('dns-cert-target').value,resourceId=$('dns-cert-resource').value,domain=($('dns-cert-domain').value||'').trim().toLowerCase();
  const port=parseInt($('dns-cert-port')?.value||'0',10)||0;
  if(!resourceId){msg.textContent='Select a resource first.';return;}
  if(!domain||domain.includes(' ')){msg.textContent='Enter a valid DNS hostname.';return;}
  if(port<0||port>65535){msg.textContent='Port must be 1-65535, or empty for the default.';return;}
  btn.disabled=true;msg.textContent=certInZone(domain)?'Pointing '+domain+' and issuing from the CloFix CA…':'Attaching domain and requesting an ACME certificate…';
  try{
   await ensureCertDomain(target,resourceId,domain);
   const issuer=$('dns-cert-issuer')?.value||'auto';
   if(issuer==='internal'&&!certInZone(domain))throw new Error('The CloFix CA only signs names in '+zoneDomain()+'. Choose Let\'s Encrypt for public domains.');
   if(issuer==='letsencrypt'&&certInZone(domain))throw new Error('Let\'s Encrypt cannot issue for '+zoneDomain()+' names. Choose Auto or CloFix internal CA.');
   const res=await api('POST','/api/certificates',{domain,target,resource_id:resourceId,port,issuer});
   const c=res?.certificate||{};
   msg.textContent=c.state==='issued'?domain+' now points to '+target+' '+resourceId+' with HTTPS (CloFix CA). Open https://'+domain+'/':c.state==='failed'?'Could not issue: '+(c.error||'unknown error'):'Certificate request queued for '+domain+'.';
   $('dns-cert-domain').dataset.touched='';
   await loadCertificates();
  }catch(err){msg.textContent=err.message;}
  finally{btn.disabled=false;}
 });

 async function boot(){if(!T&&!$('tok').value.trim())return;try{await loadDNS();const banner=$('auth-banner');if(banner)banner.hidden=true;}catch(e){showMessage(e.message);if(e.message.startsWith('Unauthorized')&&$('auth-banner'))$('auth-banner').hidden=false;}}
 $('save')?.addEventListener('click',boot);$('tok')?.addEventListener('change',boot);boot();
})();
