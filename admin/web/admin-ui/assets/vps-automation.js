(()=>{
 const el=id=>document.getElementById(id);
 const txt=(tag,text,cls)=>{const n=document.createElement(tag);if(text!=null)n.textContent=String(text);if(cls)n.className=cls;return n;};
 const btn=(label,onclick,cls='small-btn')=>{const b=txt('button',label,cls);b.type='button';b.onclick=onclick;return b;};
 const say=(id,msg)=>{const n=el(id);if(n)n.textContent=msg||'';};
 const call=(...a)=>api(...a);
 function row(table,cells,header){const tr=document.createElement('tr');cells.forEach(c=>{const td=document.createElement(header?'th':'td');if(c instanceof Node)td.append(c);else td.textContent=c==null?'':String(c);tr.append(td);});table.append(tr);}
 function parseTags(raw){
  const tags={};
  for(const line of String(raw||'').split(/\n/)){
   const t=line.trim();if(!t)continue;
   const i=t.indexOf('=');
   if(i<1)return {error:`Tag "${t}" must look like key=value`};
   tags[t.slice(0,i).trim()]=t.slice(i+1).trim();
  }
  return {tags};
 }
 const tagsText=tags=>Object.entries(tags||{}).map(([k,v])=>`${k}=${v}`).join('\n');
 const currentVPS=()=>(typeof instances!=='undefined'?instances:[]).find(i=>i.id===(typeof selectedID!=='undefined'?selectedID:''));

 // ---------- create dialog ----------
 window.cfExtendCreateSpec=spec=>{
  const parsed=parseTags(el('vps-tags')?.value);
  if(parsed.error)return parsed.error;
  if(Object.keys(parsed.tags).length)spec.tags=parsed.tags;
  if(el('vps-stop-protection')?.checked)spec.stop_protection=true;
  if(el('vps-delete-protection')?.checked)spec.delete_protection=true;
  const ud=el('vps-user-data')?.value||'';
  if(ud.trim()){
   if(ud.length>16384)return 'User data is limited to 16 KiB.';
   spec.user_data=ud;spec.protection_mode=false;
  }
  const t=templateCache.find(x=>x.id===el('vps-template')?.value);
  if(t){
   const ts=t.spec||{};
   for(const k of ['publish_ssh','publish_http','publish_https','allow_vpc_peers','owasp_protection','waf_error_pages'])if(ts[k]!=null&&spec[k]==null)spec[k]=ts[k];
   if(ts.protection_mode!=null&&spec.protection_mode==null)spec.protection_mode=ts.protection_mode;
  }
  return '';
 };

 let templateCache=[];
 async function loadTemplates(){
  try{const r=await call('GET','/api/launch-templates');templateCache=r.templates||[];}catch(_){templateCache=[];}
  return templateCache;
 }
 function setVal(id,v){const n=el(id);if(n&&v!=null)n.value=v;}
 function applyTemplateToForm(t){
  if(!t)return;
  const sp=t.spec||{};
  setVal('ram',sp.ram_mb);setVal('cpu',sp.cpu);setVal('disk',sp.disk_mb);if(sp.swap_mb!=null)setVal('swap',sp.swap_mb);
  const img=`${sp.image?.name||'ubuntu'}:${sp.image?.version||'24.04'}`,preset=el('img-preset');
  if(preset){const has=[...preset.options].some(o=>o.value===img);preset.value=has?img:'custom';preset.dispatchEvent(new Event('change'));if(!has){setVal('img',sp.image?.name);setVal('ver',sp.image?.version);}}
  setVal('img-name',sp.image?.name);setVal('img-version',sp.image?.version);
  if(sp.vpc_id)setVal('instance-vpc',sp.vpc_id);
  if(t.worker_id)setVal('wsel',t.worker_id);
  setVal('vps-tags',tagsText(sp.tags));setVal('vps-user-data',sp.user_data||'');
  if(el('vps-stop-protection'))el('vps-stop-protection').checked=!!sp.stop_protection;
  if(el('vps-delete-protection'))el('vps-delete-protection').checked=!!sp.delete_protection;
  if(t.auth_method==='key'&&t.ssh_key_id){setVal('auth-method','key');setVal('ssh-key-id',t.ssh_key_id);}
 }
 async function fillTemplateSelect(){
  const sel=el('vps-template'),wrap=el('vps-template-wrap');if(!sel)return;
  const list=await loadTemplates(),keep=sel.value;
  sel.replaceChildren(new Option('None — fill in below',''),...list.map(t=>new Option(t.name,t.id)));
  sel.value=list.some(t=>t.id===keep)?keep:'';
  if(wrap)wrap.hidden=!list.length;
  sel.onchange=()=>applyTemplateToForm(templateCache.find(t=>t.id===sel.value));
 }

 // ---------- launch templates panel ----------
 async function renderTemplates(){
  const table=el('templates-table');if(!table)return;
  const list=await loadTemplates();
  table.replaceChildren();
  row(table,['Name','Image','Size','VPC','Tags','User data','Actions'],true);
  if(!list.length){row(table,['No launch templates yet.','','','','','','']);return;}
  for(const t of list){
   const sp=t.spec||{},acts=document.createElement('div');acts.className='inline-fields';
   acts.append(btn('Launch',()=>openLaunch(t),'small-btn'),btn('Edit',()=>openTemplateEditor(t)),btn('Delete',async()=>{if(!confirm(`Delete launch template ${t.name}?`))return;try{await call('DELETE',`/api/launch-templates/${t.id}`);say('templates-message','Template deleted.');renderTemplates();}catch(e){say('templates-message',e.message);}},'danger'));
   row(table,[t.name+(t.description?` — ${t.description}`:''),`${sp.image?.name||'-'}:${sp.image?.version||'-'}`,`${sp.cpu} vCPU · ${sp.ram_mb} MB · ${sp.disk_mb} MB`,sp.vpc_id||'vpc-default',Object.entries(sp.tags||{}).map(([k,v])=>`${k}=${v}`).join(', ')||'-',sp.user_data?'yes':'-',acts]);
  }
 }
 function dialog(id,title,body){
  let d=el(id);
  if(!d){d=document.createElement('dialog');d.id=id;d.className='terminal-dialog form-dialog';document.body.append(d);}
  d.replaceChildren();
  const head=txt('div',null,'section-head'),h=txt('div');h.append(txt('p','FileVPS','eyebrow'),txt('h2',title));
  head.append(h,btn('Close',()=>d.close(),'secondary'));
  d.append(head,body);
  return d;
 }
 function field(label,input,span){const f=txt('div',null,'form-field'+(span?' form-span':''));const l=txt('label',label);l.htmlFor=input.id;f.append(l,input);return f;}
 function input(id,value,type='text'){const i=document.createElement('input');i.id=id;i.type=type;if(value!=null)i.value=value;return i;}
 function area(id,value,rows=3){const a=document.createElement('textarea');a.id=id;a.rows=rows;a.spellcheck=false;a.value=value||'';return a;}
 function check(id,label,on){const w=txt('div',null,'form-field');const l=document.createElement('label');const c=document.createElement('input');c.type='checkbox';c.id=id;c.checked=!!on;l.append(c,document.createTextNode(' '+label));w.append(l);return w;}
 async function openTemplateEditor(t){
  const sp=t?.spec||{ram_mb:512,cpu:1,disk_mb:4096,swap_mb:512,image:{name:'ubuntu',version:'24.04'}};
  const grid=txt('div',null,'form-grid'),vpc=document.createElement('select');vpc.id='tpl-vpc';
  try{const r=await call('GET','/api/vpcs');vpc.replaceChildren(...(r.vpcs||[]).map(v=>new Option(`${v.name} · ${v.cidr}`,v.id)));}catch(_){vpc.append(new Option('Default VPC','vpc-default'));}
  vpc.value=sp.vpc_id||'vpc-default';
  grid.append(
   field('Name',input('tpl-name',t?.name||'')),field('Description',input('tpl-desc',t?.description||'')),
   field('Image (name:version)',input('tpl-image',`${sp.image?.name||'ubuntu'}:${sp.image?.version||'24.04'}`)),field('VPC',vpc),
   field('Memory (MB)',input('tpl-ram',sp.ram_mb,'number')),field('CPU cores',input('tpl-cpu',sp.cpu,'number')),
   field('Disk (MB)',input('tpl-disk',sp.disk_mb,'number')),field('Swap (MB)',input('tpl-swap',sp.swap_mb??512,'number')),
   check('tpl-protection','Protection Mode (read-only root)',sp.protection_mode!==false&&!sp.user_data),check('tpl-stop','Stop protection',sp.stop_protection),check('tpl-delete','Delete protection',sp.delete_protection),
   field('Tags (key=value per line)',area('tpl-tags',tagsText(sp.tags),2),true),
   field('User data (first-boot script, needs Protection Mode off)',area('tpl-userdata',sp.user_data,5),true));
  const msg=txt('span','', 'message'),save=btn(t?'Save template':'Create template',null,'primary');
  const actions=txt('div',null,'inline-fields');actions.style.marginTop='14px';actions.append(save,msg);
  const body=document.createElement('div');body.append(grid,actions);
  const d=dialog('tpl-dialog',t?'Edit launch template':'New launch template',body);
  save.onclick=async()=>{
   const tags=parseTags(el('tpl-tags').value);if(tags.error){msg.textContent=tags.error;return;}
   const [name,version]=el('tpl-image').value.trim().split(':');
   const ud=el('tpl-userdata').value;
   const spec={image:{name:name||'ubuntu',version:version||'24.04'},ram_mb:+el('tpl-ram').value,cpu:+el('tpl-cpu').value,disk_mb:+el('tpl-disk').value,swap_mb:+el('tpl-swap').value,vpc_id:vpc.value,tags:tags.tags,stop_protection:el('tpl-stop').checked,delete_protection:el('tpl-delete').checked,protection_mode:ud.trim()?false:el('tpl-protection').checked,user_data:ud};
   const payload={name:el('tpl-name').value.trim(),description:el('tpl-desc').value.trim(),spec,worker_id:t?.worker_id||'',auth_method:t?.auth_method||'none',ssh_key_id:t?.ssh_key_id||''};
   save.disabled=true;msg.textContent='Saving…';
   try{if(t)await call('PUT',`/api/launch-templates/${t.id}`,payload);else await call('POST','/api/launch-templates',payload);d.close();say('templates-message','Template saved.');renderTemplates();}catch(e){msg.textContent=e.message;save.disabled=false;}
  };
  d.showModal();
 }
 function openLaunch(t){
  const grid=txt('div',null,'form-grid'),wsel=document.createElement('select');wsel.id='tpl-launch-worker';
  wsel.append(new Option('Template / automatic placement',''));
  for(const w of (typeof workers!=='undefined'?workers:[]))if(w.status==='active')wsel.append(new Option(w.hostname||w.id,w.id));
  grid.append(field('VPS name',input('tpl-launch-name',t.name.toLowerCase().replace(/[^a-z0-9-]+/g,'-').replace(/^-+|-+$/g,'').slice(0,50))),field('How many (1-10)',input('tpl-launch-count',1,'number')),field('Worker',wsel));
  const msg=txt('span','', 'message'),go=btn('Launch',null,'primary'),actions=txt('div',null,'inline-fields');actions.style.marginTop='14px';actions.append(go,msg);
  const note=txt('p','With more than one VPS, names get -1, -2, … suffixes.','muted');
  const body=document.createElement('div');body.append(grid,note,actions);
  const d=dialog('tpl-launch-dialog','Launch from '+t.name,body);
  go.onclick=async()=>{
   go.disabled=true;msg.textContent='Launching…';
   try{const r=await call('POST',`/api/launch-templates/${t.id}/launch`,{name:el('tpl-launch-name').value.trim(),count:+el('tpl-launch-count').value||1,worker_id:wsel.value});d.close();say('templates-message',`Launched ${r.created} of ${r.requested} VPS.`);if(typeof refresh==='function')refresh();}
   catch(e){const res=e.data?.results||[];msg.textContent=e.message+(res.length?` (${res.filter(x=>x.status===201).length} created)`:'');go.disabled=false;}
  };
  d.showModal();
 }

 // ---------- VPS detail: automation + stop protection ----------
 let autoID='',autoBusy=false,channelCache=[];
 function renderNetworkSummary(){
  const i=currentVPS(),n=el('detail-network-summary');if(!i||!n)return;
  const extra=(i.spec?.secondary_ips||[]).length;
  n.textContent=`Primary ${i.spec?.ip_address||'-'}${extra?` · ${extra} secondary (${i.spec.secondary_ips.join(', ')})`:''} · VPC ${i.spec?.vpc_id||'vpc-default'}. Running VPS are re-addressed live.`;
 }
 function renderStopProtection(){
  const i=currentVPS(),b=el('stop-protection-badge');if(!i||!b)return;
  const on=!!i.spec?.stop_protection;
  b.textContent=on?'Enabled':'Disabled';b.className='badge'+(on?' active':'');
  say('stop-protection-status',on?'Stop is blocked until you turn this off':'Stop is allowed');
  const t=el('stop-protection-toggle');if(t&&!t.dataset.busy)t.textContent=on?'Disable Stop Protection':'Enable Stop Protection';
 }
 async function toggleStopProtection(){
  const i=currentVPS(),t=el('stop-protection-toggle');if(!i||!t)return;
  t.dataset.busy='1';t.disabled=true;
  try{await call('POST',`/api/instances/${i.id}/stop-protection`,{enabled:!i.spec?.stop_protection});say('stop-protection-message','Saved.');if(typeof refresh==='function')await refresh();}
  catch(e){say('stop-protection-message',e.message);}
  delete t.dataset.busy;t.disabled=false;renderStopProtection();
 }
 function renderTags(i){
  const table=el('auto-tags-table');if(!table)return;
  table.replaceChildren();row(table,['Key','Value',''],true);
  const tags=i.spec?.tags||{};
  if(!Object.keys(tags).length){row(table,['No tags','','']);return;}
  for(const [k,v] of Object.entries(tags).sort())row(table,[k,v,btn('Remove',()=>saveTags(Object.fromEntries(Object.entries(tags).filter(([x])=>x!==k))),'small-btn')]);
 }
 async function saveTags(tags){
  const i=currentVPS();if(!i)return;
  try{await call('PUT',`/api/instances/${i.id}/tags`,{tags});say('auto-tags-message','Tags saved.');if(typeof refresh==='function')await refresh();renderTags(currentVPS()||i);}
  catch(e){say('auto-tags-message',e.message);}
 }
 function enabledToggle(on,onclick){const b=btn(on?'Disable':'Enable',onclick);return b;}
 async function renderSchedules(id){
  const table=el('auto-schedules-table');if(!table)return;
  let list=[];try{list=(await call('GET',`/api/instances/${id}/schedules`)).schedules||[];}catch(e){say('auto-sch-message',e.message);return;}
  table.replaceChildren();row(table,['Action','Cron (UTC)','Keep','State','Last run','Result',''],true);
  if(!list.length){row(table,['No schedules','','','','','','']);return;}
  for(const sc of list){
   const acts=txt('div',null,'inline-fields');
   acts.append(enabledToggle(sc.enabled,async()=>{try{await call('PUT',`/api/instances/${id}/schedules/${sc.id}`,{action:sc.action,cron:sc.cron,retain:sc.retain,enabled:!sc.enabled});renderSchedules(id);}catch(e){say('auto-sch-message',e.message);}}),btn('Delete',async()=>{try{await call('DELETE',`/api/instances/${id}/schedules/${sc.id}`);renderSchedules(id);}catch(e){say('auto-sch-message',e.message);}},'danger'));
   row(table,[sc.action,sc.cron,sc.action==='backup'?sc.retain:'-',sc.enabled?'enabled':'disabled',sc.last_run&&!sc.last_run.startsWith('0001')?new Date(sc.last_run).toLocaleString():'-',sc.last_result||'-',acts]);
  }
 }
 async function renderAlarms(id){
  const table=el('auto-alarms-table');if(!table)return;
  let data;try{data=await call('GET',`/api/instances/${id}/alarms`);}catch(e){say('auto-alm-message',e.message);return;}
  channelCache=data.channels||[];
  const metric=el('auto-alm-metric');
  if(metric&&!metric.options.length)metric.replaceChildren(...Object.entries(data.metrics||{}).map(([k,v])=>new Option(v,k)));
  const chSel=el('auto-alm-channels');
  if(chSel){const keep=[...chSel.selectedOptions].map(o=>o.value);chSel.replaceChildren(...channelCache.map(c=>{const o=new Option(`${c.name} (${c.type})`,c.id);o.selected=keep.includes(c.id);return o;}));chSel.title=channelCache.length?'Ctrl/Cmd-click to pick several':'No alert channels yet — add one under Health checks';}
  const names=Object.fromEntries(channelCache.map(c=>[c.id,c.name])),labels=data.metrics||{};
  table.replaceChildren();row(table,['Name','Condition','State','Value','Action','Channels','Last notice',''],true);
  const list=data.alarms||[];
  if(!list.length){row(table,['No alarms','','','','','','','']);return;}
  for(const a of list){
   const unit=a.metric.startsWith('net_')?' MB/s':'%';
   const state=txt('span',a.enabled?a.state:'DISABLED','badge'+(!a.enabled?'':a.state==='ALARM'?' revoked':a.state==='OK'?' active':' draining'));
   const acts=txt('div',null,'inline-fields');
   const body={name:a.name,metric:a.metric,op:a.op,threshold:a.threshold,minutes:a.minutes,channel_ids:a.channel_ids||[],action:a.action};
   acts.append(enabledToggle(a.enabled,async()=>{try{await call('PUT',`/api/instances/${id}/alarms/${a.id}`,{...body,enabled:!a.enabled});renderAlarms(id);}catch(e){say('auto-alm-message',e.message);}}),btn('Delete',async()=>{try{await call('DELETE',`/api/instances/${id}/alarms/${a.id}`);renderAlarms(id);}catch(e){say('auto-alm-message',e.message);}},'danger'));
   row(table,[a.name,`${labels[a.metric]||a.metric} ${a.op} ${a.threshold}${unit} for ${a.minutes} min`,state,a.state==='INSUFFICIENT_DATA'?'-':(+a.value).toFixed(1)+unit,a.action==='none'?'notify':a.action,(a.channel_ids||[]).map(c=>names[c]||c).join(', ')||'-',a.last_notice||'-',acts]);
  }
 }
 function renderClone(i){
  const c=i.clone;if(!c)return;
  const text=c.state==='RUNNING'?`Cloning with data · ${c.step}…`:c.state==='FAILED'?`Clone failed · ${c.error}`:`Clone ${c.clone_id} is ready.`;
  say('auto-clone-message',text);
 }
 async function loadAutomation(force){
  if(typeof page!=='undefined'&&page!=='details')return;
  renderStopProtection();
  const i=currentVPS();if(!i||!el('detail-automation'))return;
  renderClone(i);
  if(!force&&location.hash!=='#detail-automation')return;
  if(autoBusy)return;autoBusy=true;
  try{
   if(autoID!==i.id){autoID=i.id;['auto-tags-message','auto-sch-message','auto-alm-message','auto-clone-message'].forEach(x=>say(x,''));const m=el('auto-alm-metric');if(m)m.replaceChildren();}
   renderTags(i);await renderSchedules(i.id);await renderAlarms(i.id);
  }finally{autoBusy=false;}
 }
 async function clone(withData){
  const i=currentVPS();if(!i)return;
  const name=prompt(withData?'Name for the clone (its disk is copied; a running VPS is stopped briefly):':'Name for the clone:',`${(i.spec?.hostname||i.id).slice(0,56)}-clone`);
  if(name==null)return;
  say('auto-clone-message','Starting clone…');
  try{const r=await call('POST',`/api/instances/${i.id}/clone`,{name:name.trim(),with_data:withData});say('auto-clone-message',withData?'Cloning with data — progress shows here and in the Instances list.':`Clone ${r.instance?.id} is provisioning.`);if(typeof refresh==='function')refresh();}
  catch(e){say('auto-clone-message',e.message);}
 }
 function wire(){
  el('stop-protection-toggle')?.addEventListener('click',toggleStopProtection);
  el('auto-clone')?.addEventListener('click',()=>clone(false));
  el('auto-clone-data')?.addEventListener('click',()=>clone(true));
  el('auto-template')?.addEventListener('click',async()=>{const i=currentVPS();if(!i)return;const name=prompt('Launch template name:',`${(i.spec?.hostname||i.id)}-template`);if(name==null)return;try{const t=await call('POST',`/api/instances/${i.id}/template`,{name:name.trim()});say('auto-clone-message',`Saved launch template "${t.name}". Find it under FileVPS → Launch templates.`);}catch(e){say('auto-clone-message',e.message);}});
  el('auto-tag-add')?.addEventListener('click',()=>{const i=currentVPS();if(!i)return;const k=el('auto-tag-key').value.trim(),v=el('auto-tag-value').value.trim();if(!k){say('auto-tags-message','Enter a tag key.');return;}saveTags({...(i.spec?.tags||{}),[k]:v}).then(()=>{el('auto-tag-key').value='';el('auto-tag-value').value='';});});
  const action=el('auto-sch-action');
  action?.addEventListener('change',()=>{el('auto-sch-retain').hidden=action.value!=='backup';});
  el('auto-sch-add')?.addEventListener('click',async()=>{const i=currentVPS();if(!i)return;try{await call('POST',`/api/instances/${i.id}/schedules`,{action:action.value,cron:el('auto-sch-cron').value.trim(),retain:+el('auto-sch-retain').value||7});say('auto-sch-message','Schedule added.');el('auto-sch-cron').value='';renderSchedules(i.id);}catch(e){say('auto-sch-message',e.message);}});
  el('auto-alm-add')?.addEventListener('click',async()=>{const i=currentVPS();if(!i)return;const channels=[...(el('auto-alm-channels')?.selectedOptions||[])].map(o=>o.value);try{await call('POST',`/api/instances/${i.id}/alarms`,{name:el('auto-alm-name').value.trim(),metric:el('auto-alm-metric').value,op:el('auto-alm-op').value,threshold:+el('auto-alm-threshold').value,minutes:+el('auto-alm-minutes').value||5,action:el('auto-alm-action').value,channel_ids:channels});say('auto-alm-message','Alarm added.');el('auto-alm-name').value='';renderAlarms(i.id);}catch(e){say('auto-alm-message',e.message);}});
  el('template-new')?.addEventListener('click',()=>openTemplateEditor(null));
  el('detail-network-edit')?.addEventListener('click',()=>{const i=currentVPS();if(i&&typeof openNetworkDialog==='function')openNetworkDialog(i);});
  el('instance-create-open')?.addEventListener('click',fillTemplateSelect);
  window.addEventListener('hashchange',()=>{if(location.hash==='#detail-automation')loadAutomation(true);if(location.hash==='#instances-templates')renderTemplates();});
  if(location.hash==='#instances-templates'||el('templates-table'))renderTemplates();
  setTimeout(()=>loadAutomation(location.hash==='#detail-automation'),800);
  setInterval(()=>loadAutomation(false),10000);
  setInterval(()=>{renderStopProtection();renderNetworkSummary();},3000);
 }
 if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',wire);else wire();
})();
