(()=>{
 if(!['settings','billing'].includes(page))return;
 const cents=v=>Math.round((Number(v)||0)*100);
 const money=(value,currency='USD')=>{try{return (Number(value||0)/100).toLocaleString(undefined,{style:'currency',currency});}catch(e){return ((Number(value||0)/100).toFixed(2))+' '+(currency||'');}};
 const billingRangeMs={'30d':2592000000,'3m':7776000000,'6m':15552000000,'12m':31536000000,custom:0};
 let billingRange='30d',billingCustom={from:0,to:0};
 const when=iso=>{if(!iso)return '-';const d=new Date(iso);return Number.isNaN(d.getTime())?'-':d.toLocaleString();};
 const invoiceStatusLabel=status=>{const s=String(status||'').toLowerCase();if(s==='draft')return 'Unpaid';if(s==='paid')return 'Paid';if(s==='void'||s==='cancelled'||s==='canceled')return 'Void';return status?String(status):'Unpaid';};
 const invoiceStatusClass=status=>{const s=String(status||'').toLowerCase();if(s==='paid')return 'paid';if(s==='draft')return 'unpaid';return 'other';};
 const localInput=iso=>{if(!iso)return '';const d=new Date(iso);if(Number.isNaN(d.getTime()))return '';const p=n=>String(n).padStart(2,'0');return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;};
 const productLabel=(id,products)=>(products||[]).find(p=>p.id===id)?.label||id;
 const selected=sel=>[...sel.selectedOptions].map(o=>o.value);
 const fillSelect=(el,items,valueKey,labelFn,keep='')=>{if(!el)return;const current=keep||el.value;el.replaceChildren();items.forEach(item=>{const opt=document.createElement('option');opt.value=item[valueKey];opt.textContent=labelFn(item);el.append(opt);});if([...el.options].some(o=>o.value===current))el.value=current;};
 let pricing=null,ledger=null;

 function empty(table,headers,text){table.replaceChildren();row(table,headers,true);row(table,[text,...Array(Math.max(0,headers.length-1)).fill('')]);}
 function action(label,fn,kind='small-btn'){const b=document.createElement('button');b.type='button';b.className=kind;b.textContent=label;b.onclick=async()=>{b.disabled=true;try{await fn();}catch(e){showMessage(e.message);}finally{b.disabled=false;}};return b;}

 function planPayload(){return {id:$('pricing-plan-id').value,product:$('pricing-plan-product').value,name:$('pricing-plan-name').value.trim(),description:$('pricing-plan-description').value.trim(),currency:$('pricing-plan-currency').value.trim().toUpperCase(),monthly_cents:cents($('pricing-plan-monthly').value),hourly_cents:cents($('pricing-plan-hourly').value),setup_cents:cents($('pricing-plan-setup').value),overage_cents:cents($('pricing-plan-overage').value),cpu:Number($('pricing-plan-cpu').value)||0,ram_mb:Number($('pricing-plan-ram').value)||0,disk_mb:Number($('pricing-plan-disk').value)||0,max_instances:Number($('pricing-plan-max').value)||0,bandwidth_gb:Number($('pricing-plan-bandwidth').value)||0,visible:$('pricing-plan-visible').checked,enabled:$('pricing-plan-enabled').checked,effective_from:$('pricing-plan-effective').value};}
 function resetPlan(){const form=$('pricing-plan-form');if(!form)return;$('pricing-plan-id').value='';form.reset();$('pricing-plan-currency').value=pricing?.currency?.currency||'USD';$('pricing-plan-visible').checked=true;$('pricing-plan-enabled').checked=true;$('pricing-plan-save').textContent='Save plan';}
 function editPlan(plan){const pub=plan.published||{};$('pricing-plan-id').value=plan.id;$('pricing-plan-product').value=plan.product;$('pricing-plan-name').value=plan.name||'';$('pricing-plan-description').value=plan.description||'';$('pricing-plan-currency').value=pub.currency||'USD';$('pricing-plan-monthly').value=((pub.monthly_cents||0)/100).toFixed(2);$('pricing-plan-hourly').value=((pub.hourly_cents||0)/100).toFixed(2);$('pricing-plan-setup').value=((pub.setup_cents||0)/100).toFixed(2);$('pricing-plan-overage').value=((pub.overage_cents||0)/100).toFixed(2);$('pricing-plan-cpu').value=pub.cpu||0;$('pricing-plan-ram').value=pub.ram_mb||0;$('pricing-plan-disk').value=pub.disk_mb||0;$('pricing-plan-max').value=pub.max_instances||0;$('pricing-plan-bandwidth').value=pub.bandwidth_gb||0;$('pricing-plan-effective').value=localInput(plan.pending?.effective_from||'');$('pricing-plan-visible').checked=!!plan.visible;$('pricing-plan-enabled').checked=!!plan.enabled;$('pricing-plan-save').textContent='Update plan';$('pricing-plan-name').focus();}
 function renderPlans(){const table=$('pricing-plan-table');if(!table)return;const products=pricing.products||[];fillSelect($('pricing-plan-product'),products,'id',p=>p.label);table.replaceChildren();row(table,['Plan','Product','Published price','Pending','Allocation','Status','Subscriptions','Actions'],true);if(!pricing.plans.length){row(table,['No catalog plans yet.','','','','','','','']);return;}for(const plan of pricing.plans){const pub=plan.published||{},pending=plan.pending,actions=document.createElement('div');actions.className='row-actions';actions.append(action('Edit',()=>editPlan(plan)),action(plan.enabled?'Disable':'Enable',async()=>{await api('POST',`/api/pricing/plans/${plan.id}/enable`,{enabled:!plan.enabled});$('pricing-plan-message').textContent=plan.enabled?'Plan disabled for new subscriptions.':'Plan enabled.';await loadPricing();}));row(table,[`${plan.name}${plan.description?' · '+plan.description:''}`,productLabel(plan.product,products),`${money(pub.monthly_cents,pub.currency)} / mo · ${money(pub.hourly_cents,pub.currency)} / hr`,pending?`${money(pending.monthly_cents,pending.currency)} from ${when(pending.effective_from)}`:'-',`${pub.cpu||0} CPU · ${pub.ram_mb||0} MB RAM · ${pub.disk_mb||0} MB SSD`,`${plan.enabled?'Enabled':'Disabled'}${plan.visible?' · visible':' · hidden'}`,plan.active_subscriptions||0,actions]);}}
 function moneyInput(item,field,centsKey){const el=document.createElement('input');el.type='number';el.min='0';el.step='0.01';el.value=((item[centsKey]||0)/100).toFixed(2);el.dataset.resource=item.resource;el.dataset.field=field;return el;}
 const resourceLabels={cpu:'vCPU',ram:'RAM',ssd:'SSD',transfer:'Transfer',backup:'Backup',ipv4:'IPv4',volume:'Volume',efs:'EFS',s3:'S3',lb:'Load balancer',cks:'CKS',kubernetes:'CKS',redis:'Redis Cluster','redis-cluster':'Redis Cluster',docker:'Docker',app:'Application'};
 const kindLabels={cks:'CKS',kubernetes:'CKS',redis:'Redis Cluster','redis-cluster':'Redis Cluster',docker:'Docker','docker-compose':'Docker Compose','docker-volume':'Docker volume','docker-backup':'Docker backup','load-balancer':'Load balancer'};
 function renderResources(){const table=$('pricing-resource-table');if(!table)return;if($('pricing-resource-tier'))$('pricing-resource-tier').value=pricing.currency?.default_tier||'standard';table.replaceChildren();row(table,['Resource','Unit','Std monthly','Std hourly','Low-cost monthly','Low-cost hourly','Currency','Enabled'],true);for(const item of pricing.resources||[]){const unit=document.createElement('input');unit.value=item.unit;unit.dataset.resource=item.resource;unit.dataset.field='unit';const currency=document.createElement('input');currency.maxLength=3;currency.value=item.currency||pricing.currency?.currency||'USD';currency.dataset.resource=item.resource;currency.dataset.field='currency';const enabled=document.createElement('input');enabled.type='checkbox';enabled.checked=!!item.enabled;enabled.dataset.resource=item.resource;enabled.dataset.field='enabled';row(table,[item.label||resourceLabels[item.resource]||item.resource,unit,moneyInput(item,'monthly','monthly_cents'),moneyInput(item,'hourly','hourly_cents'),moneyInput(item,'low-monthly','lowcost_monthly_cents'),moneyInput(item,'low-hourly','lowcost_hourly_cents'),currency,enabled]);}}
 function renderDiscounts(){const table=$('pricing-discount-table'),sel=$('pricing-discount-applies');if(!table)return;if(sel&&!sel.options.length)(pricing.products||[]).forEach(p=>sel.add(new Option(p.label,p.id)));table.replaceChildren();row(table,['Name','Code','Offer','Applies','Window','Status','Actions'],true);if(!pricing.discounts.length){row(table,['No promotions yet.','','','','','','']);return;}for(const item of pricing.discounts){const actions=document.createElement('div');actions.className='row-actions';actions.append(action('Edit',()=>{$('pricing-discount-id').value=item.id;$('pricing-discount-name').value=item.name;$('pricing-discount-code').value=item.code;$('pricing-discount-percent').value=item.percent||0;$('pricing-discount-amount').value=((item.amount_cents||0)/100).toFixed(2);$('pricing-discount-currency').value=item.currency;$('pricing-discount-starts').value=localInput(item.starts);$('pricing-discount-ends').value=localInput(item.ends);$('pricing-discount-enabled').checked=!!item.enabled;[...$('pricing-discount-applies').options].forEach(o=>o.selected=(item.applies_to||[]).includes(o.value));}),action(item.enabled?'Disable':'Enable',async()=>{await api('POST',`/api/pricing/discounts/${item.id}/enable`,{enabled:!item.enabled});await loadPricing();}));row(table,[item.name,item.code,item.percent?item.percent+'%':money(item.amount_cents,item.currency),(item.applies_to||[]).map(id=>productLabel(id,pricing.products)).join(', ')||'All listed later',`${when(item.starts)} → ${when(item.ends)}`,item.enabled?'Enabled':'Disabled',actions]);}}
 function renderGateway(){if(!$('pricing-gateway-form')||!pricing.gateway)return;$('pricing-gateway-provider').value=pricing.gateway.provider||'none';$('pricing-gateway-publishable').value=pricing.gateway.publishable_key||'';$('pricing-gateway-secret').value='';$('pricing-gateway-enabled').checked=!!pricing.gateway.enabled;$('pricing-gateway-secret-note').textContent=pricing.gateway.secret_configured?'A secret is stored on the controller. Leave blank to keep it. Card charges are not processed.':'The secret is stored on the controller and never returned. Card charges are not processed.';}
 function renderCurrency(){if(!$('pricing-currency-form')||!pricing.currency)return;$('pricing-currency-code').value=pricing.currency.currency||'USD';$('pricing-currency-tax-name').value=pricing.currency.tax_name||'VAT';$('pricing-currency-tax').value=pricing.currency.tax_percent!=null&&pricing.currency.tax_percent!==''?pricing.currency.tax_percent:15;if($('pricing-currency-bdt'))$('pricing-currency-bdt').value=pricing.currency.bdt_per_usd||122;if($('pricing-invoice-company'))$('pricing-invoice-company').value=pricing.currency.invoice_company||'';if($('pricing-invoice-from'))$('pricing-invoice-from').value=pricing.currency.invoice_from||'';if($('pricing-invoice-email'))$('pricing-invoice-email').value=pricing.currency.invoice_email||'';if($('pricing-invoice-logo'))$('pricing-invoice-logo').value=pricing.currency.invoice_logo||'';if($('pricing-invoice-footer'))$('pricing-invoice-footer').value=pricing.currency.invoice_footer||'';if($('pricing-invoice-notes'))$('pricing-invoice-notes').value=pricing.currency.invoice_notes||'';}
 function renderNotify(){if(!$('pricing-notify-form')||!pricing.notifications)return;$('pricing-notify-invoice').checked=!!pricing.notifications.invoice_issued;$('pricing-notify-failed').checked=!!pricing.notifications.payment_failed;$('pricing-notify-expiring').checked=!!pricing.notifications.subscription_expiring;}

 async function loadPricing(){if(page!=='settings')return;if(cfMe&&cfMe.kind!=='admin')return;pricing=await api('GET','/api/pricing');renderPlans();renderResources();renderDiscounts();renderGateway();renderCurrency();renderNotify();}

 function canManageBilling(){return !!(ledger?.can_manage||(cfMe&&(cfMe.kind==='admin'||cfMe.kind==='partner')));}
 function accountLabel(id){if(!id)return '-';const acc=(ledger.accounts||[]).find(a=>a.id===id);if(!acc)return id;const kind=acc.kind==='partner'?'Partner':'Client';return `${acc.name} · ${kind}${acc.email?' · '+acc.email:''}`;}
 function ownerLabel(id){const named=accountLabel(id);return named===id?id:named;}
 function billingOwner(){return $('billing-owner-filter')?.value||'';}
 function filteredInvoices(){const owner=billingOwner();return (ledger.invoices||[]).filter(i=>!owner||i.owner===owner);}
 function fillAccountSelects(){const accounts=ledger.accounts||[];const fill=(el,placeholder)=>{if(!el||el.tagName!=='SELECT')return;const current=el.value;el.replaceChildren(new Option(placeholder||'Select client…',''));accounts.forEach(a=>el.add(new Option(accountLabel(a.id),a.id)));if([...el.options].some(o=>o.value===current))el.value=current;};
  fill($('billing-invoice-owner'),'Select client…');
  fill($('billing-wallet-owner'),'Select client…');
  fill($('billing-subscription-owner'),'Select client…');
 }
 function fillOwnerFilter(){const sel=$('billing-owner-filter');if(!sel)return;const current=sel.value;const ids=new Set((ledger.accounts||[]).map(a=>a.id));
  (ledger.invoices||[]).concat(ledger.subscriptions||[]).concat(ledger.inventory||[]).concat(ledger.due?.sessions||[]).forEach(x=>{if(x.owner)ids.add(x.owner);});
  const owners=[...ids].sort((a,b)=>ownerLabel(a).localeCompare(ownerLabel(b)));
  sel.replaceChildren(new Option('All clients',''));
  owners.forEach(o=>sel.add(new Option(ownerLabel(o),o)));
  if([...sel.options].some(o=>o.value===current))sel.value=current;
 }
 function applyBillingRole(){const manage=canManageBilling();document.querySelectorAll('[data-billing-manage]').forEach(el=>{el.hidden=!manage;});
  const lead=$('billing-lead');if(lead){if(cfMe?.kind==='admin')lead.innerHTML='Create invoices for client accounts (Users → client roots). Catalog prices live in <a href="/settings#settings-pricing">Settings → Pricing &amp; Plans</a>.';else if(cfMe?.kind==='partner')lead.textContent='Invoice due usage and create unpaid invoices for your client accounts.';else lead.textContent='Your account due bill, invoices, and payment history.';}
  const note=$('billing-invoices-note');if(note)note.textContent=manage?'Pick a client account, then create an unpaid invoice. Clients see invoices billed to their account.':'Invoices billed to your account. Download PDF or open details below.';
 }
 function filteredInventory(){const owner=billingOwner();return (ledger.inventory||[]).filter(i=>!owner||i.owner===owner);}
 function filteredDue(){const owner=billingOwner();return (ledger.due?.sessions||[]).filter(s=>!owner||s.owner===owner);}
 function filteredSubscriptions(){const owner=billingOwner();return (ledger.subscriptions||[]).filter(s=>!owner||s.owner===owner);}
 function filteredRefunds(){const owner=billingOwner();return (ledger.refunds||[]).filter(r=>!owner||r.owner===owner);}
 function renderOverview(){const box=$('billing-overview-stats');if(!box)return;const o=ledger.overview||{},live=filteredInventory(),due=filteredDue(),invoices=filteredInvoices(),subs=filteredSubscriptions(),refunds=filteredRefunds();const dueUSD=due.reduce((n,s)=>n+(Number(s.due_cents)||0),0);const paid=invoices.filter(i=>i.status==='paid'),unpaid=invoices.filter(i=>i.status==='draft'),active=subs.filter(s=>s.status==='active');const usd=paid.reduce((n,i)=>n+(Number(i.usd_cents)||0),0),bdt=paid.reduce((n,i)=>n+(Number(i.bdt_cents)||0),0),liveUSD=live.reduce((n,i)=>n+(Number(i.usd_cents)||0),0),liveBDT=live.reduce((n,i)=>n+(Number(i.bdt_cents)||0),0);const scope=canManageBilling()?(billingOwner()?('Client · '+ownerLabel(billingOwner())):'All visible clients'):('Your account'+(cfMe?.account_id?' · '+cfMe.account_id:''));$('billing-overview-note').textContent=(canManageBilling()? (o.note||'Totals from recorded billing activity.') : 'Totals for your account only.')+' · '+scope;box.replaceChildren();[['Active subscriptions',active.length],['Unpaid invoices',unpaid.length],['Paid invoices',paid.length],['Paid USD',money(usd,'USD')],['Paid BDT',money(bdt,'BDT')],['Live resources',live.length],['Live USD',money(liveUSD,'USD')],['Live BDT',money(liveBDT,'BDT')],['Due bill',money(dueUSD,'USD')],['Refunds',refunds.length]].forEach(([label,value])=>{const card=document.createElement('div');card.className='stat-card';card.innerHTML=`<span class="stat-label">${label}</span><strong class="stat-value">${value??0}</strong><small class="stat-note">${o.gateway?.charges_processed?'Gateway charges live':'No card charges processed'}</small>`;box.append(card);});if(typeof window.enhanceStatWaves==='function')requestAnimationFrame(()=>window.enhanceStatWaves());}
 function renderDue(){const table=$('billing-due-table'),stats=$('billing-due-stats');if(!table)return;if($('billing-due-note')&&ledger.due?.note)$('billing-due-note').textContent=ledger.due.note;const sessions=filteredDue(),dueCents=sessions.reduce((n,s)=>n+(Number(s.due_cents)||0),0),fx=Number(ledger.overview?.currency?.bdt_per_usd)||122;if(stats){stats.replaceChildren();[['Due USD',money(dueCents,'USD')],['Due BDT',money(Math.round(dueCents*fx),'BDT')],['Sessions',sessions.length]].forEach(([label,value])=>{const card=document.createElement('div');card.className='stat-card';card.innerHTML=`<span>${label}</span><strong>${value??0}</strong><small>Hourly meter</small>`;stats.append(card);});}table.replaceChildren();row(table,['Resource','ID','Kind','Worker','Owner','Tier','Minutes','Status','Due USD','Due BDT'],true);if(!sessions.length){row(table,['No hourly usage due yet. Enable Standard or Low-cost hourly rates in Resource Pricing.','','','','','','','','','']);return;}sessions.forEach(s=>row(table,[s.name||'-',s.resource_id||'-',s.kind||'-',s.worker_name||s.worker_id||'-',ownerLabel(s.owner),s.tier||'standard',String(s.minutes||0),s.deleted?'Deleted':(s.ended?'Closed':'Running'),money(s.due_cents,'USD'),money(Math.round((Number(s.due_cents)||0)*fx),'BDT')]));}
 function inventoryByID(id){return (ledger.inventory||[]).find(i=>i.id===id);}
 function selectedInventoryItems(){
  const table=$('billing-inventory-table');if(!table)return [];
  return [...table.rows].filter(tr=>{
   if(tr.querySelector('th'))return false;
   const box=tr.querySelector('td.table-select input');
   return box&&box.checked&&!tr.hidden;
  }).map(tr=>{
   const id=tr.dataset.resourceId||[...tr.cells].map(c=>c.textContent.trim()).find(t=>/^(vps|vol|bak|dbp|efs|lb|app|cks|rds|dkr|cmp)-/i.test(t))||'';
   return inventoryByID(id);
  }).filter(Boolean);
 }
 let inventoryInvoiceBusy=false;
 async function createInvoicesForItems(items,msgEl){
  const selected=selectedInventoryItems();
  if(selected.length>1&&items.length===1&&selected.some(s=>s.id===items[0]?.id))items=selected;
  const billable=items.filter(i=>i&&i.owner&&Number(i.amount_cents)>0);
  if(!billable.length){
   if(msgEl)msgEl.textContent='Select one or more billable resources (owner + amount > 0).';
   return;
  }
  if(inventoryInvoiceBusy)return;
  inventoryInvoiceBusy=true;
  try{
   const byOwner={};
   billable.forEach(i=>{(byOwner[i.owner]||=[]).push(i);});
   const owners=Object.keys(byOwner);
   if(msgEl)msgEl.textContent=`Creating ${owners.length} invoice(s) for ${billable.length} resource(s)…`;
   const created=[];
   for(const owner of owners){
    const group=byOwner[owner];
    const centsOf=v=>Math.round(Number(v)||0);
    const payload={
     owner,
     description:group.length===1?`${group[0].name||group[0].id} ${group[0].kind}`:`${group.length} live resources`,
     amount_cents:group.reduce((n,i)=>n+centsOf(i.amount_cents),0),
     resource_id:group.length===1?group[0].id:'',
     product:group.length===1?(group[0].product||''):'',
     items:group.map(i=>({
      resource_id:String(i.id||''),
      resource_name:String(i.name||i.id||''),
      product:String(i.product||''),
      description:`${i.name||i.id} · ${kindLabels[i.kind]||i.kind}`,
      amount_cents:centsOf(i.amount_cents),
      worker_id:String(i.worker_id||''),
      worker_name:String(i.worker_name||'')
     }))
    };
    const out=await api('POST','/api/billing/invoices',payload);
    if(out?.invoice?.id)created.push(out.invoice.id);
   }
   if(msgEl)msgEl.textContent=`Created ${created.length} unpaid invoice(s): ${created.join(', ')}`;
   await loadBilling();
  }finally{inventoryInvoiceBusy=false;}
 }
 function renderInventory(){
  const table=$('billing-inventory-table');if(!table)return;table.replaceChildren();
  row(table,['Kind','Name','ID','Worker','State','Owner','Usage','USD','BDT','Actions'],true);
  const items=filteredInventory();
  if(!items.length){row(table,['No live VPS, CKS clusters, Redis clusters, Docker apps, load balancers, apps or storage to bill.','','','','','','','','','']);return;}
  for(const item of items){
   const usage=(item.lines||[]).map(l=>(l.usage_type||'')+' '+(l.quantity||1)+' '+(l.unit||'')).join(' · ')||(item.storage_only?'storage only':'-');
   const actions=document.createElement('div');actions.className='row-actions';
   if(canManageBilling()&&item.amount_cents>0&&item.owner)actions.append(action('Create invoice',async()=>{
    try{await createInvoicesForItems([item],$('billing-inventory-message'));}
    catch(e){$('billing-inventory-message').textContent=e.message;}
   }));
   row(table,[kindLabels[item.kind]||item.kind,item.name||'-',item.id,item.worker_name||item.worker_id||'-',item.state||'-',ownerLabel(item.owner),item.note?item.note+' · '+usage:usage,money(item.usd_cents,'USD'),money(item.bdt_cents,'BDT'),actions]);
   const tr=table.rows[table.rows.length-1];
   if(tr&&!tr.querySelector('th'))tr.dataset.resourceId=item.id||'';
  }
 }
 async function downloadInvoicePDF(id){const r=await fetch(`/api/billing/invoices/${encodeURIComponent(id)}/pdf`,{credentials:'include',cache:'no-store'});if(!r.ok){let err=r.status;try{err=(await r.json()).error||err;}catch(e){}throw new Error(err);}const blob=await r.blob(),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=id+'.pdf';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
 function openInvoiceDetail(inv){
  const panel=$('billing-invoice-detail');if(!panel)return;
  panel.hidden=false;panel.dataset.invoiceId=inv.id;
  const statusLabel=invoiceStatusLabel(inv.status),statusCls=invoiceStatusClass(inv.status);
  const total=Number(inv.amount_cents||0)+Number(inv.tax_cents||0);
  $('billing-invoice-detail-title').textContent=inv.id;
  if($('billing-invoice-detail-sub'))$('billing-invoice-detail-sub').textContent=`Issued ${when(inv.created)}${inv.period_start?` · Service ${when(inv.period_start)} → ${when(inv.period_end)}`:''}`;
  const statusEl=$('billing-invoice-detail-status');
  if(statusEl){statusEl.textContent=statusLabel;statusEl.className='smart-invoice-status '+statusCls;}
  const summary=$('billing-invoice-detail-summary');summary.replaceChildren();
  [['Invoice number',inv.id],['Invoice date',when(inv.created)],['Status',statusLabel],['Resource',inv.resource_id||'-'],['Product',inv.product||'-'],['FX',inv.fx_bdt_per_usd?inv.fx_bdt_per_usd+' BDT / USD':'-']].forEach(([k,v])=>summary.append(meta(k,v)));
  const billto=$('billing-invoice-detail-billto');
  if(billto){
   billto.replaceChildren();
   const k=document.createElement('div');k.className='smart-invoice-kicker';k.textContent='Bill to';
   const strong=document.createElement('strong');strong.textContent=ownerLabel(inv.owner);
   const p=document.createElement('p');p.textContent=(inv.description||'CloFix Cloud service')+(inv.subscription_id?' · Subscription '+inv.subscription_id:'');
   billto.append(k,strong,p);
  }
  const lines=$('billing-invoice-detail-lines');
  row(lines,['Description','Resource','Qty','Unit price','Amount','USD','BDT'],true);
  const items=inv.lines||[];
  if(!items.length)row(lines,[inv.description||'CloFix Cloud service',inv.resource_id||'-','1',money(inv.amount_cents,inv.currency),money(inv.amount_cents,inv.currency),money(inv.usd_cents,'USD'),money(inv.bdt_cents,'BDT')]);
  else items.forEach(line=>row(lines,[line.description||'-',line.resource_id||line.usage_type||'-',String(line.quantity||1)+(line.unit?' '+line.unit:''),money(line.unit_cents,inv.currency),money(line.amount_cents,inv.currency),money(line.usd_cents,'USD'),money(line.bdt_cents,'BDT')]));
  const totals=$('billing-invoice-detail-totals');
  if(totals){
   totals.innerHTML=`
    <div><span>Subtotal</span><strong>${money(inv.amount_cents,inv.currency)}</strong></div>
    <div><span>Tax</span><strong>${money(inv.tax_cents,inv.currency)}</strong></div>
    <div class="smart-invoice-total"><span>Total</span><strong>${money(total,inv.currency)}</strong></div>
    <div class="smart-invoice-fx"><span>USD / BDT</span><strong>${money(inv.usd_cents,'USD')} · ${money(inv.bdt_cents,'BDT')}</strong></div>`;
  }
  const notes=$('billing-invoice-detail-notes');
  if(notes){
   const bits=['Standard CloFix Cloud invoice.','Card charges are not processed in this version.'];
   if(String(inv.status||'').toLowerCase()==='draft')bits.push('Unpaid invoices are bookkeeping records until a payment is recorded.');
   if(inv.paid)bits.push('Paid on '+when(inv.paid)+'.');
   notes.replaceChildren();
   const k=document.createElement('div');k.className='smart-invoice-kicker';k.textContent='Notes';
   const p=document.createElement('p');p.textContent=bits.join(' ');
   notes.append(k,p);
  }
  panel.scrollIntoView({behavior:'smooth',block:'start'});
 }
 function renderInvoices(){const table=$('billing-invoice-table');if(!table)return;fillSelect($('billing-invoice-subscription'),[{id:'',name:'Manual amount'},...(ledger.subscriptions||[])],'id',s=>s.id?`${ownerLabel(s.owner)} · ${s.plan_name} · ${money(s.monthly_cents,s.currency)}`:'Manual amount');table.replaceChildren();row(table,['Invoice','Client','Resource','Description','Amount','USD','BDT','Status','Created','Actions'],true);const invoices=filteredInvoices();if(!invoices.length){row(table,['No invoices yet.','','','','','','','','','']);return;}for(const inv of invoices){const id=document.createElement('button');id.className='id-link';id.type='button';id.textContent=inv.id;id.onclick=()=>openInvoiceDetail(inv);const status=document.createElement('span');status.className='badge smart-invoice-badge '+invoiceStatusClass(inv.status);status.textContent=invoiceStatusLabel(inv.status);const actions=document.createElement('div');actions.className='row-actions';actions.append(action('Open invoice',async()=>openInvoiceDetail(inv)),action('Download PDF',async()=>{await downloadInvoicePDF(inv.id);$('billing-invoice-message').textContent='Invoice PDF downloaded.';}));if(canManageBilling()&&inv.status==='draft')actions.append(action('Record payment',async()=>{await api('POST','/api/billing/payments',{invoice_id:inv.id,method:'manual'});$('billing-invoice-message').textContent='Manual payment recorded. No card was charged.';await loadBilling();}));row(table,[id,ownerLabel(inv.owner),inv.resource_id||'-',inv.description,money(inv.amount_cents+inv.tax_cents,inv.currency),money(inv.usd_cents,'USD'),money(inv.bdt_cents,'BDT'),status,when(inv.created),actions]);}}
 function renderWallets(){const table=$('billing-wallet-table');if(!table)return;fillSelect($('billing-credit-wallet'),ledger.wallets||[],'id',w=>`${ownerLabel(w.owner)} · ${money(w.balance_cents,w.currency)}`);table.replaceChildren();row(table,['Wallet','Client','Balance','Updated'],true);if(!ledger.wallets.length){row(table,['No wallets yet.','','','']);return;}for(const w of ledger.wallets)row(table,[w.id,ownerLabel(w.owner),money(w.balance_cents,w.currency),when(w.updated)]);}
 const paymentProviders=[{id:'bkash',label:'bKash'},{id:'nagad',label:'Nagad'},{id:'sslcommerz',label:'SSLCOMMERZ'},{id:'stripe',label:'Stripe'}];
 function renderProviders(){const table=$('billing-provider-table');if(!table)return;const g=ledger.overview?.gateway||{};table.replaceChildren();row(table,['Provider','Status','Secret','Actions'],true);paymentProviders.forEach(p=>{const active=g.enabled&&g.provider===p.id;const status=active?'Active':(g.provider===p.id?'Configured · disabled':'Not selected');const actions=document.createElement('div');actions.className='row-actions';actions.append(action('Configure',()=>{location.href='/settings#settings-gateway';}));if(active)$('billing-checkout-provider').value=p.id;row(table,[p.label,status,g.provider===p.id&&g.secret_configured?'Stored':'-',actions]);});fillSelect($('billing-checkout-invoice'),[{id:'',name:'Wallet top-up'},...(ledger.invoices||[]).filter(i=>i.status==='draft')],'id',i=>i.id?`${i.id} · ${i.owner} · ${money(i.amount_cents+i.tax_cents,i.currency)}`:'Wallet top-up');fillSelect($('billing-checkout-wallet'),[{id:'',owner:'None'},...(ledger.wallets||[])],'id',w=>w.id?`${w.owner} · ${money(w.balance_cents,w.currency)}`:'None');}
 function renderPayments(){const table=$('billing-payment-table');if(!table)return;fillSelect($('billing-payment-invoice'),(ledger.invoices||[]).filter(i=>i.status==='draft'),'id',i=>`${i.id} · ${ownerLabel(i.owner)} · ${money(i.amount_cents+i.tax_cents,i.currency)}`);table.replaceChildren();row(table,['Payment','Invoice','Client','Amount','Method','Status','Created'],true);if(!ledger.payments.length){row(table,['No payments recorded.','','','','','','']);return;}for(const p of ledger.payments)row(table,[p.id,p.invoice_id||'-',ownerLabel(p.owner),money(p.amount_cents,p.currency),p.method,p.status,when(p.created)]);}
 function renderSubscriptions(){const table=$('billing-subscription-table');if(!table)return;fillSelect($('billing-subscription-plan'),ledger.plans||[],'id',p=>`${p.name} · ${productLabel(p.product,ledger.products)} · ${money(p.published?.monthly_cents,p.published?.currency)}`);table.replaceChildren();row(table,['Subscription','Client','Plan','Snapshotted price','Resource','Status','Started','Actions'],true);if(!ledger.subscriptions.length){row(table,['No subscriptions yet.','','','','','','','']);return;}for(const sub of ledger.subscriptions){const actions=document.createElement('div');actions.className='row-actions';if(canManageBilling()&&sub.status==='active')actions.append(action('Cancel',async()=>{if(!confirm('Cancel subscription '+sub.id+'? The snapshotted price is kept for history.'))return;await api('POST',`/api/billing/subscriptions/${sub.id}/cancel`);await loadBilling();},'danger small-btn'));row(table,[sub.id,ownerLabel(sub.owner),sub.plan_name,`${money(sub.monthly_cents,sub.currency)} / mo`,sub.resource_id||'-',sub.status,when(sub.started),actions]);}}
 function renderRefunds(){const refunds=$('billing-refund-table'),credits=$('billing-credit-table');if(!refunds)return;fillSelect($('billing-refund-invoice'),(ledger.invoices||[]).filter(i=>i.status==='paid'),'id',i=>`${i.id} · ${i.owner} · ${money(i.amount_cents+i.tax_cents,i.currency)}`);refunds.replaceChildren();row(refunds,['Refund','Invoice','Owner','Amount','Wallet credit','Created'],true);if(!ledger.refunds.length)row(refunds,['No refunds yet.','','','','','']);else for(const item of ledger.refunds)row(refunds,[item.id,item.invoice_id,item.owner,money(item.amount_cents,item.currency),item.credit_wallet?'Yes':'No',when(item.created)]);credits.replaceChildren();row(credits,['Credit','Wallet','Owner','Amount','Reason','Created'],true);if(!ledger.credits.length)row(credits,['No credits yet.','','','','','']);else for(const item of ledger.credits)row(credits,[item.id,item.wallet_id,item.owner,money(item.amount_cents,item.currency),item.reason,when(item.created)]);}
 function billingWindow(){if(billingRange==='custom'&&billingCustom.from&&billingCustom.to)return {from:Math.min(billingCustom.from,billingCustom.to),to:Math.max(billingCustom.from,billingCustom.to)};return {from:Date.now()-(billingRangeMs[billingRange]||billingRangeMs['12m']),to:Date.now()};}
 function drawBillingBars(svgID,rows,valueKey,currentID,format){
  const svg=$(svgID);if(!svg)return;svg.replaceChildren();
  const W=640,H=220,left=54,right=16,top=16,bottom=40,plotW=W-left-right,plotH=H-top-bottom;
  const axis=(v)=>{const n=Math.abs(v);if(n>=100000000)return (v/100000000).toFixed(1)+'M';if(n>=100000)return (v/100000).toFixed(1)+'k';if(n>=100)return String(Math.round(v/100));return (v/100).toFixed(2);};
  if(!rows.length){
   const t=document.createElementNS('http://www.w3.org/2000/svg','text');
   t.setAttribute('x',W/2);t.setAttribute('y',H/2);t.setAttribute('text-anchor','middle');t.setAttribute('class','chart-empty');
   t.textContent='Waiting for paid invoices…';svg.append(t);
   if(currentID&&$(currentID))$(currentID).textContent='-';
   return;
  }
  const maxValue=Math.max(1,...rows.map(r=>Number(r[valueKey])||0))*1.18;
  const plot=document.createElementNS('http://www.w3.org/2000/svg','rect');
  plot.setAttribute('x',left);plot.setAttribute('y',top);plot.setAttribute('width',plotW);plot.setAttribute('height',plotH);plot.setAttribute('rx','10');plot.setAttribute('class','chart-plot');
  svg.append(plot);
  for(let n=0;n<=4;n++){
   const val=maxValue*n/4,yy=top+plotH-(val/maxValue)*plotH;
   const line=document.createElementNS('http://www.w3.org/2000/svg','line');
   line.setAttribute('x1',left);line.setAttribute('y1',yy);line.setAttribute('x2',W-right);line.setAttribute('y2',yy);line.setAttribute('class','chart-gridline');
   svg.append(line);
   const lab=document.createElementNS('http://www.w3.org/2000/svg','text');
   lab.setAttribute('x',left-8);lab.setAttribute('y',yy+3);lab.setAttribute('text-anchor','end');lab.setAttribute('class','chart-axis');
   lab.textContent=axis(val);svg.append(lab);
  }
  const barW=Math.max(10,Math.min(42,plotW/rows.length*0.58));
  rows.forEach((r,i)=>{
   const v=Number(r[valueKey])||0,h=v/maxValue*plotH,x=left+(i+0.5)*plotW/rows.length-barW/2,y=top+plotH-h;
   const rect=document.createElementNS('http://www.w3.org/2000/svg','rect');
   rect.setAttribute('x',x);rect.setAttribute('y',y);rect.setAttribute('width',barW);rect.setAttribute('height',Math.max(2,h));rect.setAttribute('rx','5');rect.setAttribute('fill','#43d6c5');
   const title=document.createElementNS('http://www.w3.org/2000/svg','title');title.textContent=(r.label||'')+': '+(format?format(v):v);rect.append(title);svg.append(rect);
   const lab=document.createElementNS('http://www.w3.org/2000/svg','text');
   lab.setAttribute('x',x+barW/2);lab.setAttribute('y',H-12);lab.setAttribute('text-anchor','middle');lab.setAttribute('class','chart-axis');
   lab.textContent=String(r.label||'').slice(0,10);svg.append(lab);
  });
  if(currentID&&$(currentID)){
   const total=rows.reduce((n,r)=>n+(Number(r[valueKey])||0),0);
   $(currentID).textContent=format?format(total):String(total);
  }
 }
 function renderAnalysis(){
  const table=$('billing-resource-table');
  const w=billingWindow(),paid=filteredInvoices().filter(i=>{const t=Date.parse(i.paid||i.created);return i.status==='paid'&&Number.isFinite(t)&&t>=w.from&&t<=w.to;}),monthMap={};
  paid.forEach(i=>{const d=new Date(i.paid||i.created),key=d.getUTCFullYear()+'-'+String(d.getUTCMonth()+1).padStart(2,'0');if(!monthMap[key])monthMap[key]={label:key.slice(2),usd:0,bdt:0};monthMap[key].usd+=Number(i.usd_cents)||0;monthMap[key].bdt+=Number(i.bdt_cents)||0;});
  const months=Object.keys(monthMap).sort().map(k=>monthMap[k]);
  drawBillingBars('chart-billing-month',months,'usd','chart-billing-month-current',v=>money(v,'USD'));
  const resMap={};
  paid.forEach(i=>{(i.lines&&i.lines.length?i.lines:[{resource_id:i.resource_id,product:i.product,usage_type:'monthly',usd_cents:i.usd_cents,bdt_cents:i.bdt_cents}]).forEach(l=>{const key=(i.owner||'')+'|'+(l.resource_id||i.resource_id||'')+'|'+(l.usage_type||'monthly');if(!resMap[key])resMap[key]={owner:i.owner,label:(l.resource_name||l.resource_id||i.resource_id||l.usage_type||i.product||'item').toString(),resource_id:l.resource_id||i.resource_id||'',product:l.product||i.product||'',usage_type:l.usage_type||'monthly',usd:0,bdt:0};resMap[key].usd+=Number(l.usd_cents)||0;resMap[key].bdt+=Number(l.bdt_cents)||0;});});
  const resources=Object.values(resMap).sort((a,b)=>b.usd-a.usd);
  drawBillingBars('chart-billing-resource',resources.slice(0,12),'usd','chart-billing-resource-current',v=>money(v,'USD'));
  if(!table)return;
  table.replaceChildren();row(table,['Client','Resource','Product','Usage','USD','BDT'],true);
  if(!resources.length){row(table,['No paid resource charges in this range.','','','','','']);return;}
  resources.forEach(r=>row(table,[r.owner,r.resource_id||'-',r.product||'-',r.usage_type||'-',money(r.usd,'USD'),money(r.bdt,'BDT')]));
 }
 function renderReports(){const table=$('billing-report-table');if(!table)return;$('billing-report-note').textContent=ledger.reports?.note||'';table.replaceChildren();row(table,['Currency','Paid','Refunded','Net','USD','BDT'],true);const rows=ledger.reports?.currencies||[];if(!rows.length){row(table,['No paid invoices yet.','','','','','']);return;}for(const item of rows)row(table,[item.currency,money(item.paid_cents,item.currency),money(item.refunded_cents,item.currency),money(item.net_cents,item.currency),money(ledger.reports.usd_cents,'USD'),money(ledger.reports.bdt_cents,'BDT')]);}

 async function loadBilling(){if(page!=='billing')return;if(typeof ensureSession==='function')await ensureSession();ledger=await api('GET','/api/billing');applyBillingRole();fillAccountSelects();fillOwnerFilter();renderOverview();renderInventory();renderDue();renderAnalysis();renderInvoices();renderWallets();renderProviders();renderPayments();renderSubscriptions();renderRefunds();renderReports();}
 window.cfPageRefreshers=window.cfPageRefreshers||{};
 window.cfPageRefreshers.billing=()=>loadBilling();

 $('pricing-plan-reset')?.addEventListener('click',resetPlan);
 $('pricing-plan-form')?.addEventListener('submit',async e=>{e.preventDefault();const msg=$('pricing-plan-message'),body=planPayload();try{await api(body.id?'PUT':'POST',body.id?`/api/pricing/plans/${body.id}`:'/api/pricing/plans',body);msg.textContent=body.id?'Catalog plan updated. Active subscriptions keep their snapshot price.':'Catalog plan created.';resetPlan();await loadPricing();}catch(err){msg.textContent=err.message;}});
 $('pricing-resource-form')?.addEventListener('submit',async e=>{e.preventDefault();const msg=$('pricing-resource-message'),resources=[...$('pricing-resource-table').querySelectorAll('tr')].slice(1).map(tr=>{const inputs=[...tr.querySelectorAll('input')];const get=field=>inputs.find(i=>i.dataset.field===field);return {resource:get('unit')?.dataset.resource,unit:get('unit')?.value.trim(),monthly_cents:cents(get('monthly')?.value),hourly_cents:cents(get('hourly')?.value),lowcost_monthly_cents:cents(get('low-monthly')?.value),lowcost_hourly_cents:cents(get('low-hourly')?.value),currency:(get('currency')?.value||'USD').trim().toUpperCase(),enabled:!!get('enabled')?.checked};}).filter(item=>item.resource);try{await api('PUT','/api/pricing/resources',{resources,default_tier:$('pricing-resource-tier')?.value||'standard'});msg.textContent='Standard and Low-cost prices saved. Active subscriptions are unchanged.';await loadPricing();}catch(err){msg.textContent=err.message;}});
 $('pricing-discount-reset')?.addEventListener('click',()=>{$('pricing-discount-form')?.reset();$('pricing-discount-id').value='';});
 $('pricing-discount-form')?.addEventListener('submit',async e=>{e.preventDefault();const msg=$('pricing-discount-message'),id=$('pricing-discount-id').value,body={name:$('pricing-discount-name').value.trim(),code:$('pricing-discount-code').value.trim(),percent:Number($('pricing-discount-percent').value)||0,amount_cents:cents($('pricing-discount-amount').value),currency:$('pricing-discount-currency').value.trim().toUpperCase(),applies_to:selected($('pricing-discount-applies')),starts:$('pricing-discount-starts').value,ends:$('pricing-discount-ends').value,enabled:$('pricing-discount-enabled').checked};try{await api(id?'PUT':'POST',id?`/api/pricing/discounts/${id}`:'/api/pricing/discounts',body);msg.textContent='Promotion saved.';$('pricing-discount-form').reset();$('pricing-discount-id').value='';await loadPricing();}catch(err){msg.textContent=err.message;}});
 $('pricing-gateway-form')?.addEventListener('submit',async e=>{e.preventDefault();const msg=$('pricing-gateway-message');try{const out=await api('PUT','/api/pricing/gateway',{provider:$('pricing-gateway-provider').value,publishable_key:$('pricing-gateway-publishable').value.trim(),secret:$('pricing-gateway-secret').value,enabled:$('pricing-gateway-enabled').checked});msg.textContent=out.note||'Gateway settings saved.';await loadPricing();}catch(err){msg.textContent=err.message;}});
 $('pricing-currency-form')?.addEventListener('submit',async e=>{e.preventDefault();const msg=$('pricing-currency-message');try{await api('PUT','/api/pricing/currency',{currency:$('pricing-currency-code').value.trim().toUpperCase(),tax_name:$('pricing-currency-tax-name').value.trim(),tax_percent:(()=>{const t=Number($('pricing-currency-tax').value);return Number.isFinite(t)?t:15;})(),bdt_per_usd:Number($('pricing-currency-bdt')?.value)||122,invoice_company:$('pricing-invoice-company')?.value.trim()||'',invoice_from:$('pricing-invoice-from')?.value.trim()||'',invoice_email:$('pricing-invoice-email')?.value.trim()||'',invoice_logo:$('pricing-invoice-logo')?.value.trim()||'',invoice_footer:$('pricing-invoice-footer')?.value.trim()||'',invoice_notes:$('pricing-invoice-notes')?.value||''});msg.textContent='Currency, tax and invoice PDF branding saved.';await loadPricing();}catch(err){msg.textContent=err.message;}});
 $('billing-owner-filter')?.addEventListener('change',()=>{renderOverview();renderInventory();renderDue();renderAnalysis();renderInvoices();});
 $('billing-inventory-invoice-selected')?.addEventListener('click',async()=>{
  const msg=$('billing-inventory-message'),btn=$('billing-inventory-invoice-selected');
  if(btn)btn.disabled=true;
  try{await createInvoicesForItems(selectedInventoryItems(),msg);}
  catch(err){if(msg)msg.textContent=err.message;}
  finally{if(btn)btn.disabled=false;}
 });
 $('billing-due-invoice')?.addEventListener('click',async()=>{const msg=$('billing-due-message');const owner=billingOwner()||$('billing-invoice-owner')?.value||'';if(!owner){msg.textContent='Select a client account (Overview filter or Invoices form) before invoicing due usage.';return;}try{await api('POST','/api/billing/invoices',{from_due:true,owner});msg.textContent='Unpaid invoice created from due hourly usage for '+ownerLabel(owner)+'.';await loadBilling();}catch(err){msg.textContent=err.message;}});
 $('billing-invoice-detail-close')?.addEventListener('click',()=>{const panel=$('billing-invoice-detail');if(panel)panel.hidden=true;});
 $('billing-invoice-detail-pdf')?.addEventListener('click',async()=>{const id=$('billing-invoice-detail')?.dataset.invoiceId;if(!id)return;try{await downloadInvoicePDF(id);$('billing-invoice-message').textContent='Invoice PDF downloaded.';}catch(err){$('billing-invoice-message').textContent=err.message;}});
 document.querySelectorAll('[data-billing-range]').forEach(b=>b.addEventListener('click',()=>{billingRange=b.dataset.billingRange;if(billingRange==='custom'&&!(billingCustom.from&&billingCustom.to))billingCustom={from:Date.now()-2592000000,to:Date.now()};document.querySelectorAll('[data-billing-range]').forEach(x=>x.setAttribute('aria-pressed',String(x.dataset.billingRange===billingRange)));const box=$('billing-chart-custom');if(box)box.hidden=billingRange!=='custom';if(billingRange==='custom'){const from=$('billing-chart-from'),to=$('billing-chart-to');if(from)from.value=localInput(new Date(billingCustom.from).toISOString());if(to)to.value=localInput(new Date(billingCustom.to).toISOString());}renderAnalysis();}));
 $('billing-chart-apply')?.addEventListener('click',()=>{const from=Date.parse($('billing-chart-from')?.value||''),to=Date.parse($('billing-chart-to')?.value||'');if(!Number.isFinite(from)||!Number.isFinite(to)||from===to)return;billingCustom={from:Math.min(from,to),to:Math.max(from,to)};billingRange='custom';renderAnalysis();});
 $('pricing-notify-form')?.addEventListener('submit',async e=>{e.preventDefault();const msg=$('pricing-notify-message');try{const out=await api('PUT','/api/pricing/notifications',{invoice_issued:$('pricing-notify-invoice').checked,payment_failed:$('pricing-notify-failed').checked,subscription_expiring:$('pricing-notify-expiring').checked});msg.textContent=out.note||'Notification flags saved.';}catch(err){msg.textContent=err.message;}});
 $('billing-invoice-form')?.addEventListener('submit',async e=>{e.preventDefault();const msg=$('billing-invoice-message');const owner=$('billing-invoice-owner').value.trim();if(!owner&&!$('billing-invoice-subscription').value){msg.textContent='Select a client account.';return;}try{await api('POST','/api/billing/invoices',{subscription_id:$('billing-invoice-subscription').value,owner,description:$('billing-invoice-description').value.trim(),amount_cents:cents($('billing-invoice-amount').value)});msg.textContent='Unpaid invoice created for '+ownerLabel(owner||'client')+'.';$('billing-invoice-form').reset();await loadBilling();}catch(err){msg.textContent=err.message;}});
 $('billing-wallet-form')?.addEventListener('submit',async e=>{e.preventDefault();const msg=$('billing-wallet-message');const owner=$('billing-wallet-owner').value.trim();if(!owner){msg.textContent='Select a client account.';return;}try{await api('POST','/api/billing/wallet',{owner,currency:$('billing-wallet-currency').value.trim().toUpperCase()});msg.textContent='Wallet created for '+ownerLabel(owner)+'.';await loadBilling();}catch(err){msg.textContent=err.message;}});
 $('billing-credit-form')?.addEventListener('submit',async e=>{e.preventDefault();const msg=$('billing-wallet-message'),id=$('billing-credit-wallet').value;try{await api('POST',`/api/billing/wallet/${id}/credit`,{amount_cents:cents($('billing-credit-amount').value),reason:$('billing-credit-reason').value.trim()});msg.textContent='Credit added.';await loadBilling();}catch(err){msg.textContent=err.message;}});
 $('billing-checkout-form')?.addEventListener('submit',async e=>{e.preventDefault();const msg=$('billing-checkout-message'),invoice=$('billing-checkout-invoice').value,body={provider:$('billing-checkout-provider').value,invoice_id:invoice,wallet_id:$('billing-checkout-wallet').value};if(!invoice)body.amount_cents=cents($('billing-checkout-amount').value);try{const out=await api('POST','/api/billing/checkout',body);msg.textContent=(out.checkout?.message||'Checkout started.')+' Payment '+((out.payment&&out.payment.id)||'')+' is pending_provider.';await loadBilling();}catch(err){msg.textContent=err.message;}});
 $('billing-payment-form')?.addEventListener('submit',async e=>{e.preventDefault();const msg=$('billing-payment-message');try{await api('POST','/api/billing/payments',{invoice_id:$('billing-payment-invoice').value,method:$('billing-payment-method')?.value||'manual'});msg.textContent='Payment recorded.';await loadBilling();}catch(err){msg.textContent=err.message;}});
 $('billing-subscription-form')?.addEventListener('submit',async e=>{e.preventDefault();const msg=$('billing-subscription-message');const owner=$('billing-subscription-owner').value.trim();if(!owner){msg.textContent='Select a client account.';return;}try{await api('POST','/api/billing/subscriptions',{owner,plan_id:$('billing-subscription-plan').value,resource_id:$('billing-subscription-resource').value.trim()});msg.textContent='Subscription created for '+ownerLabel(owner)+'.';await loadBilling();}catch(err){msg.textContent=err.message;}});
 $('billing-refund-form')?.addEventListener('submit',async e=>{e.preventDefault();const msg=$('billing-refund-message'),amount=$('billing-refund-amount').value;try{await api('POST','/api/billing/refunds',{invoice_id:$('billing-refund-invoice').value,amount_cents:amount?cents(amount):0,credit_wallet:$('billing-refund-credit').checked});msg.textContent='Refund recorded.';await loadBilling();}catch(err){msg.textContent=err.message;}});

 async function boot(){if(!T&&!$('tok').value.trim())return;try{if(page==='settings')await loadPricing();if(page==='billing')await loadBilling();const banner=$('auth-banner');if(banner)banner.hidden=true;}catch(e){showMessage(e.message);if(e.message.startsWith('Unauthorized')&&$('auth-banner'))$('auth-banner').hidden=false;}}
 $('save')?.addEventListener('click',boot);$('tok')?.addEventListener('change',boot);boot();
})();
