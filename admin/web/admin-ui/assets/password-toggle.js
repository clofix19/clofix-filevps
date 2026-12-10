(()=>{
 'use strict';
 const eye='<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>';
 const eyeOff='<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.6 5.1A10.8 10.8 0 0 1 12 5c6.4 0 10 7 10 7a17.6 17.6 0 0 1-2.6 3.5M6.6 6.6A17.4 17.4 0 0 0 2 12s3.6 7 10 7a9.7 9.7 0 0 0 5.4-1.6"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/><path d="M2 2l20 20"/></svg>';
 const style=document.createElement('style');
 style.textContent='.pw-field{position:relative;display:block;min-width:0}.pw-field.pw-inline{display:inline-block;vertical-align:middle}.pw-field>input{width:100%;padding-right:40px!important}.pw-field.pw-inline>input{width:auto}'+
  '.pw-toggle{position:absolute;top:50%;right:6px;transform:translateY(-50%);display:inline-flex;align-items:center;justify-content:center;width:30px;height:30px;padding:0;margin:0;border:0;border-radius:6px;background:transparent;color:var(--muted,#8a9aa8);cursor:pointer;box-shadow:none}'+
  '.pw-toggle:hover{color:var(--text,#e6eef2);background:rgba(127,127,127,.14)}.pw-toggle:focus-visible{outline:2px solid var(--brand,#35c9b5)!important;outline-offset:1px!important}.pw-toggle[hidden]{display:none}';
 document.head.append(style);

 function blockParent(input){
  const p=getComputedStyle(input.parentElement);
  if(p.display.includes('grid'))return true;
  if(p.display.includes('flex'))return p.flexDirection.startsWith('column');
  return getComputedStyle(input).display==='block'||input.style.width==='100%';
 }
 function set(input,button,show){
  input.type=show?'text':'password';
  button.innerHTML=show?eyeOff:eye;
  button.setAttribute('aria-pressed',String(show));
  button.setAttribute('aria-label',show?'Hide password':'Show password');
  button.title=show?'Hide':'Show';
 }
 function enhance(input){
  if(input.dataset.pwToggle||!input.parentElement||input.closest('.pw-field'))return;
  input.dataset.pwToggle='1';
  const wrap=document.createElement('span');
  wrap.className='pw-field'+(blockParent(input)?'':' pw-inline');
  if(!wrap.classList.contains('pw-inline')&&input.style.width)wrap.style.width=input.style.width;
  input.before(wrap);wrap.append(input);
  const button=document.createElement('button');
  button.type='button';button.className='pw-toggle';button.tabIndex=0;
  set(input,button,false);
  button.addEventListener('mousedown',e=>e.preventDefault());
  button.addEventListener('click',()=>{set(input,button,input.type==='password');input.focus();});
  wrap.append(button);
  input.form?.addEventListener('submit',()=>set(input,button,false),true);
 }
 function scan(root){
  if(root.matches?.('input[type="password"]'))enhance(root);
  root.querySelectorAll?.('input[type="password"]').forEach(enhance);
 }
 function start(){
  scan(document);
  new MutationObserver(list=>list.forEach(m=>m.addedNodes.forEach(n=>n.nodeType===1&&scan(n)))).observe(document.body,{childList:true,subtree:true});
 }
 if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',start);else start();
})();
