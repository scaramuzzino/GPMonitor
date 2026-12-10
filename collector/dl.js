/* Client del portale dl: area utente (chiavi, quota, invii, ricevuti) e download con decifratura nel browser. */
(function(){
  "use strict";
  const $=s=>document.querySelector(s), E=s=>String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const B=n=>{ const u=["B","KB","MB","GB","TB"]; let i=0; n=+n||0; while(n>=1024&&i<4){ n/=1024; i++; } return (i?n.toFixed(1):n)+" "+u[i]; };
  const D=t=>t?new Date(t*1000).toLocaleString("it-IT",{day:"2-digit",month:"2-digit",year:"numeric",hour:"2-digit",minute:"2-digit"}):"—";
  const css=`body{margin:0;font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;background:radial-gradient(1200px 600px at 10% -10%,#1f1446,transparent),radial-gradient(900px 500px at 110% 10%,#0d2a4a,transparent),#0d1117;color:#e6edf3;min-height:100vh}
  .w{max-width:1100px;margin:0 auto;padding:22px 16px 60px}.top{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:18px}.top h1{font-size:20px;margin:0;flex:1}
  .g{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:16px}.card{background:rgba(22,27,34,.85);border:1px solid #30363d;border-radius:16px;padding:18px;backdrop-filter:blur(8px);box-shadow:0 10px 30px rgba(0,0,0,.35)}
  .card h2{font-size:14px;letter-spacing:.6px;text-transform:uppercase;color:#a371f7;margin:0 0 12px}.m{color:#8b949e;font-size:13px}.e{color:#f85149;font-size:13px}.ok{color:#3fb950}
  .bar{height:12px;background:#21262d;border-radius:8px;overflow:hidden;margin:8px 0}.bar i{display:block;height:100%;background:linear-gradient(90deg,#7c3aed,#2563eb);transition:width .6s}
  .btn{display:inline-block;padding:9px 14px;border-radius:10px;border:0;background:linear-gradient(135deg,#7c3aed,#2563eb);color:#fff;font-weight:600;cursor:pointer;font-size:14px;text-decoration:none}
  .btn.g2{background:#21262d;border:1px solid #30363d}.btn.r{background:#da3633}.btn:disabled{opacity:.5;cursor:default}
  input,select,textarea{width:100%;box-sizing:border-box;padding:9px;border-radius:9px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;font:inherit;margin:4px 0 10px}
  .fp{font-family:ui-monospace,Menlo,monospace;font-size:13px;letter-spacing:.5px;color:#d2a8ff;word-break:break-all}.qr{background:#fff;border-radius:10px;padding:6px;width:max-content;margin:8px 0}.qr svg{display:block;width:180px;height:180px}
  .row{display:flex;gap:10px;align-items:center;padding:9px 0;border-top:1px solid #21262d;flex-wrap:wrap}.row:first-child{border-top:0}.row .n{flex:1;min-width:160px;word-break:break-all}
  .tag{font-size:11px;padding:2px 7px;border-radius:10px;background:#21262d;color:#8b949e}.tag.l{background:#2d1b4e;color:#d2a8ff}.tag.v{background:#12361f;color:#3fb950}
  .lbl{font-size:12px;color:#8b949e;margin-top:4px}.two{display:grid;grid-template-columns:1fr 1fr;gap:10px}.pg{height:8px;background:#21262d;border-radius:6px;overflow:hidden;margin:10px 0}.pg i{display:block;height:100%;width:0;background:linear-gradient(90deg,#a371f7,#58a6ff);transition:width .3s}
  .drop{display:block;border:2px dashed #3d444d;border-radius:14px;padding:20px;text-align:center;cursor:pointer;transition:.2s}.drop.on{border-color:#a371f7;background:rgba(163,113,247,.08);transform:scale(1.01)}`;
  const st=document.createElement("style"); st.textContent=css; document.head.appendChild(st);
  async function api(path,body){ const r=await fetch(path,body===undefined?{credentials:"same-origin"}:{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json","X-DL":"1"},body:JSON.stringify(body)});
    if(r.status===401){ location.href="/accedi"; throw new Error("accesso scaduto"); } const j=await r.json().catch(()=>({})); if(!r.ok) throw new Error(j.error||("HTTP "+r.status)); return j; }
  function devName(){ const u=navigator.userAgent; return /iPhone/.test(u)?"iPhone":/iPad/.test(u)?"iPad":/Android/.test(u)?"Android":/Mac/.test(u)?"Mac":/Windows/.test(u)?"PC Windows":"dispositivo"; }
  function save(name,blob){ const a=document.createElement("a"); a.href=URL.createObjectURL(blob); a.download=name; document.body.appendChild(a); a.click(); setTimeout(()=>{ URL.revokeObjectURL(a.href); a.remove(); },4000); }

  // ================================================================ area utente
  let ME=null, TXL=null, files=[], busy=false, lookup={};
  async function area(){
    document.body.innerHTML=`<div class=w><div class=top><h1>🔐 La mia area</h1><span class=m id=who></span><form method=post action=/esci style=margin:0><button class="btn g2">Esci</button></form></div><div class=g id=g></div></div>`;
    await reload(); setInterval(()=>{ if(!busy) reloadTx(); },8000);
  }
  async function reload(){ ME=await api("/api/u/me"); await reloadTx(true); }
  async function reloadTx(full){ TXL=await api("/api/u/transfers"); full?render():renderLists(); }
  function render(){
    $("#who").textContent=(ME.name?ME.name+" · ":"")+ME.email;
    const pct=Math.min(100,100*ME.used/ME.quota);
    $("#g").innerHTML=`<div class=card><h2>Spazio</h2><div><b>${B(ME.used)}</b> <span class=m>di ${B(ME.quota)}</span></div><div class=bar><i style="width:${pct}%"></i></div><div class=m>Conta lo spazio dei file che invii finché non vengono cancellati.</div></div>
      <div class=card id=keys><h2>Chiavi di cifratura</h2><div id=kl></div></div>
      <div class=card style="grid-column:1/-1"><h2>Nuovo invio</h2>${ME.can_send?sendForm():`<div class=m>Invio momentaneamente non disponibile.</div>`}</div>
      <div class=card><h2>Ricevuti</h2><div id=rl></div></div><div class=card><h2>Inviati</h2><div id=sl></div></div>`;
    renderKeys(); renderLists(); if(ME.can_send) bindSend();
  }
  async function renderKeys(){
    const local=await GPE.listKeys().catch(()=>[]), here=new Set(local.map(k=>k.fp));
    const mine=ME.keys.filter(k=>here.has(k.fp));
    let h=mine.length?`<div class=ok>✓ Questo dispositivo può decifrare i file ricevuti.</div>`:
      `<div class=m>Su questo dispositivo non c'è ancora una chiave: generala qui. La chiave privata resta solo su questo dispositivo.</div>
       <div class=two><input id=klab value="${E(devName())}" maxlength=40 placeholder="nome dispositivo"><button class=btn id=kgen>Genera chiave</button></div>
       <details><summary class=m>Ripristina da un backup</summary><input type=file id=kbf accept=".gpe1key,application/json"><input type=password id=kbp placeholder="password del backup"><button class="btn g2" id=kres>Ripristina</button></details>`;
    h+=`<div id=kback></div><div style="margin-top:10px">${ME.keys.map(k=>`<div class=row><div class=n><b>${E(k.label||"dispositivo")}</b> ${here.has(k.fp)?'<span class="tag l">questo</span>':""} ${k.verified?'<span class="tag v">verificata</span>':""}<div class=fp>${E(GPE.fmtFp(k.fp))}</div></div><button class="btn g2" data-qr="${k.fp}">QR</button><button class="btn r" data-rev="${k.fp}">revoca</button><div data-qrb="${k.fp}" style="flex-basis:100%"></div></div>`).join("")||'<div class=m>Nessuna chiave registrata: chi ti invia file cifrati ne ha bisogno.</div>'}</div>
       <div class=m style="margin-top:8px">Per verificare una chiave, confronta l'impronta o il QR con il mittente al telefono o di persona.</div>`;
    $("#kl").innerHTML=h;
  }
  function renderLists(){
    const rl=$("#rl"), sl=$("#sl"); if(!rl) return;
    rl.innerHTML=TXL.received.map(t=>`<div class=row><div class=n>${t.e2e?"🔒 ":""}<b>${E(t.name)}</b><div class=m>${B(t.size)} · da ${E((t.sender||"").replace(/^dl:/,""))} · fino al ${D(t.expires)}</div></div><a class=btn href="${E(t.link)}">apri</a></div>`).join("")||'<div class=m>Nessun file ricevuto.</div>';
    const stl={caricamento:"caricamento",in_coda:"in coda",compressione:"compressione",in_invio:"invio",attivo:"attivo",revocato:"revocato",scaduto:"scaduto",eliminato:"eliminato",errore:"errore"};
    sl.innerHTML=TXL.sent.map(t=>`<div class=row><div class=n>${t.e2e?"🔒 ":""}<b>${E(t.name)}</b><div class=m>${B(t.size)} · ${E(stl[t.status]||t.status)} · ${t.downloads}${t.max_downloads?"/"+t.max_downloads:""} download · fino al ${D(t.expires)}${t.error?` · <span class=e>${E(t.error)}</span>`:""}</div></div>${t.status==="attivo"?`<button class="btn g2" data-copy="${E(location.origin+t.link)}">copia link</button><button class="btn r" data-txrev="${t.id}">revoca</button>`:""}</div>`).join("")||'<div class=m>Nessun invio.</div>';
  }
  function sendForm(){
    const ch=(id,vals,def,fmt)=>`<select id=${id}>${vals.map(v=>`<option value=${v} ${v===def?"selected":""}>${fmt(v)}</option>`).join("")}</select>`;
    return `<div class=g style="grid-template-columns:1fr 1fr"><div><label class=drop id=drop><input type=file id=fi multiple hidden><div style="font-size:34px">⇪</div><b>Trascina qui i file</b><div class=m>o clicca per sceglierli · più file diventano uno ZIP</div></label><div id=fl class=m style="margin-top:8px"></div>
      <label class=m style="display:flex;gap:8px;align-items:center;margin-top:12px"><input type=checkbox id=e2e style="width:auto;margin:0"> 🔒 Cifra end-to-end per i destinatari registrati (un file alla volta)</label><div id=e2ek></div><div class=pg id=pg style="display:none"><i></i></div><div id=pm class=m></div></div>
      <div><div class=lbl>Destinatari</div><textarea id=rc rows=2 placeholder="mario@esempio.it, laura@studio.it"></textarea><div id=rcs class=m></div>
      <div class=two><div><div class=lbl>Scade tra</div>${ch("dd",[1,3,7,14,30,90],7,v=>v+(v===1?" giorno":" giorni"))}</div><div><div class=lbl>Download</div>${ch("mx",[0,1,3,5,10,50],0,v=>v?v:"illimitati")}</div></div>
      <div class=two><div><div class=lbl>Dopo la scadenza resta</div>${ch("kp",ME.retention,7,v=>v?v+" gg":"subito via")}</div><div><div class=lbl>Password (facoltativa)</div><input id=pw type=password autocomplete=new-password placeholder="almeno 8 caratteri"></div></div>
      <div class=lbl>Messaggio</div><textarea id=msg rows=2 maxlength=1000></textarea><button class=btn id=go>⇪ Invia</button></div></div>`;
  }
  function bindSend(){
    const drop=$("#drop"), fi=$("#fi");
    drop.addEventListener("dragover",e=>{ e.preventDefault(); drop.classList.add("on"); }); drop.addEventListener("dragleave",()=>drop.classList.remove("on"));
    drop.addEventListener("drop",e=>{ e.preventDefault(); drop.classList.remove("on"); addFiles(e.dataTransfer.files); });
    fi.addEventListener("change",()=>addFiles(fi.files));
    let t=null; $("#rc").addEventListener("input",()=>{ clearTimeout(t); t=setTimeout(checkRc,600); });
    $("#e2e").addEventListener("change",checkRc); $("#go").addEventListener("click",()=>send().catch(e=>{ busy=false; $("#go").disabled=false; $("#pm").innerHTML=`<span class=e>${E(e.message)}</span>`; }));
  }
  function addFiles(list){ for(const f of list) if(!files.some(x=>x.name===f.name&&x.size===f.size)) files.push(f);
    const tot=files.reduce((a,f)=>a+f.size,0); $("#fl").innerHTML=files.length?`${files.length} file · ${B(tot)} <a href="#" id=fclr class=m>svuota</a>`:""; const c=$("#fclr"); if(c) c.onclick=e=>{ e.preventDefault(); files=[]; addFiles([]); }; }
  async function checkRc(){
    const v=$("#rc").value; if(!v.trim()){ $("#rcs").innerHTML=""; $("#e2ek").innerHTML=""; return; }
    const r=await api("/api/u/check",{recipients:v}); $("#rcs").innerHTML=r.results.map(x=>`<span class="tag ${x.status==="ok"?"v":""}">${x.status==="ok"?"✓":x.status==="non_verificato"?"?":"✕"} ${E(x.email)}</span>`).join(" ");
    if(!$("#e2e").checked){ $("#e2ek").innerHTML=""; return; }
    const k=await api("/api/u/lookup",{recipients:v}); lookup={}; k.results.forEach(x=>lookup[x.email]=x);
    $("#e2ek").innerHTML=k.results.map(x=>`<div class=row><div class=n><b>${E(x.email)}</b>${x.keys.length?x.keys.map(q=>`<div class=fp>${E(q.label||"")} · ${E(GPE.fmtFp(q.fp))} ${q.verified?"✓":""}</div>`).join(""):`<div class=e>${x.registered?"nessuna chiave registrata":"non è un utente registrato"}: non può ricevere file cifrati</div>`}</div></div>`).join("")+'<div class=m>Prima di inviare, confronta le impronte con i destinatari.</div>';
  }
  async function send(){
    if(busy) return; if(!files.length) throw new Error("scegli almeno un file");
    const enc=$("#e2e").checked, rc=$("#rc").value;
    if(enc&&files.length>1) throw new Error("la cifratura end-to-end vale per un file alla volta: crea prima uno ZIP");
    const opt={recipients:rc,expires_days:+$("#dd").value,max_downloads:+$("#mx").value,retention_days:+$("#kp").value,password:$("#pw").value,message:$("#msg").value};
    busy=true; $("#go").disabled=true; const pg=$("#pg"), pi=pg.firstElementChild; pg.style.display="";
    let body, size, slicer, hdr=null;
    if(enc){
      await checkRc(); const keys=[]; for(const e of Object.keys(lookup)){ if(!lookup[e].keys.length) throw new Error(e+" non ha una chiave pubblica"); keys.push(...lookup[e].keys); }
      if(!keys.length) throw new Error("indica almeno un destinatario registrato");
      $("#pm").textContent="preparo la cifratura…"; hdr=await GPE.newHeader(keys, files[0].size, files[0].name);
      size=GPE.ctSize(files[0].size); body=Object.assign({name:files[0].name+".gpe1",size,e2e:hdr.header},opt);
    }else{
      size=files.reduce((a,f)=>a+f.size,0);
      body=Object.assign(files.length>1?{files:files.map(f=>({name:f.name,size:f.size})),name:"trasferimento-"+new Date().toISOString().slice(0,10)}:{name:files[0].name,size,ctype:files[0].type},opt);
      slicer=(a,b)=>{ const parts=[]; let base=0; for(const f of files){ const x=Math.max(a,base), y=Math.min(b,base+f.size); if(x<y) parts.push(f.slice(x-base,y-base)); base+=f.size; if(base>=b) break; } return new Blob(parts); };
    }
    const r=await api("/api/u/tx/init",body); const CH=r.chunk; let off=0, fails=0; const t0=Date.now();
    while(off<size){
      const end=Math.min(off+CH,size);
      const blob=enc?await GPE.encRange(hdr.fileKey,hdr.prefix,(a,b)=>files[0].slice(a,b),files[0].size,off/GPE.CT_CHUNK,end/GPE.CT_CHUNK+(end===size?1:0)):slicer(off,end);
      try{
        const res=await fetch(`/api/u/tx/chunk?id=${encodeURIComponent(r.id)}&off=${off}`,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/octet-stream","X-DL":"1"},body:blob});
        const j=await res.json().catch(()=>({}));
        if(res.ok){ off=j.received; fails=0; } else if(res.status===409&&j.received!=null) off=j.received; else throw new Error(j.error||("HTTP "+res.status));
      }catch(e){ if(++fails>8) throw e; $("#pm").textContent="rete instabile, ritento…"; await new Promise(z=>setTimeout(z,1000*2**Math.min(fails,5))); continue; }
      const sp=off/Math.max(1,(Date.now()-t0)/1000); pi.style.width=(100*off/size)+"%"; $("#pm").textContent=`${enc?"cifrato e caricato":"caricato"} ${B(off)} di ${B(size)} · ${B(sp)}/s`;
    }
    await api("/api/u/tx/complete",{id:r.id}); files=[]; busy=false; await reload();
    const pm=$("#pm"); if(pm) pm.innerHTML='<span class=ok>✓ caricato: il link arriva ai destinatari appena il file è sul server</span>';
  }
  document.addEventListener("click",async e=>{
    const t=e.target.closest("button,[data-copy]"); if(!t) return;
    try{
      if(t.id==="kgen"){ t.disabled=true; const k=await GPE.generate($("#klab").value); await api("/api/u/keys",{pub:k.pub,fp:k.fp,label:$("#klab").value});
        ME=await api("/api/u/me"); await renderKeys();
        $("#kback").innerHTML=`<div class=card style="margin-top:10px;background:#1b1530"><b>Backup della chiave</b><div class=m>Facoltativo ma consigliato: se perdi questo dispositivo, senza backup i file cifrati per lui non si aprono più. Il backup è protetto da una password che non arriva mai al server.</div><input type=password id=bp1 placeholder="password del backup (min 12)"><input type=password id=bp2 placeholder="ripeti"><button class=btn id=kbk>Scarica backup cifrato</button></div>`;
        $("#kbk").onclick=async()=>{ const p=$("#bp1").value; if(p.length<12||p!==$("#bp2").value) return alert("Password di almeno 12 caratteri, uguale nei due campi.");
          save("chiave-"+k.fp.slice(0,8)+".gpe1key", new Blob([await GPE.backup(k.jwk,k.pub,k.fp,p)],{type:"application/json"})); k.jwk=null; $("#kback").innerHTML='<div class=ok>✓ Backup scaricato: conservalo in un posto sicuro.</div>'; };
      }
      else if(t.id==="kres"){ const f=$("#kbf").files[0]; if(!f) return; const fp=await GPE.restore(await f.text(),$("#kbp").value,devName());
        if(!ME.keys.some(k=>k.fp===fp)){ const o=JSON.parse(await f.text()); await api("/api/u/keys",{pub:o.pub,fp,label:devName()+" (ripristino)"}).catch(()=>{}); }
        ME=await api("/api/u/me"); renderKeys(); }
      else if(t.dataset.qr){ const b=document.querySelector(`[data-qrb="${t.dataset.qr}"]`); if(b.innerHTML){ b.innerHTML=""; return; } const q=await api("/api/u/qr?fp="+t.dataset.qr); b.innerHTML=`<div class=qr>${q.svg}</div><div class=fp>${E(t.dataset.qr.toUpperCase().replace(/(.{4})/g,"$1 "))}</div>`; }
      else if(t.dataset.rev){ if(!confirm("Revocare questa chiave? I file già cifrati per lei restano apribili solo dal dispositivo che la possiede.")) return; await api("/api/u/keys/revoke",{fp:t.dataset.rev}); await GPE.delKey(t.dataset.rev).catch(()=>{}); ME=await api("/api/u/me"); renderKeys(); }
      else if(t.dataset.txrev){ if(!confirm("Revocare il link? Smette subito di funzionare.")) return; await api("/api/u/tx/revoke",{id:t.dataset.txrev}); reloadTx(); }
      else if(t.dataset.copy){ await navigator.clipboard.writeText(t.dataset.copy); const o=t.textContent; t.textContent="✓ copiato"; setTimeout(()=>t.textContent=o,1500); }
    }catch(err){ alert(err.message); t.disabled=false; }
  });

  // ================================================================ download cifrato
  async function e2eDownload(){
    const box=$("#e2e"), header=JSON.parse(box.dataset.header), tok=box.dataset.token, needPw=box.dataset.pw==="1";
    if(!window.crypto||!crypto.subtle){ box.innerHTML='<div class=e>Questo browser non supporta la decifratura (serve HTTPS e un browser recente).</div>'; return; }
    const u=await GPE.unwrap(header).catch(()=>null);
    if(!u){ box.innerHTML=`<div class=e style="margin-top:12px">Su questo dispositivo non c'è la chiave per aprire il file.</div><div class=m>Aprilo dal dispositivo dove hai generato la chiave, oppure ripristina qui il backup.</div>
      <input type=file id=kbf accept=".gpe1key,application/json"><input type=password id=kbp placeholder="password del backup"><button id=kres2>Ripristina e riprova</button><div id=ke class=e></div>`;
      $("#kres2").onclick=async()=>{ try{ const f=$("#kbf").files[0]; if(!f) return; await GPE.restore(await f.text(),$("#kbp").value,"ripristino"); e2eDownload(); }catch(e){ $("#ke").textContent=e.message; } }; return; }
    const name=await GPE.fileName(header,u.fileKey)||"file";
    box.innerHTML=`<div class=m style="margin-top:12px">Chiave trovata: <span style="font-family:monospace">${E(GPE.fmtFp(u.fp))}</span></div><div class=f>${E(name)} · ${B(header.size)}</div>${needPw?'<input type=password id=pw placeholder="Password" autocomplete=off>':""}<button id=dg>Scarica e decifra</button><div style="height:8px;background:#21262d;border-radius:6px;overflow:hidden;margin-top:12px"><i id=pb style="display:block;height:100%;width:0;background:linear-gradient(90deg,#a371f7,#58a6ff)"></i></div><div id=pmsg class=m></div>`;
    $("#dg").onclick=async()=>{
      const btn=$("#dg"); btn.disabled=true; $("#pmsg").textContent="";
      try{
        let writable=null, parts=null;
        if(window.showSaveFilePicker){ try{ writable=await (await showSaveFilePicker({suggestedName:name})).createWritable(); }catch(e){ if(e.name==="AbortError"){ btn.disabled=false; return; } } }
        const r=await fetch("/t/"+encodeURIComponent(tok),{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({pw:needPw?$("#pw").value:""})});
        if(!(r.headers.get("Content-Type")||"").includes("octet-stream")){ const d=new DOMParser().parseFromString(await r.text(),"text/html"); throw new Error((d.querySelector(".e")||d.querySelector(".m")||{}).textContent||"download non disponibile"); }
        if(!writable) parts=[];
        const t0=Date.now();
        await GPE.decryptStream(header,u.fileKey,r.body,async p=>{ writable?await writable.write(p):parts.push(p); },(got,tot)=>{ $("#pb").style.width=(100*got/tot)+"%"; $("#pmsg").textContent=`decifrati ${B(got)} di ${B(tot)} · ${B(got/Math.max(1,(Date.now()-t0)/1000))}/s`; });
        if(writable) await writable.close(); else save(name,new Blob(parts));
        $("#pmsg").innerHTML='<span style="color:#3fb950">✓ File decifrato e verificato</span>';
      }catch(e){ $("#pmsg").innerHTML=`<span class=e>${E(e.message)}</span>`; btn.disabled=false; }
    };
  }
  if(document.body.dataset.page==="area") area().catch(e=>document.body.textContent=e.message); else if($("#e2e")) e2eDownload();
})();
