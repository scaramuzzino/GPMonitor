/* GPE1 — cifratura end-to-end dei trasferimenti (solo WebCrypto, nessuna libreria).
   Chiavi: ECDH P-256 generate sul dispositivo del destinatario; la chiave privata resta in IndexedDB.
   File: chiave AES-256-GCM casuale, pezzi da CT_CHUNK byte cifrati (IV = prefisso 8 B || indice 32 bit,
   AAD = "GPE1" || indice || flag ultimo pezzo). La chiave del file e' avvolta per ogni chiave pubblica con
   ECDH effimero + HKDF-SHA256 + AES-GCM. Il server e i provider vedono solo dati cifrati. */
(function(root){
  "use strict";
  const C=crypto.subtle, enc=new TextEncoder();
  const CT_CHUNK=4*1024*1024, TAG=16, PT_CHUNK=CT_CHUNK-TAG;
  const b64=u=>{ let s=""; const a=new Uint8Array(u); for(let i=0;i<a.length;i+=0x8000) s+=String.fromCharCode.apply(null,a.subarray(i,i+0x8000)); return btoa(s); };
  const unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
  const hex=u=>[...new Uint8Array(u)].map(b=>b.toString(16).padStart(2,"0")).join("");
  const EC={name:"ECDH",namedCurve:"P-256"};

  async function fingerprint(spki){ return hex(await C.digest("SHA-256", spki)); }
  function fmtFp(h){ return (h||"").slice(0,40).toUpperCase().replace(/(.{4})/g,"$1 ").trim(); }
  function nChunks(size){ return Math.max(1, Math.ceil(size/PT_CHUNK)); }
  function ctSize(size){ return size + TAG*nChunks(size); }
  function iv(prefix, i){ const v=new Uint8Array(12); v.set(prefix,0); new DataView(v.buffer).setUint32(8,i); return v; }
  function aad(i, last){ const a=new Uint8Array(9); a.set(enc.encode("GPE1"),0); new DataView(a.buffer).setUint32(4,i); a[8]=last?1:0; return a; }

  // ---------------------------------------------------------------- portachiavi locale (IndexedDB)
  function idb(){ return new Promise((ok,ko)=>{ const r=indexedDB.open("gpe1",1);
    r.onupgradeneeded=()=>r.result.createObjectStore("keys",{keyPath:"fp"}); r.onsuccess=()=>ok(r.result); r.onerror=()=>ko(r.error); }); }
  async function tx(mode, fn){ const d=await idb(); return new Promise((ok,ko)=>{ const t=d.transaction("keys",mode), s=t.objectStore("keys");
    const r=fn(s); t.oncomplete=()=>ok(r&&r.result); t.onerror=()=>ko(t.error); }); }
  const listKeys=()=>tx("readonly",s=>s.getAll());
  const putKey=k=>tx("readwrite",s=>s.put(k));
  const delKey=fp=>tx("readwrite",s=>s.delete(fp));

  async function generate(label){
    const kp=await C.generateKey(EC, true, ["deriveBits"]);
    const spki=await C.exportKey("spki", kp.publicKey), fp=await fingerprint(spki);
    const jwk=await C.exportKey("jwk", kp.privateKey);
    // copia locale NON esportabile per l'uso quotidiano; il JWK serve solo per il backup cifrato immediato
    const priv=await C.importKey("jwk", jwk, EC, false, ["deriveBits"]);
    const rec={fp, pub:b64(spki), priv, label:label||"", created:Date.now()};
    await putKey(rec);
    return {fp, pub:rec.pub, jwk};
  }
  async function pbkdf(pass, salt){ const k=await C.importKey("raw", enc.encode(pass), "PBKDF2", false, ["deriveKey"]);
    return C.deriveKey({name:"PBKDF2",hash:"SHA-256",salt,iterations:600000}, k, {name:"AES-GCM",length:256}, false, ["encrypt","decrypt"]); }
  async function backup(jwk, pub, fp, pass){
    const salt=crypto.getRandomValues(new Uint8Array(16)), v=crypto.getRandomValues(new Uint8Array(12));
    const ct=await C.encrypt({name:"AES-GCM",iv:v}, await pbkdf(pass,salt), enc.encode(JSON.stringify(jwk)));
    return JSON.stringify({gpe1_key_backup:1, fp, pub, kdf:"PBKDF2-SHA256-600000", salt:b64(salt), iv:b64(v), ct:b64(ct)});
  }
  async function restore(text, pass, label){
    const o=JSON.parse(text); if(!o.gpe1_key_backup) throw new Error("file di backup non valido");
    const pt=await C.decrypt({name:"AES-GCM",iv:unb64(o.iv)}, await pbkdf(pass,unb64(o.salt)), unb64(o.ct)).catch(()=>{ throw new Error("password errata"); });
    const priv=await C.importKey("jwk", JSON.parse(new TextDecoder().decode(pt)), EC, false, ["deriveBits"]);
    if(await fingerprint(unb64(o.pub))!==o.fp) throw new Error("impronta non corrispondente");
    await putKey({fp:o.fp, pub:o.pub, priv, label:label||"ripristinata", created:Date.now()});
    return o.fp;
  }

  // ---------------------------------------------------------------- avvolgimento chiave del file
  async function wrapKeyFor(pubB64, fp){
    const pub=await C.importKey("spki", unb64(pubB64), EC, false, []);
    const eph=await C.generateKey(EC, true, ["deriveBits"]);
    const bits=await C.deriveBits({name:"ECDH",public:pub}, eph.privateKey, 256);
    const salt=crypto.getRandomValues(new Uint8Array(16));
    const hk=await C.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
    const wk=await C.deriveKey({name:"HKDF",hash:"SHA-256",salt,info:enc.encode("GPE1 wrap "+fp)}, hk, {name:"AES-GCM",length:256}, false, ["encrypt","decrypt"]);
    return {fp, epk:b64(await C.exportKey("raw", eph.publicKey)), salt:b64(salt), wk};
  }
  async function newHeader(keys, size, name){
    if(!keys.length) throw new Error("nessuna chiave pubblica del destinatario");
    const raw=crypto.getRandomValues(new Uint8Array(32)), prefix=crypto.getRandomValues(new Uint8Array(8));
    const fileKey=await C.importKey("raw", raw, "AES-GCM", false, ["encrypt","decrypt"]);
    const out=[];
    for(const k of keys){
      if(await fingerprint(unb64(k.pub))!==k.fp) throw new Error("impronta della chiave non corrispondente: "+fmtFp(k.fp));
      const w=await wrapKeyFor(k.pub, k.fp), v=crypto.getRandomValues(new Uint8Array(12));
      out.push({fp:w.fp, epk:w.epk, salt:w.salt, iv:b64(v), wk:b64(await C.encrypt({name:"AES-GCM",iv:v}, w.wk, raw))});
    }
    const nameIv=crypto.getRandomValues(new Uint8Array(12));
    const nameCt=name?b64(await C.encrypt({name:"AES-GCM",iv:nameIv,additionalData:enc.encode("GPE1 name")}, fileKey, enc.encode(name))):null;
    raw.fill(0);
    return {header:{v:1, alg:"ECDH-P256+HKDF-SHA256+AES-256-GCM", cs:CT_CHUNK, size, prefix:b64(prefix), keys:out,
                    name_iv:nameCt?b64(nameIv):null, name_ct:nameCt}, fileKey, prefix};
  }
  async function encChunk(fileKey, prefix, i, last, data){
    return new Uint8Array(await C.encrypt({name:"AES-GCM",iv:iv(prefix,i),additionalData:aad(i,last)}, fileKey, data));
  }
  // ciphertext [i0, i1) pezzi del file (Blob o lista di File) da un intervallo di plaintext
  async function encRange(fileKey, prefix, slicer, size, i0, i1){
    const n=nChunks(size), parts=[];
    for(let i=i0;i<i1&&i<n;i++){
      const a=i*PT_CHUNK, b=Math.min(size,a+PT_CHUNK);
      parts.push(await encChunk(fileKey, prefix, i, i===n-1, new Uint8Array(await slicer(a,b).arrayBuffer())));
    }
    return new Blob(parts);
  }

  async function unwrap(header){
    const mine=await listKeys(), m={}; mine.forEach(k=>m[k.fp]=k);
    for(const w of header.keys){
      const k=m[w.fp]; if(!k) continue;
      const epk=await C.importKey("raw", unb64(w.epk), EC, false, []);
      const bits=await C.deriveBits({name:"ECDH",public:epk}, k.priv, 256);
      const hk=await C.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
      const wk=await C.deriveKey({name:"HKDF",hash:"SHA-256",salt:unb64(w.salt),info:enc.encode("GPE1 wrap "+w.fp)}, hk, {name:"AES-GCM",length:256}, false, ["decrypt"]);
      const raw=await C.decrypt({name:"AES-GCM",iv:unb64(w.iv)}, wk, unb64(w.wk));
      return {fp:w.fp, fileKey:await C.importKey("raw", raw, "AES-GCM", false, ["decrypt"])};
    }
    return null;
  }
  async function fileName(header, fileKey){
    if(!header.name_ct) return null;
    try{ return new TextDecoder().decode(await C.decrypt({name:"AES-GCM",iv:unb64(header.name_iv),additionalData:enc.encode("GPE1 name")}, fileKey, unb64(header.name_ct))); }
    catch(e){ return null; }
  }
  // decifra uno stream di ciphertext; sink(Uint8Array) riceve il plaintext in ordine
  async function decryptStream(header, fileKey, body, sink, progress){
    const prefix=unb64(header.prefix), n=nChunks(header.size), cs=header.cs||CT_CHUNK;
    const reader=body.getReader(); let buf=new Uint8Array(0), i=0, done=false, got=0;
    while(i<n){
      while(!done && buf.length<cs){ const r=await reader.read(); if(r.done){ done=true; break; }
        const nb=new Uint8Array(buf.length+r.value.length); nb.set(buf,0); nb.set(r.value,buf.length); buf=nb; }
      const take=Math.min(cs, buf.length); if(!take) throw new Error("file cifrato troncato");
      const last=i===n-1; if(!last && take<cs) throw new Error("file cifrato troncato");
      let pt; try{ pt=await C.decrypt({name:"AES-GCM",iv:iv(prefix,i),additionalData:aad(i,last)}, fileKey, buf.subarray(0,take)); }
      catch(e){ throw new Error("verifica di integrità fallita sul pezzo "+(i+1)+": file alterato o chiave errata"); }
      await sink(new Uint8Array(pt)); got+=pt.byteLength; buf=buf.slice(take); i++; if(progress) progress(got, header.size);
    }
    if(got!==header.size) throw new Error("dimensione decifrata diversa dall'originale");
  }
  root.GPE={CT_CHUNK, PT_CHUNK, nChunks, ctSize, fingerprint, fmtFp, generate, backup, restore, listKeys, delKey,
            newHeader, encChunk, encRange, unwrap, fileName, decryptStream, b64, unb64};
})(typeof window!=="undefined"?window:globalThis);
