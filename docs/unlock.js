'use strict';
const form=document.getElementById('unlock'),field=document.getElementById('password'),status=document.getElementById('status');
function bytes(s){
  if(Uint8Array.fromBase64)return Uint8Array.fromBase64(s);
  const raw=atob(s),out=new Uint8Array(raw.length);
  for(let i=0;i<raw.length;i++)out[i]=raw.charCodeAt(i);
  return out;
}
async function openArchive(research=false){
 if(!field.value){field.reportValidity();return;}
 const password=field.value;field.value='';const controls=[...form.querySelectorAll('button')];controls.forEach(b=>b.disabled=true);status.textContent='Decrypting…';
 try{
  const clear=await readArchive(password,research);
  if(research){const b=JSON.parse(clear);if(b.format!=='encrypted-archive-workspace')throw Error('Format');const u=URL.createObjectURL(new Blob([clear],{type:'application/json'})),a=document.createElement('a');a.href=u;a.download='research-workspace.json';a.click();setTimeout(()=>URL.revokeObjectURL(u),1000);status.textContent='Downloaded. This file is decrypted; keep it private.';}
  else{document.open();document.write(clear);document.close();}
 }catch(error){status.textContent=error.name==='OperationError'?'Unable to unlock. Check the password; damaged content also fails this check.':'Could not open the archive. Check the connection and use a current browser.';}
 finally{controls.forEach(b=>b.disabled=false);}
}
form.addEventListener('submit',e=>{e.preventDefault();openArchive(false)});
document.getElementById('research').addEventListener('click',()=>openArchive(true));


function unpack(base, patch, decode) {
  if(patch.format!=='archive-ranges-1'||!Number.isSafeInteger(patch.size)||patch.size<1||patch.size>268435456)throw Error('Invalid update');
  const result=new Uint8Array(patch.size);
  let used=0;
  for(const piece of patch.pieces){
    let part;
    if(typeof piece==='string')part=decode(piece);
    else {
      const [offset,size]=piece;
      if(!Number.isSafeInteger(offset)||offset<0||!Number.isSafeInteger(size)||size<1||offset+size>base.length)throw Error('Invalid range');
      part=base.subarray(offset,offset+size);
    }
    result.set(part,used);used+=part.length;
  }
  if(used!==result.length)throw Error('Incomplete update');
  return result;
}

async function loadEnvelope(file){
  const response=await fetch(file,{cache:'no-store',credentials:'omit'});
  if(!response.ok)throw Error('Load');
  return response.json();
}
async function readBytes(e,password){
  if(e.version!==1||e.kdf!=='PBKDF2-SHA256'||e.cipher!=='AES-256-GCM'||e.compression!=='gzip'||e.iterations!==600000||e.aad!=='encrypted-archive-v1')throw Error('Format');
  const material=await crypto.subtle.importKey('raw',new TextEncoder().encode(password),'PBKDF2',false,['deriveKey']);
  const key=await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:bytes(e.salt),iterations:e.iterations},material,{name:'AES-GCM',length:256},false,['decrypt']);
  const zipped=await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes(e.iv),additionalData:new TextEncoder().encode(e.aad),tagLength:128},key,bytes(e.ciphertext));

  return new Uint8Array(await new Response(new Blob([zipped]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer());
}
async function readArchive(password,research){
  const decode=b=>new TextDecoder('utf-8',{fatal:true}).decode(b);
  const hash=async b=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',b)),x=>x.toString(16).padStart(2,'0')).join('');
  const e=await loadEnvelope(research?'research/continuation.enc.json':'content.enc.json');
  if(e.version!==2)return decode(await readBytes(e,password));
  const patch=JSON.parse(decode(await readBytes(e.update,password)));
  const base=await readBytes(await loadEnvelope(research?'base/workspace.enc.json':'base/site.enc.json'),password);
  if(await hash(base)!==patch.base)throw Error('Wrong base');
  const clear=unpack(base,patch,bytes);
  if(await hash(clear)!==patch.result)throw Error('Wrong result');
  return decode(clear);
}
