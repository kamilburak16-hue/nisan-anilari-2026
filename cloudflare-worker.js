/*
 * Ömer Faruk & Sümeyye Gül — Cloudflare R2 private upload Worker
 * Bindings: NISAN_FILES (R2 bucket), TURNSTILE_SECRET (secret), TURNSTILE_SITE_KEY (public text)
 * Never commit this Worker file with a secret in it; configure in Cloudflare dashboard.
 * R2 bucket must remain private. This is an event upload receiver, not a public file browser.
 */
const ORIGIN = 'https://kamilburak16-hue.github.io';
const PREFIX = 'nisan-2026/';
const PART_SIZE = 8 * 1024 * 1024;
const MAX_BYTES = 8 * 1024 * 1024 * 1024;
const MAX_PARTS = MAX_BYTES / PART_SIZE;
const MAX_UPLOAD_ID_LENGTH = 4096;
const SESSION_AGE_MS = 4 * 60 * 60 * 1000;
const FILE_AGE_MS = 48 * 60 * 60 * 1000;
const VALID_FILE = /\.(?:jpe?g|png|heic|heif|webp|gif|bmp|tiff?|avif|mp4|mov|m4v|webm|avi|3gp|mkv)$/i;
const CORS = {
  'Access-Control-Allow-Origin': ORIGIN,
  'Access-Control-Allow-Methods': 'GET, POST, PUT, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, X-Upload-Session, X-Upload-Capability',
  'Access-Control-Max-Age': '86400',
  'Vary': 'Origin',
  'Cache-Control': 'no-store'
};
const textEncoder = new TextEncoder();
function send(payload, status=200) {
  return new Response(JSON.stringify(payload), {
    status, headers: {...CORS, 'Content-Type': 'application/json; charset=utf-8'}
  });
}
function bad(message='İşlem gerçekleştirilemedi.', status=400, code) {
  return send({ok:false, error:message, code}, status);
}
function b64u(bytes) {
  let raw=''; for (let i=0;i<bytes.length;i++) raw+=String.fromCharCode(bytes[i]);
  return btoa(raw).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
function from64u(value) {
  if (!/^[a-zA-Z0-9_-]+$/.test(value) || value.length>7200) throw new Error('invalid encoding');
  const raw=atob(value.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-value.length%4)%4));
  return Uint8Array.from(raw, c=>c.charCodeAt(0));
}
async function signingKey(secret) {
  const raw=await crypto.subtle.digest('SHA-256',textEncoder.encode('nisan-r2-capabilities-v1:'+secret));
  return crypto.subtle.importKey('raw',raw,{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
}
async function mint(key, body) {
  const value=b64u(textEncoder.encode(JSON.stringify(body)));
  const sig=await crypto.subtle.sign('HMAC',key,textEncoder.encode(value));
  return value+'.'+b64u(new Uint8Array(sig));
}
async function verify(key, token, kind) {
  if(typeof token!=='string'||token.length>7500) throw new Error('invalid token');
  const seg=token.split('.');
  if(seg.length!==2) throw new Error('invalid token');
  const success=await crypto.subtle.verify('HMAC',key,from64u(seg[1]),textEncoder.encode(seg[0]));
  if(!success) throw new Error('invalid signature');
  const body=JSON.parse(new TextDecoder().decode(from64u(seg[0])));
  if(body?.v!==1||body?.kind!==kind||!Number.isSafeInteger(body?.exp)||Date.now()>body.exp) throw new Error('expired token');
  return body;
}
function fileName(name) {
  return String(name).replace(/[^a-zA-Z0-9._-]/g,'_').replace(/^\.+/,'_').slice(-90)||'dosya.bin';
}
function contentType(name,mime) {
  if(typeof mime==='string'&&/^(image|video)\/[a-zA-Z0-9.+-]{2,64}$/.test(mime)) return mime;
  const ext=String(name).toLowerCase().split('.').pop();
  return ({heic:'image/heic',heif:'image/heif',jpg:'image/jpeg',jpeg:'image/jpeg',png:'image/png',webp:'image/webp',gif:'image/gif',avif:'image/avif',mov:'video/quicktime',mp4:'video/mp4',m4v:'video/x-m4v',webm:'video/webm',avi:'video/x-msvideo',mkv:'video/x-matroska','3gp':'video/3gpp'})[ext]||'application/octet-stream';
}
async function readBytes(request,limit){
  if(Number(request.headers.get('content-length'))>limit)throw new Error('request too big');
  if(!request.body)return new Uint8Array();
  const reader=request.body.getReader();
  const bytes=new Uint8Array(limit);
  let written=0;
  try{
    for(;;){
      const {value,done}=await reader.read();
      if(done)break;
      if(value.length>limit-written){
        await reader.cancel().catch(()=>{});
        throw new Error('request too big');
      }
      bytes.set(value,written);
      written+=value.length;
    }
  }finally{reader.releaseLock();}
  return bytes.subarray(0,written);
}
async function readJson(request,limit){
  const bytes=await readBytes(request,limit);
  try{return JSON.parse(new TextDecoder().decode(bytes));}
  catch{throw new Error('malformed json');}
}
function keyValid(value) {
  return typeof value==='string'&&/^nisan-2026\/[0-9a-f-]{36}_[a-zA-Z0-9._-]{1,90}$/.test(value);
}
function uploadIdValid(value) {return typeof value==='string'&&value.length>0&&value.length<=MAX_UPLOAD_ID_LENGTH;}
async function capFor(request,key,url) {
  const cap=await verify(key,request.headers.get('X-Upload-Capability'),'file');
  const ukey=url.searchParams.get('key');
  if(!keyValid(ukey)||cap.key!==ukey||!Number.isSafeInteger(cap.size)||cap.size<1||cap.size>MAX_BYTES) throw new Error('invalid file capability');
  return cap;
}
async function verifyChallenge(secret,token,ip) {
  if(typeof token!=='string'||token.length<10||token.length>2048) return false;
  const form=new URLSearchParams({secret,response:token});
  if(ip)form.set('remoteip',ip);
  let res;
  try {res=await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify',{
    method:'POST',body:form,headers:{'Content-Type':'application/x-www-form-urlencoded'},signal:AbortSignal.timeout(12000)
  });} catch {return false;}
  if(!res.ok)return false;
  const check=await res.json();
  return check.success===true&&check.hostname==='kamilburak16-hue.github.io'&&check.action==='upload';
}
export default {
  async fetch(request,env) {
    const u=new URL(request.url);
    const siteKey=String(env.TURNSTILE_SITE_KEY||'').trim();
    const ready=Boolean(env.NISAN_FILES&&env.TURNSTILE_SECRET&&siteKey);
    if(u.pathname==='/health'&&request.method==='GET')return send({
      ok: ready,
      service:'nisan-r2-upload',
      status:ready?'ready':'configuration_missing',
      uploadsPaused:env.UPLOADS_PAUSED==='true'
    });
    if(request.method==='OPTIONS')return request.headers.get('Origin')===ORIGIN?
      new Response(null,{status:204,headers:CORS}):new Response(null,{status:403});
    if(request.headers.get('Origin')!==ORIGIN)return bad('Bu adresten yükleme yapılamaz.',403);
    if(!ready)return bad('Yükleme hizmeti yapılandırılmamış.',503);
    if(env.UPLOADS_PAUSED==='true')return bad('Fotoğraf ve video kabulü şu anda kapalı.',503);
    if(u.pathname==='/config'&&request.method==='GET')return send({ok:true,siteKey});
    const b=env.NISAN_FILES;
    try {
      const key=await signingKey(env.TURNSTILE_SECRET);
      if(u.pathname==='/authorize'&&request.method==='POST') {
        const obj=await readJson(request,4096);
        const passed=await verifyChallenge(env.TURNSTILE_SECRET,obj?.turnstileToken,request.headers.get('CF-Connecting-IP'));
        if(!passed)return bad('Güvenlik doğrulaması tamamlanamadı. Lütfen yeniden deneyin.',403);
        const token=await mint(key,{v:1,kind:'session',exp:Date.now()+SESSION_AGE_MS,nonce:crypto.randomUUID()});
        return send({ok:true,sessionToken:token});
      }
      if(u.pathname==='/start'&&request.method==='POST') {
        try{await verify(key,request.headers.get('X-Upload-Session'),'session');}
        catch{return bad('Yükleme oturumu sona erdi. Yeniden doğrulayın.',403,'SESSION_EXPIRED');}
        const info=await readJson(request,2048);
        const name=String(info?.name||'');
        const size=Number(info?.size);
        if(!VALID_FILE.test(name)||name.length>255||!Number.isSafeInteger(size)||size<1||size>MAX_BYTES) {
          return bad('Dosya türü veya boyutu desteklenmiyor. En fazla 8 GB.');
        }
        const objectKey=PREFIX+crypto.randomUUID()+'_'+fileName(name);
        const mime=contentType(name,info?.type);
        const claims={v:1,kind:'file',exp:Date.now()+FILE_AGE_MS,key:objectKey,size,mime};
        if(size<=PART_SIZE){
          const fileToken=await mint(key,claims);
          return send({ok:true,key:objectKey,fileToken,multipart:false,partSize:PART_SIZE});
        }
        const multi=await b.createMultipartUpload(objectKey,{
          httpMetadata:{contentType:mime},customMetadata:{originalName:name,event:'omer-sumeyye-2026'}
        });
        const fileToken=await mint(key,{...claims,uploadId:multi.uploadId});
        return send({ok:true,key:objectKey,fileToken,multipart:true,uploadId:multi.uploadId,partSize:PART_SIZE});
      }
      if(u.pathname==='/single'&&request.method==='PUT') {
        const cap=await capFor(request,key,u);
        if(cap.size>PART_SIZE)return bad('Dosya boyutu geçersiz.');
        const body=await readBytes(request,cap.size);
        if(body.byteLength!==cap.size)return bad('Dosya eksik aktarıldı.');
        const obj=await b.put(cap.key,body,{onlyIf:{etagDoesNotMatch:'*'},httpMetadata:{contentType:cap.mime}});
        if(!obj)return bad('Bu dosya zaten kaydedildi.',409);
        return send({ok:true,size:obj.size});
      }
      if(u.pathname==='/part'&&request.method==='PUT') {
        const cap=await capFor(request,key,u);
        const id=u.searchParams.get('uploadId');
        const n=Number(u.searchParams.get('partNumber'));
        const expectedParts=Math.ceil(cap.size/PART_SIZE);
        if(!uploadIdValid(id)||id!==cap.uploadId||!Number.isSafeInteger(n)||n<1||n>expectedParts||n>MAX_PARTS) return bad('Geçersiz yükleme bölümü.');
        const expected=Math.min(PART_SIZE,cap.size-(n-1)*PART_SIZE);
        const bytes=await readBytes(request,expected);
        if(bytes.byteLength!==expected)return bad('Eksik veya yanlış boyutta video parçası.');
        const part=await b.resumeMultipartUpload(cap.key,id).uploadPart(n,bytes);
        return send({ok:true,partNumber:part.partNumber,etag:part.etag});
      }
      if(u.pathname==='/finish'&&request.method==='POST') {
        const body=await readJson(request,160*1024);
        const cap=await verify(key,request.headers.get('X-Upload-Capability'),'file');
        const id=body?.uploadId;
        const count=Math.ceil(cap.size/PART_SIZE);
        if(!keyValid(body?.key)||cap.key!==body.key||!uploadIdValid(id)||id!==cap.uploadId||body.size!==cap.size||count<2||count>MAX_PARTS) return bad('Geçersiz tamamlama isteği.');
        const parts=body?.parts;
        if(!Array.isArray(parts)||parts.length!==count||parts.some((p,i)=>p?.partNumber!==i+1||typeof p?.etag!=='string'||p.etag.length<1||p.etag.length>200))return bad('Geçersiz bölüm listesi.');
        const obj=await b.resumeMultipartUpload(cap.key,id).complete(parts);
        if(!obj||obj.size!==cap.size)return bad('Dosya tamamlama doğrulanamadı.',409);
        return send({ok:true,size:obj.size});
      }
      if(u.pathname==='/status'&&request.method==='GET') {
        const cap=await capFor(request,key,u);
        const obj=await b.head(cap.key);
        return send({ok:true,exists:!!obj,size:obj?.size??null});
      }
      return bad('Bilinmeyen işlem.',404);
    } catch(e) {
      if(e.message==='malformed json')return bad('İstek biçimi geçersiz.');
      console.error('nisan worker exception',String(e));
      if(/NoSuchUpload|specified multipart upload does not exist|multipart upload (?:not found|does not exist)/i.test(String(e.message||'')))return bad('Video oturumu artık mevcut değil. Yeniden yüklemeyi deneyin.',410);
      if(/invalid|expired|signature|token|capability|encoding/i.test(String(e.message||'')))return bad('Yükleme izni geçersiz veya süresi dolmuş. Yeniden deneyin.',403);
      if(/too big/i.test(String(e.message||'')))return bad('İstek boyutu fazla.',413);
      return bad('Yükleme sırasında teknik hata oluştu.',500);
    }
  }
};
