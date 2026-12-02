// Ömer Faruk & Sümeyye Gül — nişan R2 alıcısı
// Cloudflare Dashboard > Workers & Pages > nisan-fotograf-yukleme > Edit code
// GEREKLİ BINDING: NISAN_FILES -> omer-sumeyye-nisan-2026
// ÖNEMLİ: Bu dosyayı yalnızca Cloudflare Worker'a yapıştırın, herkese açık GitHub'a KOYMAYIN.
const ALLOWED_ORIGIN = 'https://kamilburak16-hue.github.io';
const PREFIX = 'nisan-2026/';
const PART_SIZE = 8 * 1024 * 1024; // 8 MiB; R2 multipart alt sınırı 5 MiB (son bölüm hariç)
const MAX_BYTES = 8 * 1024 * 1024 * 1024; // tek dosyada en çok 8 GiB
const MAX_PARTS = 1024;
const EXT = /\.(jpe?g|png|heic|heif|webp|gif|bmp|tiff?|avif|mp4|mov|m4v|webm|avi|3gp|mkv)$/i;
const CORS = {
  'Access-Control-Allow-Origin': ALLOWED_ORIGIN,
  'Access-Control-Allow-Methods': 'GET, POST, PUT, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Access-Control-Max-Age': '86400',
  'Vary': 'Origin',
  'Cache-Control': 'no-store'
};
function answer(body, status = 200) {
  return new Response(JSON.stringify(body), {status, headers: {...CORS, 'Content-Type': 'application/json; charset=utf-8'}});
}
const goodKey = x => typeof x === 'string' && /^nisan-2026\/[0-9a-f-]{36}_[a-zA-Z0-9._-]{1,100}$/.test(x);
function metaType(filename, mime) {
  if (typeof mime === 'string' && /^(image|video)\/[a-zA-Z0-9.+-]{2,64}$/.test(mime)) return mime;
  const ext = filename.toLowerCase().split('.').pop();
  return ({heic:'image/heic', heif:'image/heif', mov:'video/quicktime', mp4:'video/mp4', jpg:'image/jpeg', jpeg:'image/jpeg', png:'image/png', webp:'image/webp', m4v:'video/x-m4v', webm:'video/webm', avif:'image/avif', gif:'image/gif', bmp:'image/bmp', tif:'image/tiff', tiff:'image/tiff', avi:'video/x-msvideo', mkv:'video/x-matroska', '3gp':'video/3gpp'})[ext] || 'application/octet-stream';
}
function cleanName(name) {
  return name.replace(/[^A-Za-z0-9._-]/g, '_').replace(/^\.+/, '_').slice(-90) || 'dosya.bin';
}
function readKey(url) { const key=url.searchParams.get('key'); if (!goodKey(key)) throw new Error('Geçersiz dosya kimliği'); return key; }
function readId(url) { const id=url.searchParams.get('uploadId'); if (!id || id.length > 200) throw new Error('Geçersiz yükleme kimliği'); return id; }
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/health' && request.method === 'GET') {
      return answer({ok: Boolean(env.NISAN_FILES), service: 'nisan-r2-upload', status: 'ready'});
    }
    if (request.method === 'OPTIONS') {
      if (request.headers.get('Origin') !== ALLOWED_ORIGIN) return new Response(null,{status:403});
      return new Response(null,{status:204,headers:CORS});
    }
    // Tarayıcıda sadece nişan sitemizden kullanılmasına izin ver. Bu tek başına botlara karşı tam koruma DEĞİLDİR.
    if (request.headers.get('Origin') !== ALLOWED_ORIGIN) return answer({ok:false,error:'Bu adres üzerinden yükleme yapılamaz.'},403);
    if (!env.NISAN_FILES) return answer({ok:false,error:'R2 bağlantısı eksik.'},503);
    try {
      const b = env.NISAN_FILES;
      if (url.pathname === '/start' && request.method === 'POST') {
        const info = await request.json();
        const name = String(info?.name || '');
        const size = Number(info?.size);
        if (!EXT.test(name) || name.length > 255 || !Number.isSafeInteger(size) || size < 1 || size > MAX_BYTES) {
          return answer({ok:false,error:'Dosya türü veya boyutu desteklenmiyor. En fazla 8 GB.'},400);
        }
        const key = PREFIX + crypto.randomUUID() + '_' + cleanName(name);
        const mime = metaType(name, info?.type);
        if (size <= PART_SIZE) {
          return answer({ok:true,key,multipart:false,partSize:PART_SIZE});
        }
        const mpu = await b.createMultipartUpload(key, {httpMetadata:{contentType:mime},customMetadata:{originalName:name, event:'omer-sumeyye-2026'}});
        return answer({ok:true,key,multipart:true,uploadId:mpu.uploadId,partSize:PART_SIZE});
      }
      if (url.pathname === '/single' && request.method === 'PUT') {
        const key = readKey(url);
        const size = Number(url.searchParams.get('size'));
        if (!Number.isSafeInteger(size) || size < 1 || size > PART_SIZE) return answer({ok:false,error:'Dosya boyutu geçersiz.'},400);
        if (Number(request.headers.get('Content-Length')) > PART_SIZE) return answer({ok:false,error:'Dosya büyük.'},413);
        const bytes = await request.arrayBuffer();
        if (bytes.byteLength !== size) return answer({ok:false,error:'Dosya eksik aktarıldı.'},400);
        // Rastgele üretilmiş anahtar, başka dosyayı yanlışlıkla ezmeyi önler.
        const filename = key.split('_').slice(1).join('_');
        const object = await b.put(key, bytes, {onlyIf:{etagDoesNotMatch:'*'},httpMetadata:{contentType:metaType(filename, '')}});
        if (!object) return answer({ok:false,error:'Dosya çakışması.'},409);
        return answer({ok:true,size:object.size});
      }
      if (url.pathname === '/part' && request.method === 'PUT') {
        const key = readKey(url), uploadId = readId(url);
        const partNumber = Number(url.searchParams.get('partNumber'));
        if (!Number.isInteger(partNumber) || partNumber < 1 || partNumber > MAX_PARTS) return answer({ok:false,error:'Geçersiz bölüm.'},400);
        if (Number(request.headers.get('Content-Length')) > PART_SIZE) return answer({ok:false,error:'Bölüm büyük.'},413);
        const bytes = await request.arrayBuffer();
        if (bytes.byteLength < 1 || bytes.byteLength > PART_SIZE) return answer({ok:false,error:'Bölüm boyutu geçersiz.'},400);
        const upload = b.resumeMultipartUpload(key, uploadId);
        const part = await upload.uploadPart(partNumber, bytes);
        return answer({ok:true,partNumber:part.partNumber,etag:part.etag});
      }
      if (url.pathname === '/finish' && request.method === 'POST') {
        const body = await request.json();
        const key = body?.key, uploadId = body?.uploadId, size = Number(body?.size);
        if (!goodKey(key) || typeof uploadId !== 'string' || uploadId.length > 200 || !Number.isSafeInteger(size) || size < 1 || size > MAX_BYTES) return answer({ok:false,error:'Geçersiz işlem.'},400);
        const parts = body?.parts;
        if (!Array.isArray(parts) || !parts.length || parts.length > MAX_PARTS || parts.some((p,i)=> p.partNumber !== i+1 || typeof p.etag !== 'string' || p.etag.length > 150)) return answer({ok:false,error:'Bölüm listesi geçersiz.'},400);
        const upload = b.resumeMultipartUpload(key, uploadId);
        const obj = await upload.complete(parts);
        if (!obj || obj.size !== size) return answer({ok:false,error:'Dosya boyutu uyuşmuyor; yöneticiyle görüşün.'},409);
        return answer({ok:true,size:obj.size});
      }
      if (url.pathname === '/status' && request.method === 'GET') {
        const key = readKey(url);
        const o = await b.head(key);
        return answer({ok:true,exists:!!o,size:o?.size ?? null});
      }
      return answer({ok:false,error:'İşlem bulunamadı.'},404);
    } catch(err) {
      console.error('upload worker error',String(err));
      return answer({ok:false,error:'Yükleme sırasında teknik hata oluştu.'},500);
    }
  }
};
