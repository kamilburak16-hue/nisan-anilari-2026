// Cloudflare Worker — yalnızca pCloud'un herkese açık yükleme durumunu sorgular.
// Küçük (40 MiB altı) fotoğrafları pCloud'a iletir; büyük videolar buradan GEÇMEZ. Şifre / hesap yetkisi yok.
const PCLOUD_REQUEST = 'e1i7ZlJwTDtdaaX0Wkn7N0lp2iyFNEz1X';
const ORIGIN = 'https://kamilburak16-hue.github.io';
function answer(body, status=200, requestOrigin='') {
  const headers = {
    'Content-Type':'application/json; charset=utf-8',
    'Cache-Control':'no-store',
    'Vary':'Origin',
    'X-Content-Type-Options':'nosniff',
  };
  if(requestOrigin===ORIGIN)headers['Access-Control-Allow-Origin']=ORIGIN;
  return new Response(JSON.stringify(body),{status,headers});
}
export default {
  async fetch(request) {
    const origin=request.headers.get('Origin')||'';
    const url=new URL(request.url);
    if(request.method==='OPTIONS'){
      if(origin!==ORIGIN)return answer({error:'Forbidden'},403,origin);
      return new Response(null,{status:204,headers:{
        'Access-Control-Allow-Origin':ORIGIN,
        'Access-Control-Allow-Methods':'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers':'Content-Type',
        'Access-Control-Max-Age':'3600',
        'Vary':'Origin'
      }});
    }
    if(url.pathname==='/upload'){
      if(request.method!=='POST')return answer({error:'Method not allowed'},405,origin);
      if(origin!==ORIGIN)return answer({error:'Forbidden'},403,origin);
      const ct=request.headers.get('Content-Type')||'';
      if(!/^multipart\/form-data;\s*boundary=/i.test(ct))return answer({error:'Invalid content type'},415,origin);
      const contentLength=Number(request.headers.get('Content-Length')||0);
      if(contentLength>50*1024*1024)return answer({error:'File too large for proxy'},413,origin);
      const target=new URL('https://eapi.pcloud.com/uploadtolink');
      target.searchParams.set('code',PCLOUD_REQUEST);
      target.searchParams.set('nopartial','1');
      try{
        const upstream=await fetch(target.toString(),{
          method:'POST',body:request.body,headers:{'Content-Type':ct},
          duplex:'half',
        });
        if(!upstream.ok)return answer({error:'pCloud request failed'},502,origin);
        const p=await upstream.json();
        const result=Number(p.result);
        if(!Number.isFinite(result))return answer({error:'Unexpected pCloud response'},502,origin);
        return answer({result},200,origin);
      }catch(err){return answer({error:'pCloud upload unavailable'},502,origin);}
    }
    if(request.method!=='GET')return answer({error:'Method not allowed'},405,origin);
    if(url.pathname==='/health')return answer({ok:true,service:'nisan-pcloud-progress'},200,origin);
    if(url.pathname!=='/progress')return answer({error:'Not found'},404,origin);
    if(origin!==ORIGIN)return answer({error:'Forbidden'},403,origin);
    const hash=url.searchParams.get('hash')||'';
    if(!/^[0-9a-f]{32}$/i.test(hash))return answer({error:'Bad hash'},400,origin);
    const target=new URL('https://eapi.pcloud.com/uploadlinkprogress');
    target.searchParams.set('code',PCLOUD_REQUEST);
    target.searchParams.set('progresshash',hash);
    try{
      const upstream=await fetch(target.toString(),{
        method:'GET',
        headers:{Accept:'application/json'},
        cf:{cacheTtl:0,cacheEverything:false},
      });
      if(!upstream.ok)return answer({error:'pCloud temporarily unavailable'},502,origin);
      const p=await upstream.json();
      const result=Number(p.result);
      if(!Number.isFinite(result))return answer({error:'Unexpected pCloud response'},502,origin);
      return answer({
        result,
        finished:p.finished===true,
        total:Number(p.total)||0,
        uploaded:Number(p.uploaded)||0
      },200,origin);
    }catch(err){return answer({error:'pCloud progress unavailable'},502,origin);}
  }
};
