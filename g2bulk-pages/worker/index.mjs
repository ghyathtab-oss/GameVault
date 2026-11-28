const enc = new TextEncoder();
const api = 'https://api.g2bulk.com/v1';
const b64 = bytes => btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
async function digest(text){return new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(text)));}
function equal(a,b){let x=a.length^b.length;for(let i=0;i<Math.max(a.length,b.length);i++)x|=(a[i]||0)^(b[i]||0);return x===0;}
async function sign(value,env){const key=await crypto.subtle.importKey('raw',enc.encode(env.SESSION_SECRET+'\0'+env.APP_PASSWORD),{name:'HMAC',hash:'SHA-256'},false,['sign']);return b64(new Uint8Array(await crypto.subtle.sign('HMAC',key,enc.encode(value))));}
async function valid(token,env){const parts=token.split('.');if(parts.length!==3 || !/^\d{10}$/.test(parts[0]) || !/^[\w-]{22}$/.test(parts[1]) || !/^[\w-]{43}$/.test(parts[2]))return false;const now=Math.floor(Date.now()/1000);if(+parts[0]<=now||+parts[0]>now+28800)return false;return equal(enc.encode(parts[2]),enc.encode(await sign(parts.slice(0,2).join('.'),env)));}
export default {async fetch(req,env){
 const origin=req.headers.get('Origin');const allowed=env.ALLOWED_ORIGIN;
 const headers={'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','Vary':'Origin','X-Content-Type-Options':'nosniff'};
 if(origin&&origin===allowed){headers['Access-Control-Allow-Origin']=origin;headers['Access-Control-Allow-Methods']='GET, POST, OPTIONS';headers['Access-Control-Allow-Headers']='Content-Type, Authorization';}
 const reply=(status,data)=>new Response(JSON.stringify(data),{status,headers});
 if(origin&&origin!==allowed)return reply(403,{message:'المصدر غير مسموح.'});
 if(req.method==='OPTIONS')return new Response(null,{status:204,headers});
 if(!allowed||!env.APP_PASSWORD||env.APP_PASSWORD.length<12||!env.SESSION_SECRET||env.SESSION_SECRET.length<32||!env.LOGIN_LIMIT)return reply(503,{message:'إعدادات حماية الخادم غير مكتملة.'});
 const path=new URL(req.url).pathname;
 if(path==='/login'&&req.method==='POST'){
  const ip=req.headers.get('CF-Connecting-IP')||'unknown';
  const limit=await env.LOGIN_LIMIT.limit({key:ip});if(!limit.success)return reply(429,{message:'محاولات كثيرة، أعد المحاولة بعد دقيقة.'});
  let body;try{if(Number(req.headers.get('Content-Length'))>4096)return reply(413,{message:'طلب كبير جدًا.'});const raw=await req.text();if(raw.length>4096)return reply(413,{message:'طلب كبير جدًا.'});body=JSON.parse(raw);}catch{return reply(400,{message:'طلب غير صالح.'});}
  if(typeof body?.password!=='string'||body.password.length>512||!equal(await digest(body.password),await digest(env.APP_PASSWORD)))return reply(401,{message:'كلمة المرور غير صحيحة.'});
  const payload=(Math.floor(Date.now()/1000)+28800)+'.'+b64(crypto.getRandomValues(new Uint8Array(16)));
  return reply(200,{token:payload+'.'+await sign(payload,env)});
 }
 if(req.method!=='GET')return reply(405,{message:'القراءة فقط.'});
 const match=path.match(/^\/games\/([A-Za-z0-9_.-]{1,128})\/catalogue$/);
 if(path!=='/games'&&!match)return reply(404,{message:'مسار غير موجود.'});
 const token=(req.headers.get('Authorization')||'').replace(/^Bearer /,'');if(!await valid(token,env))return reply(401,{message:'سجل الدخول أولاً.'});
 try{
  const response=await fetch(api+(match?'/games/'+encodeURIComponent(match[1])+'/catalogue':'/games'),{headers:{Accept:'application/json'},redirect:'error',signal:AbortSignal.timeout(15000)});
  if(!response.ok)return reply(response.status===429?429:502,{message:'تعذر جلب البيانات من G2Bulk. حاول مرة أخرى.'});
  const data=await response.json();if(data.success===false)throw Error('Upstream error');
  if(!match){if(!Array.isArray(data.games))throw Error('Invalid games');return reply(200,{games:data.games.filter(g=>g&&typeof g.code==='string'&&typeof g.name==='string').map(g=>({code:g.code,name:g.name,image_url:typeof g.image_url==='string'?g.image_url:''}))});}
  if(!Array.isArray(data.catalogues))throw Error('Invalid catalogues');return reply(200,{catalogues:data.catalogues.filter(p=>p&&typeof p.name==='string'&&(typeof p.amount==='number'||(typeof p.amount==='string'&&p.amount.trim()!==''&&Number.isFinite(Number(p.amount))))).map(p=>({name:p.name,amount:p.amount,currency:typeof p.currency==='string'?p.currency:typeof data.currency==='string'?data.currency:''}))});
 }catch{return reply(502,{message:'لم يستجب G2Bulk أو تغير تنسيق البيانات. حاول لاحقًا.'});}
}};
