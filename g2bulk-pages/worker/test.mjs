import test from 'node:test';import assert from 'node:assert/strict';import worker from './index.mjs';
const env={APP_PASSWORD:'test-password-only',SESSION_SECRET:'this-is-not-a-real-production-secret',ALLOWED_ORIGIN:'https://example.github.io',LOGIN_LIMIT:{limit:async()=>({success:true})}};
const req=(path,options={})=>new Request('https://worker.example'+path,options);
test('auth, proxy, read-only, and rate limit with mocked upstream',async()=>{
 assert.equal((await worker.fetch(req('/games'),env)).status,401);
 const login=p=>req('/login',{method:'POST',body:JSON.stringify({password:p})});
 assert.equal((await worker.fetch(login('bad'),env)).status,401);
 assert.equal((await worker.fetch(login(env.APP_PASSWORD),{...env,LOGIN_LIMIT:{limit:async()=>({success:false})}})).status,429);
 assert.equal((await worker.fetch(login(env.APP_PASSWORD),{...env,SESSION_SECRET:''})).status,503);
 const r=await worker.fetch(login(env.APP_PASSWORD),env);assert.equal(r.status,200);const {token}=await r.json();const headers={Authorization:'Bearer '+token,Origin:env.ALLOWED_ORIGIN};
 const original=globalThis.fetch;globalThis.fetch=async url=>Response.json(String(url).endsWith('catalogue')?{success:true,catalogues:[{name:'60 UC',amount:0.88}]}:{success:true,games:[{code:'pubgm',name:'PUBG Mobile',image_url:'/images/pubgm.png'}]});
 try{const games=await worker.fetch(req('/games',{headers}),env);assert.equal(games.status,200);assert.equal(games.headers.get('Access-Control-Allow-Origin'),env.ALLOWED_ORIGIN);assert.equal((await games.json()).games[0].code,'pubgm');const catalogue=await worker.fetch(req('/games/pubgm/catalogue',{headers}),env);assert.equal((await catalogue.json()).catalogues[0].amount,0.88);assert.equal((await worker.fetch(req('/games',{headers:{Authorization:'Bearer '+token+'x'}}),env)).status,401);assert.equal((await worker.fetch(req('/games',{headers:{Origin:'https://wrong.example'}}),env)).status,403);assert.equal((await worker.fetch(req('/games/pubgm/order',{method:'POST',headers}),env)).status,405);}finally{globalThis.fetch=original;}
});
