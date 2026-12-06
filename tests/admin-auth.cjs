const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const {createClient}=require('../admin-auth.js');
const initial={access_token:'old-token',refresh_token:'old-refresh',expires_in:3600,user:{id:'admin-id',email:'admin@example.test'}};
const fresh={...initial,access_token:'new-token',refresh_token:'new-refresh'};
const response=(status,body={})=>new Response(JSON.stringify(body),{status});
const make=(fetchImpl,onExpired=()=>{})=>createClient({url:'https://auth.example.test',apiKey:'public-key',fetchImpl,now:()=>1000000,onExpired});
(async()=>{
  // Fresh logins send their JWT and retain the refresh token only in memory.
  let calls=[];let expired=0;
  let client=make(async(url,options)=>{calls.push({url,options});return response(200,{data:'saved'});},()=>expired++);
  client.setSession(initial);
  await client.authenticatedFetch('https://worker.example.test/admin/db-write',{method:'POST',headers:{'Content-Type':'application/json'},body:'{"path":"licencias2"}'});
  assert.equal(calls.length,1);assert.equal(calls[0].options.headers.Authorization,'Bearer old-token');
  assert.equal(client.getSession().refresh_token,'old-refresh');assert.equal(expired,0);
  // An expired session renews before the first write; concurrent writes share one refresh.
  calls=[];
  client=make(async(url,options)=>{calls.push({url,options});if(url.includes('refresh_token'))return response(200,fresh);assert.equal(options.headers.Authorization,'Bearer new-token');return response(200);});
  client.setSession({...initial,expires_at:999});
  await Promise.all([client.authenticatedFetch('/write-a'),client.authenticatedFetch('/write-b')]);
  assert.equal(calls.filter(c=>c.url.includes('refresh_token')).length,1);
  assert.equal(calls.length,3);assert.equal(client.getSession().refresh_token,'new-refresh');
  assert.equal(client.getSession().expires_at,4600000,'Refresh expiry must use the new response, not an already converted timestamp');
  assert.deepEqual(JSON.parse(calls[0].options.body),{refresh_token:'old-refresh'});
  // A Worker 401 is rejected before mutation: renew and repeat the identical request once.
  calls=[];let writes=0;
  client=make(async(url,options)=>{calls.push({url,options});if(url.includes('refresh_token'))return response(200,fresh);return response(++writes===1?401:200);});
  client.setSession(initial);await client.authenticatedFetch('/write',{method:'POST',body:'unchanged form'});
  assert.equal(writes,2);assert.equal(calls[0].options.body,calls[2].options.body);
  // A network error or server error must not duplicate a license creation.
  for(const failure of ['network',500,403]){
    calls=[];client=make(async(url)=>{calls.push(url);if(failure==='network')throw Error('offline');return response(failure);});client.setSession(initial);
    if(failure==='network')await assert.rejects(client.authenticatedFetch('/write'),/conectar/);
    else assert.equal((await client.authenticatedFetch('/write')).status,failure);
    assert.equal(calls.length,1);assert.ok(client.getSession());
  }
  // Invalid refresh requires login and never sends the write.
  calls=[];expired=0;client=make(async url=>{calls.push(url);return response(400);},()=>expired++);client.setSession({...initial,expires_at:999});
  await assert.rejects(client.authenticatedFetch('/write'),/datos del formulario se conservan/);
  assert.equal(calls.length,1);assert.equal(expired,1);assert.equal(client.getSession(),null);
  // Transient refresh failure retains the session and is retryable without new credentials.
  let offline=true;client=make(async url=>{if(offline)throw Error('offline');return response(200,url.includes('refresh_token')?fresh:{});});client.setSession({...initial,expires_at:999});
  await assert.rejects(client.authenticatedFetch('/write'),/conectar/);assert.ok(client.getSession());offline=false;await client.authenticatedFetch('/write');
  // Logout during refresh must not resurrect a session or submit the pending license.
  let finish;calls=[];client=make(async url=>{calls.push(url);return new Promise(resolve=>finish=resolve);});client.setSession({...initial,expires_at:999});
  const waiting=client.authenticatedFetch('/write');client.clearSession();finish(response(200,fresh));
  await assert.rejects(waiting,/sesión venció/);assert.equal(client.getSession(),null);assert.equal(calls.length,1);
  // Do not continue an old write under a newly logged in account.
  client=make(async()=>new Promise(resolve=>finish=resolve));client.setSession(initial);const pending=client.authenticatedFetch('/write');await new Promise(resolve=>setImmediate(resolve));client.clearSession();client.setSession({...fresh,user:{id:'other-admin'}});finish(response(401));await assert.rejects(pending,/sesión venció/);
  const html=fs.readFileSync('index.html','utf8');
  for(const match of html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi))if(match[1].trim())new vm.Script(match[1]);
  assert.equal(html.includes('adminAuthHeaders'),false);
  assert.ok(html.includes('adminAuth.setSession(j)'));
  assert.ok(html.includes("adminAuth.authenticatedFetch(ADMIN_PROXY_URL + '/admin/db-write'"));
  assert.ok(html.includes("adminAuth.authenticatedFetch(ADMIN_PROXY_URL + '/admin/picto-db-write'"));
  console.log('✓ Sesión fresca, renovación compartida, reintento 401, errores sin duplicados, reingreso, desconexión y cierre de sesión.');
})();
