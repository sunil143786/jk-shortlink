import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import worker,{destination,slugValue,passwordHash,checkPassword} from '../src/index.js';

class D1 {
 constructor(){this.db=new DatabaseSync(':memory:');this.db.exec('PRAGMA foreign_keys=ON;');}
 prepare(sql){
  const db=this.db;
  function bound(args){
   return {async first(){return db.prepare(sql).get(...args)||null},async all(){return {results:db.prepare(sql).all(...args)}},async run(){const r=db.prepare(sql).run(...args);return {meta:{changes:Number(r.changes)}}}};
  }
  return {...bound([]),bind(...args){return bound(args);}};
 }
 async batch(stmts){this.db.exec('BEGIN');try{const r=[];for(const s of stmts)r.push(await s.run());this.db.exec('COMMIT');return r;}catch(e){this.db.exec('ROLLBACK');throw e;}}
}
test('destination validation and password verification',async()=>{
 assert.equal(destination('https://example.com/a','https://jk.example'),'https://example.com/a');
 for(const u of ['javascript:alert(1)','http://localhost','http://127.0.0.1','https://user:pass@example.com','https://jk.example/s/a','https://foo.local'])assert.throws(()=>destination(u,'https://jk.example'));
 assert.equal(slugValue('My-Alias'),'my-alias');
 assert.throws(()=>slugValue('ab'));assert.throws(()=>slugValue('admin'));
 const stored=await passwordHash('test-password-long');
 assert.equal(await checkPassword('test-password-long',stored),true);
 assert.equal(await checkPassword('wrong',stored),false);
});
test('owner login, member signup, link redirect, analytics, API and moderation',async()=>{
 const env={DB:new D1(),APP_SECRET:'x'.repeat(48),OWNER_PASSWORD:'unique-test-owner-password',OWNER_USERNAME:'mrjk',SIGNUPS_OPEN:'false'};
 const origin='https://jk.example';
 const pending=[];
 const req=(path,opts={})=>worker.fetch(new Request(origin+path,opts),env,{waitUntil(p){pending.push(p)}});
 const form=(path,fields,cookie='',extra={})=>req(path,{method:'POST',headers:{origin,cookie,'content-type':'application/x-www-form-urlencoded',...extra},body:new URLSearchParams(fields)});
 const get=(path,cookie='')=>req(path,{headers:{cookie}});
 const csrf=async(cookie)=>{const html=await (await get('/dashboard',cookie)).text();return html.match(/name="csrf" value="([a-f0-9]+)"/)[1]};
 const session=r=>r.headers.get('set-cookie').split(';')[0];
 assert.equal((await get('/health')).status,200);
 const home=await get('/');
 assert.equal(home.status,200);
 const homeHtml=await home.text();
 assert.match(homeHtml,/<h1>JK Shortlink<\/h1>/);
 assert.match(homeHtml,/<meta name="admaven-placement" content="BpjwFrjk4">/);
 assert.match(homeHtml,/rel="canonical" href="https:\/\/jk.example\/"/);
 assert.match(homeHtml,/"@type":"WebSite"/);
 assert.match(await (await get('/robots.txt')).text(),/Sitemap: https:\/\/jk.example\/sitemap.xml/);
 assert.match(await (await get('/sitemap.xml')).text(),/<loc>https:\/\/jk.example\/<\/loc>/);
 assert.doesNotMatch(homeHtml,/\/ads\/|bauval\.org/);
 assert.equal((await get('/ads/300x250')).status,410);
 assert.doesNotMatch(await (await get('/login')).text(),/\/ads\/|bauval\.org/);
 assert.equal((await get('/login')).headers.get('referrer-policy'),'same-origin');
 assert.equal((await form('/signup',{username:'member1',password:'member-password-123'})).status,403);
 const ownerFields={username:'mrjk',password:env.OWNER_PASSWORD};
 for(const extra of [{origin:'null'},{origin:'null','sec-fetch-site':'cross-site'},{origin:'null','sec-fetch-site':'same-site'},{origin:'https://evil.example','sec-fetch-site':'same-origin'}]){
  assert.equal((await form('/login',ownerFields,'',extra)).status,403);
 }
 let ownerRes=await form('/login',ownerFields,'',{origin:'null','sec-fetch-site':'same-origin'});
 assert.equal(ownerRes.status,303);
 const owner=session(ownerRes), ownerCsrf=await csrf(owner);
 env.Secret='mock-secret-not-real';
 assert.equal((await (await get('/health')).json()).admaven_configured,false);
 env.ADMAVEN_USE_LEGACY_SECRET='true';
 assert.equal((await (await get('/health')).json()).admaven_configured,true);
 const originalFetch=globalThis.fetch;
 let calls=0, failure=false;
 globalThis.fetch=async (url,opts)=>{
  calls++;
  assert.equal(url,'https://publishers.ad-maven.com/api/public/content_locker');
  assert.equal(opts.headers.Authorization,'Bearer '+(env.ADMAVEN_API_KEY||env.Secret));
  assert.equal(opts.redirect,'error');
  assert.equal(JSON.parse(opts.body).url,'https://example.com/authorized');
  if(failure==='wrong-target')return Response.json({type:'created',message:[{short:'wrong',destination_url:'https://different.example/'}]});
  if(failure)return Response.json({type:'error',message:'Invalid API key; private response value'},{status:401});
  return calls===2?Response.json({type:'created',message:[{short:'test',destination_url:'https://example.com/authorized'}]}):Response.json({type:'created',message:{desturl:'https://speedy-links.com/s?test'}});
 };
 try{
  assert.equal((await form('/links',{csrf:ownerCsrf,url:'https://example.com/authorized',alias:'sponsored-test',mode:'monetized'},owner)).status,400);
  assert.equal(calls,0);
  assert.equal((await form('/links',{csrf:ownerCsrf,url:'https://example.com/authorized',alias:'sponsored-test',mode:'monetized',rights:'yes'},owner)).status,200);
  assert.equal(calls,1);
  const sponsored=await get('/s/sponsored-test');
  assert.equal(sponsored.status,200);
  const markup=await sponsored.text();
  assert.match(markup,/Sponsored link/);
  assert.match(markup,/https:\/\/speedy-links\.com\/s\?test/);
  assert.doesNotMatch(markup,/mock-secret-not-real/);
  await Promise.all(pending);
  assert.equal((await form('/links',{csrf:ownerCsrf,url:'https://example.com/authorized',alias:'sponsored-test',mode:'monetized',rights:'yes'},owner)).status,400);
  assert.equal(calls,1);
  env.ADMAVEN_API_KEY='preferred-mock-secret';
  assert.equal((await form('/links',{csrf:ownerCsrf,url:'https://example.com/authorized',alias:'sponsored-preferred',mode:'monetized',rights:'yes'},owner)).status,200);
  assert.equal(calls,2);
  assert.match(await (await get('/s/sponsored-preferred')).text(),/https:\/\/speedy-links\.com\/s\?test/);
  failure=true;
  const failed=await form('/links',{csrf:ownerCsrf,url:'https://example.com/authorized',alias:'sponsored-failed',mode:'monetized',rights:'yes'},owner);
  assert.equal(failed.status,400);
  const failedHtml=await failed.text();
  assert.match(failedHtml,/HTTP 401/);
  assert.doesNotMatch(failedHtml,/private response value/);
  assert.equal(env.DB.db.prepare("SELECT COUNT(*) AS n FROM links WHERE slug='sponsored-failed'").get().n,0);
  failure='wrong-target';
  assert.equal((await form('/links',{csrf:ownerCsrf,url:'https://example.com/authorized',alias:'sponsored-mismatch',mode:'monetized',rights:'yes'},owner)).status,400);
  assert.equal(env.DB.db.prepare("SELECT COUNT(*) AS n FROM links WHERE slug='sponsored-mismatch'").get().n,0);
 }finally{globalThis.fetch=originalFetch;}
 assert.doesNotMatch(await (await get('/dashboard',owner)).text(),/\/ads\/|bauval\.org/);
 assert.doesNotMatch(await (await get('/admin',owner)).text(),/\/ads\/|bauval\.org/);
 assert.equal((await form('/admin/signup',{csrf:ownerCsrf,open:'1'},owner)).status,303);
 let memberRes=await form('/signup',{username:'member1',password:'member-password-123'});
 assert.equal(memberRes.status,303);
 const member=session(memberRes), memberCsrf=await csrf(member);
 assert.equal((await get('/admin',member)).status,403);
 assert.equal((await form('/links',{csrf:memberCsrf,url:'https://example.org',mode:'monetized',rights:'yes'},member)).status,400);
 assert.doesNotMatch(await (await get('/dashboard',member)).text(),/option value="monetized">AdMaven —/);
 assert.equal((await get('/earnings')).status,303);
 assert.match(await (await get('/earnings',member)).text(),/Withdraw unavailable/);
 assert.equal((await form('/links',{csrf:'wrong',url:'https://example.com'},member)).status,403);
 let created=await form('/links',{csrf:memberCsrf,url:'https://example.com/path',alias:'hello'},member);
 assert.equal(created.status,200);
 assert.match(await created.text(),/https:\/\/jk.example\/s\/hello/);
 const redirect=await get('/s/hello');
 assert.equal(redirect.status,302);assert.equal(redirect.headers.get('location'),'https://example.com/path');
 await Promise.all(pending);
 assert.match(await (await get('/analytics?slug=hello',member)).text(),/Total visits/);
 const memberDashboard=await (await get('/dashboard',member)).text();
 assert.match(memberDashboard,/JK Member/);assert.match(memberDashboard,/Today/);assert.match(memberDashboard,/This month/);assert.match(memberDashboard,/Last 7 days/);assert.match(memberDashboard,/Daily tracking from/);assert.match(memberDashboard,/Earnings.*Not enabled/);
 assert.equal(env.DB.db.prepare('SELECT SUM(views) AS n FROM member_daily_views WHERE user_id=(SELECT id FROM users WHERE username=?)').get('member1').n,1);
 assert.notEqual(env.DB.db.prepare('SELECT SUM(views) AS n FROM member_daily_views WHERE user_id=(SELECT id FROM users WHERE username=?)').get('mrjk').n,0);
 assert.equal((await form('/admin/link',{csrf:ownerCsrf,slug:'hello'},owner)).status,303);
 assert.equal((await get('/s/hello')).status,404);
 await form('/link-toggle',{csrf:memberCsrf,slug:'hello'},member);
 assert.equal((await get('/s/hello')).status,404);
 const timed=await form('/links',{csrf:memberCsrf,url:'https://example.com/verify',alias:'timed-link',mode:'verification'},member);
 assert.equal(timed.status,200);
 assert.match(await timed.text(),/timed-link/);
 const filtered=await (await get('/dashboard?mode=verification&q=timed',member)).text();
 assert.match(filtered,/timed-link/);
 assert.doesNotMatch(filtered,/https:\/\/jk\.example\/s\/hello/);
 assert.match(await (await get('/dashboard?q=nonexistent',member)).text(),/No matching links/);
 assert.match(await (await get('/dashboard?q=%3Cscript%3E',member)).text(),/value="&lt;script&gt;"/);
 for(let i=0;i<26;i++)env.DB.db.prepare('INSERT INTO links(slug,user_id,destination,created) SELECT ?,id,?,? FROM users WHERE username=?').run('page-'+String(i).padStart(2,'0'),'https://example.com/page',100+i,'member1');
 const pageTwo=await (await get('/dashboard?q=page-&page=2',member)).text();
 assert.match(pageTwo,/Page 2 of 2/);
 assert.match(pageTwo,/page-00/);
 assert.doesNotMatch(pageTwo,/\/s\/page-25/);
 const timedPage=await get('/s/timed-link');
 assert.equal(timedPage.status,200);
 const timedHtml=await timedPage.text();
 assert.match(timedHtml,/data-timer="10"/);
 assert.match(timedHtml,/Get Link/);
 assert.match(await (await get('/dashboard',owner)).text(),/Simple link — 10-second countdown/);
 assert.doesNotMatch(timedHtml,/bauval\.org|\/ads\//);
 const token=timedHtml.match(/name="token" value="([a-f0-9]{64})"/)[1];
 assert.equal((await form('/s/timed-link',{token})).status,425);
 assert.equal((await form('/s/timed-link',{token},'',{origin:'https://evil.example'})).status,403);
 env.DB.db.exec('UPDATE verification_attempts SET ready_at=0');
 const completed=await form('/s/timed-link',{token});
 assert.equal(completed.status,303);
 assert.equal(completed.headers.get('location'),'https://example.com/verify');
 assert.equal((await form('/s/timed-link',{token})).status,410);
 assert.equal(env.DB.db.prepare("SELECT completed FROM verification_links WHERE slug='timed-link'").get().completed,1);
 assert.match(await (await get('/admin',owner)).text(),/Completed waits/);
 const keyPage=await form('/api-key',{csrf:memberCsrf},member);
 const key=(await keyPage.text()).match(/jk_[a-f0-9]{64}/)[0];
 const api=await req('/api/v1/shorten',{method:'POST',headers:{authorization:'Bearer '+key,'content-type':'application/json'},body:JSON.stringify({url:'https://example.net',alias:'api-link'})});
 assert.equal(api.status,201);
 assert.equal((await api.json()).slug,'api-link');
 assert.equal((await form('/report',{slug:'api-link',reason:'Test report'},'')).status,200);
 assert.match(await (await get('/admin',owner)).text(),/Test report/);
 assert.equal((await form('/logout',{csrf:memberCsrf},member)).status,303);
 assert.equal((await get('/dashboard',member)).status,303);
});
