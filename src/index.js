import {schema} from './schema.js';
import {esc,hidden,fmt,layout,js,card,authForm,landing,verificationPage} from './ui.js';
const encoder=new TextEncoder();
const DAY=86400, SESSION=7*DAY, PASSWORD_ROUNDS=100000;
const now=()=>Math.floor(Date.now()/1000);
const IST_OFFSET=19800;
const localDay=t=>Math.floor((t+IST_OFFSET)/DAY);
const dayLabel=d=>new Intl.DateTimeFormat('en-IN',{day:'numeric',month:'short',timeZone:'UTC'}).format(new Date(d*DAY*1000));
const hex=b=>Array.from(new Uint8Array(b),n=>n.toString(16).padStart(2,'0')).join('');
const random=(n=32)=>hex(crypto.getRandomValues(new Uint8Array(n)));
const hash=async s=>hex(await crypto.subtle.digest('SHA-256',encoder.encode(s)));
const q=(db,sql,...params)=>db.prepare(sql).bind(...params);
const one=(db,sql,...params)=>q(db,sql,...params).first();
const all=async(db,sql,...params)=>(await q(db,sql,...params).all()).results;
const run=(db,sql,...params)=>q(db,sql,...params).run();
const timingEqual=(a,b)=>{a=String(a);b=String(b);let d=a.length^b.length;for(let i=0;i<Math.max(a.length,b.length);i++)d|=(a.charCodeAt(i)||0)^(b.charCodeAt(i)||0);return d===0;};
export async function passwordHash(password,salt=random(16)){
 const key=await crypto.subtle.importKey('raw',encoder.encode(password),'PBKDF2',false,['deriveBits']);
 const bits=await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:encoder.encode(salt),iterations:PASSWORD_ROUNDS},key,256);
 return salt+':'+hex(bits);
}
export async function checkPassword(password,stored){
 return typeof stored==='string'&&/^[a-f0-9]{32}:[a-f0-9]{64}$/.test(stored)&&timingEqual(await passwordHash(password,stored.split(':')[0]),stored);
}
export function destination(raw,origin){
 if(typeof raw!=='string'||raw.length>2048) throw Error('Enter a valid URL (max 2048 characters).');
 let u;try{u=new URL(raw.trim())}catch{throw Error('Enter a full https:// or http:// URL.');}
 const h=u.hostname.toLowerCase().replace(/\.$/,'');
 if(!['https:','http:'].includes(u.protocol)||u.username||u.password||!h.includes('.')||/^\d+(\.\d+){3}$/.test(h)||h.includes(':')||/\.(localhost|local|internal|test|invalid|onion)$/.test(h)||h==='localhost'||u.origin===origin||h===new URL(origin).hostname)throw Error('This destination is not allowed.');
 return u.href;
}
export function slugValue(raw){
 const s=String(raw||'').trim().toLowerCase();
 if(s&&!/^[a-z0-9][a-z0-9_-]{2,39}$/.test(s))throw Error('Alias must be 3–40 letters, numbers, hyphens or underscores.');
 if(['login','signup','logout','dashboard','admin','report','terms','api','api-settings','app','health','robots','favicon'].includes(s))throw Error('Choose another alias.');
 return s;
}
function ready(env){return !!env.DB&&typeof env.APP_SECRET==='string'&&env.APP_SECRET.length>=32&&typeof env.OWNER_PASSWORD==='string'&&env.OWNER_PASSWORD.length>=16;}
function cookie(value,age){return 'jk_session='+value+'; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age='+age;}
function headers(extra={}){
 return {'cache-control':'no-store','x-content-type-options':'nosniff','x-frame-options':'DENY','referrer-policy':'no-referrer','permissions-policy':'camera=(), microphone=(), geolocation=()','content-security-policy':"default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",...extra};
}
function page(body,title='Home',user=null,status=200,notice='',error=false,extra={},seo=null){return new Response(layout(title,body,user,notice,error,seo),{status,headers:headers({'content-type':'text/html; charset=utf-8','referrer-policy':'same-origin',...extra})});}
function json(value,status=200){return new Response(JSON.stringify(value),{status,headers:headers({'content-type':'application/json; charset=utf-8'})});}
function go(path,extra={}){return new Response(null,{status:303,headers:headers({location:path,...extra})});}
let initPromise=null;
async function init(db){
 if(!initPromise)initPromise=(async()=>{let version=null;try{version=await one(db,'SELECT id FROM schema_version WHERE id=5')}catch{}if(!version)await db.batch(schema.map(s=>db.prepare(s))); })().catch(e=>{initPromise=null;throw e});
 await initPromise;
}
async function rate(env,key,max,seconds){
 const t=now(), bucket=Math.floor(t/seconds), hashed=await hash(env.APP_SECRET+'|'+key+'|'+bucket);
 const row=await one(env.DB,'INSERT INTO rate_limits(key,hits,expires) VALUES(?,1,?) ON CONFLICT(key) DO UPDATE SET hits=hits+1 RETURNING hits',hashed,(bucket+2)*seconds);
 return Number(row.hits)<=max;
}
const ip=req=>req.headers.get('CF-Connecting-IP')||'unknown';
async function readForm(req){
 if(Number(req.headers.get('content-length')||0)>12000)throw Error('Request too large.');
 const text=await req.text();if(text.length>12000)throw Error('Request too large.');
 return Object.fromEntries(new URLSearchParams(text));
}
function sameOrigin(req,u){
 const origin=req.headers.get('origin'), site=req.headers.get('sec-fetch-site');
 // A browser may send Origin: null under a no-referrer privacy policy.
 // Accept that case only with browser-generated same-origin Fetch Metadata.
 if(site==='cross-site'||site==='same-site')return false;
 if(origin!==null&&origin!=='null')return origin===u.origin;
 return site==='same-origin';
}
async function current(req,env){
 const val=(req.headers.get('cookie')||'').match(/(?:^|;\s*)jk_session=([a-f0-9]{64})(?:;|$)/)?.[1];
 if(!val)return null;
 return one(env.DB,'SELECT u.id,u.username,u.role,s.csrf,s.hash AS session_hash FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.hash=? AND s.expires>? AND u.active=1',await hash(val),now());
}
async function startSession(env,id){
 const token=random(), csrf=random(16);
 await run(env.DB,'INSERT INTO sessions(hash,user_id,csrf,expires) VALUES(?,?,?,?)',await hash(token),id,csrf,now()+SESSION);
 return go('/dashboard',{'set-cookie':cookie(token,SESSION)});
}
const ownerName=env=>String(env.OWNER_USERNAME||'mrjk').toLowerCase();
async function registrationOpen(env){
 const row=await one(env.DB,"SELECT value FROM settings WHERE name='signups'");
 return row?.value==='1'||(!row&&env.SIGNUPS_OPEN==='true');
}
// This deployment's owner confirmed the existing encrypted binding named Secret is the AdMaven key.
const adKey=env=>{
 const preferred=typeof env.ADMAVEN_API_KEY==='string'?env.ADMAVEN_API_KEY.trim():'';
 return preferred||(env.ADMAVEN_USE_LEGACY_SECRET==='true'&&typeof env.Secret==='string'?env.Secret.trim():'');
};
const adConfigured=env=>adKey(env).length>0;
async function createLocker(env,target,slug,origin){
 let response,data;
 try{
  response=await fetch('https://publishers.ad-maven.com/api/public/content_locker',{
   method:'POST',redirect:'error',signal:AbortSignal.timeout(10000),
   headers:{'Authorization':'Bearer '+adKey(env),'Content-Type':'application/json'},
   body:JSON.stringify({title:('JK '+slug).slice(0,30),url:target})
  });
  data=await response.json();
 }catch{throw Error('AdMaven connection failed. Please try again later.');}
 // Accept only an explicit success envelope and an actual HTTPS locker URL.
 const successWords=['created','success','ok'];
 const successValue=v=>typeof v==='string'&&successWords.includes(v.toLowerCase());
 const errorValue=v=>typeof v==='string'&&['error','failed','failure','invalid','rejected'].includes(v.toLowerCase());
 const success=response.ok&&!errorValue(data?.type)&&!errorValue(data?.status)&&data?.success!==false&&
  (successValue(data?.type)||successValue(data?.status)||data?.success===true);
 const urlFields=['desturl','destUrl','dest_url','short_url','shortUrl','short_link','shortLink','shortened_url','shortenedUrl','locker_url','lockerUrl','link_url','linkUrl','link','url'];
 const containers=['message','data','result','content_locker','contentLocker','locker','link','links'];
 const unpack=(value,depth=0)=>{
  if(depth>3||!value)return [];
  if(Array.isArray(value))return value.length===1?unpack(value[0],depth+1):[];
  if(typeof value!=='object')return [value];
  return [value,...containers.flatMap(key=>typeof value[key]==='object'?unpack(value[key],depth+1):[])];
 };
 const envelopes=[...unpack(data?.message),...unpack(data?.data),...unpack(data?.result),data];
 const candidates=envelopes.flatMap(v=>typeof v==='string'?[v]:v&&typeof v==='object'?urlFields.map(k=>v[k]):[]);
 let actualLocker;
 if(success)for(const candidate of candidates){
  if(typeof candidate!=='string')continue;
  try{
   const parsed=new URL(destination(candidate,origin));
   if(parsed.protocol==='https:'&&parsed.pathname==='/s'&&parsed.search&&!parsed.hash&&parsed.origin!==new URL(target).origin){actualLocker=parsed.href;break;}
  }catch{}
 }
 // The live publisher panel confirms speedy-links.com/s?<short> for this account.
 // Only reconstruct from a created record whose returned original URL exactly matches the requested URL.
 if(success&&!actualLocker&&data?.type==='created'){
  const record=Array.isArray(data.message)&&data.message.length===1?data.message[0]:data.message;
  if(record&&typeof record.short==='string'&&typeof record.destination_url==='string'){
   try{
    if(new URL(record.destination_url).href===target){
     if(/^[A-Za-z0-9_-]{4,64}$/.test(record.short))actualLocker='https://speedy-links.com/s?'+record.short;
     else {
      const shortUrl=new URL(destination(record.short,origin));
      if(shortUrl.protocol==='https:'&&shortUrl.pathname==='/s'&&shortUrl.search&&!shortUrl.hash&&shortUrl.origin!==new URL(target).origin)actualLocker=shortUrl.href;
     }
    }
   }catch{}
  }
 }
 if(!actualLocker){
  // Never expose provider response text, which may include sensitive values.
  const message=typeof data?.message==='string'?data.message.toLowerCase():'';
  const status=response.status;
  let reason='Provider response did not confirm link creation.';
  if(status===401||/invalid.{0,20}(token|api.?key)|unauthori[sz]ed|authentication|invalid credentials|token.{0,16}(invalid|expired)|api.?key.{0,16}(invalid|expired)/.test(message))reason='API credentials were rejected. Check the AdMaven API key.';
  else if(/mandatory|publisher|profile|payment|account details|verify|verification|suspend|approv/.test(message))reason='Check required publisher account details, verification and eligibility.';
  else if(status===403)reason='AdMaven denied account or API access.';
  else if(status===429||/rate limit|too many requests/.test(message))reason='Provider rate limit reached. Try later.';
  else if(/url|destination|domain|link|title/.test(message))reason='Provider rejected the link details or destination.';
  else if(status>=500)reason='AdMaven service error. Try later.';
  // Return only approved schema names and known status values, never provider text or secrets.
  const known=['type','status','success','message','data','result','request_time','short','id',...urlFields];
  const shape=(v,depth=0)=>Array.isArray(v)?'array '+(v.length===1?'single '+(depth<2?shape(v[0],depth+1):'item'):'multiple or empty'):v&&typeof v==='object'?[...new Set([...known,...containers,'title','background','destination','destination_url','destinationUrl','hash','code','shortcode','short_code','short_id','short_id_url','token'])].filter(k=>Object.prototype.hasOwnProperty.call(v,k)).join(',')||'other':typeof v;
  const state=v=>successValue(v)||errorValue(v)?v.toLowerCase():typeof v;
  const diagnostic=reason==='Provider response did not confirm link creation.'?
    ' [fields: '+shape(data)+'; type: '+state(data?.type)+'; status: '+state(data?.status)+'; message: '+shape(data?.message)+'; data: '+shape(data?.data)+'; result: '+shape(data?.result)+']':'';
  throw Error('AdMaven API (HTTP '+status+'): '+reason+diagnostic);
 }
 return actualLocker;
}
async function createLink(env,user,raw,alias,origin,mode="direct",confirmed=false){
 if(!["direct","verification","monetized"].includes(mode))throw Error("Unsupported link mode.");
 if(mode==='monetized'&&(user.role!=='owner'||!adConfigured(env)))throw Error('AdMaven link creation is available only to the configured owner.');
 if(mode==='monetized'&&!confirmed)throw Error('Confirm that you have the rights to monetize this destination.');
 const target=destination(raw,origin), preferred=slugValue(alias);
 if(!await rate(env,'create:'+user.id,40,3600))throw Error('Link creation limit reached. Try again later.');
 for(let i=0;i<4;i++){
  const slug=preferred||random(5);
  if(mode==='monetized'){
   if(await one(env.DB,'SELECT slug FROM links WHERE slug=?',slug)){if(preferred)throw Error('That alias is already taken.');continue;}
   const locker=await createLocker(env,target,slug,origin);
   await env.DB.batch([q(env.DB,'INSERT INTO links(slug,user_id,destination,created) VALUES(?,?,?,?)',slug,user.id,target,now()),q(env.DB,'INSERT INTO monetized_links(slug,locker_url) VALUES(?,?)',slug,locker)]);
   return {slug,url:origin+'/s/'+slug,destination:target,mode};
  }
  try{
   if(mode==="verification"){
    await env.DB.batch([q(env.DB,'INSERT INTO links(slug,user_id,destination,created) VALUES(?,?,?,?)',slug,user.id,target,now()),q(env.DB,'INSERT INTO verification_links(slug) VALUES(?)',slug)]);
   }else{
    await run(env.DB,'INSERT INTO links(slug,user_id,destination,created) VALUES(?,?,?,?)',slug,user.id,target,now());
   }
   return {slug,url:origin+'/s/'+slug,destination:target,mode};
  }catch(e){if(!await one(env.DB,'SELECT slug FROM links WHERE slug=?',slug))throw e;}
  if(preferred)throw Error('That alias is already taken.');
 }
 throw Error('Please try another alias.');
}
function linkRows(rows,origin,user){
 if(!rows.length)return '<p>No links yet. Create your first short link above.</p>';
 return rows.map(l=>{const short=origin+'/s/'+l.slug;return '<div class="linkrow"><div class="row"><strong>'+esc(short)+'</strong><span class="muted">'+fmt(l.clicks)+' visits · '+(l.monetized?'AdMaven · ':l.timed?'Verification · '+fmt(l.completed)+' completed · ':'Direct · ')+(l.active===1?'Active':l.active===-1?'Blocked by owner':'Disabled')+'</span></div><div class="long">'+esc(l.destination)+'</div><div class="actions"><button data-copy="'+esc(short)+'" class="small copy">Copy</button><a class="btn secondary small" href="/analytics?slug='+esc(l.slug)+'">Analytics</a><form method="post" action="/link-toggle" class="inline">'+hidden('csrf',user.csrf)+hidden('slug',l.slug)+ '<button class="small danger"'+(l.active===-1?' disabled':'')+'>'+(l.active===-1?'Blocked':l.active===1?'Disable':'Enable')+'</button></form></div></div>';}).join('');
}
async function dashboard(env,user,origin,notice='',error=false,params=new URLSearchParams()){
 const stats=await one(env.DB,'SELECT COUNT(*) AS links,COALESCE(SUM(clicks),0) AS views FROM links WHERE user_id=?',user.id);
 const query=String(params.get('q')||'').trim().slice(0,120), mode=['direct','verification','monetized'].includes(params.get('mode'))?params.get('mode'):'all';
 const where="l.user_id=? AND (instr(lower(l.slug),lower(?))>0 OR instr(lower(l.destination),lower(?))>0 OR ?='') AND (?='all' OR (?='direct' AND v.slug IS NULL AND m.slug IS NULL) OR (?='verification' AND v.slug IS NOT NULL) OR (?='monetized' AND m.slug IS NOT NULL))";
 const args=[user.id,query,query,query,mode,mode,mode,mode];
 const filtered=await one(env.DB,'SELECT COUNT(*) AS n FROM links l LEFT JOIN verification_links v ON v.slug=l.slug LEFT JOIN monetized_links m ON m.slug=l.slug WHERE '+where,...args);
 const limit=25,last=Math.max(1,Math.ceil(Number(filtered.n)/limit)),requested=Number(params.get('page')||1);
 const currentPage=Math.min(last,Math.max(1,Number.isSafeInteger(requested)?requested:1));
 const rows=await all(env.DB,'SELECT l.slug,l.destination,l.clicks,l.active,v.slug AS timed,v.completed,m.slug AS monetized FROM links l LEFT JOIN verification_links v ON v.slug=l.slug LEFT JOIN monetized_links m ON m.slug=l.slug WHERE '+where+' ORDER BY l.created DESC,l.slug DESC LIMIT ? OFFSET ?',...args,limit,(currentPage-1)*limit);
 const pageLink=n=>'/dashboard?'+new URLSearchParams({q:query,mode,page:String(n)}).toString()+'#my-links';
 const filter='<form class="search-tools" method="get" action="/dashboard#my-links"><input name="q" aria-label="Search your links" placeholder="Search alias or destination" maxlength="120" value="'+esc(query)+'"><select name="mode" aria-label="Filter link type">'+[['all','All links'],['direct','Direct'],['verification','Verification'],['monetized','AdMaven']].map(([value,label])=>'<option value="'+value+'"'+(mode===value?' selected':'')+'>'+label+'</option>').join('')+'</select><button>Search</button></form>';
 const pagination='<div class="pagination">'+(currentPage>1?'<a class="btn secondary small" href="'+esc(pageLink(currentPage-1))+'">Previous</a>':'<span></span>')+'<span class="muted">Page '+currentPage+' of '+last+'</span>'+(currentPage<last?'<a class="btn secondary small" href="'+esc(pageLink(currentPage+1))+'">Next</a>':'<span></span>')+'</div>';
 const totals=await one(env.DB,'SELECT COALESCE(SUM(v.completed),0) AS n FROM verification_links v JOIN links l ON l.slug=v.slug WHERE l.user_id=?',user.id);
 const today=localDay(now()), localDate=new Date(today*DAY*1000), monthStart=Date.UTC(localDate.getUTCFullYear(),localDate.getUTCMonth(),1)/1000/DAY;
 const tracked=await one(env.DB,"SELECT value FROM settings WHERE name='daily_tracking_started'");
 const firstDay=localDay(Number(tracked?.value)||now());
 const traffic=await all(env.DB,'SELECT day,views FROM member_daily_views WHERE user_id=? AND day>=? AND day<=? ORDER BY day',user.id,Math.min(monthStart,today-6),today);
 const byDay=new Map(traffic.map(r=>[Number(r.day),Number(r.views)])), todayViews=byDay.get(today)||0;
 const monthViews=traffic.filter(r=>r.day>=monthStart).reduce((sum,r)=>sum+Number(r.views),0);
 const days=Array.from({length:7},(_,i)=>today-6+i), max=Math.max(1,...days.map(d=>byDay.get(d)||0));
 const trafficChart=days.map(d=>{const v=byDay.get(d)||0,known=d>=firstDay;return '<div class="traffic-col"><span class="traffic-value">'+(known?fmt(v):'—')+'</span><div class="traffic-track"><i style="height:'+(known?Math.max(v?4:0,Math.round(v/max*100)):0)+'%"></i></div><span>'+esc(dayLabel(d))+'</span></div>';}).join('');
 const metrics=(views)=>'<div class="period-grid">'+card('Views',fmt(views))+card('Earnings','Not enabled')+card('Referral earnings','Not enabled')+card('Average CPM','Unavailable')+'</div>';
 const sidebar='<aside class="member-sidebar"><div class="member-profile"><div class="member-avatar">'+esc(user.username.slice(0,2).toUpperCase())+'</div><strong>'+esc(user.username)+'</strong><span class="member-role">'+(user.role==='owner'?'JK Owner':'JK Member')+'</span></div><nav aria-label="Member dashboard"><a class="member-current" href="/dashboard">Overview</a><a href="#create-link">Create link</a><a href="#my-links">Manage links</a><a href="/earnings">Earnings &amp; payments</a><a href="/api-settings">Developer API</a>'+(user.role==='owner'?'<a href="/admin">Owner controls</a>':'')+'<a href="/terms">Help &amp; terms</a></nav><form method="post" action="/logout">'+hidden('csrf',user.csrf)+'<button class="member-logout">Sign out</button></form></aside>';
 const body='<div class="member-workspace">'+sidebar+'<div class="member-main"><div class="member-heading"><div><h1>Publisher overview</h1><p>Welcome, '+esc(user.username)+'</p></div><span class="member-role">'+(user.role==='owner'?'Owner':'Member')+'</span></div><section class="panel" id="create-link"><h2>Create a new link</h2><form method="post" action="/links">'+hidden('csrf',user.csrf)+'<label class="field" for="mode">Link type</label><select id="mode" name="mode"><option value="direct">Direct link — instant redirect</option><option value="verification">Simple link — 10-second countdown</option>'+(user.role==='owner'&&adConfigured(env)?'<option value="monetized">AdMaven — sponsored content locker</option>':'')+'</select><label class="field" for="url">Destination URL</label><input id="url" name="url" type="url" required maxlength="2048" placeholder="https://example.com/your-long-url"><label class="field" for="alias">Custom alias (optional)</label><input id="alias" name="alias" maxlength="40" placeholder="my-link">'+(user.role==='owner'&&adConfigured(env)?'<label class="row" style="justify-content:flex-start;margin-top:12px"><input style="width:auto" type="checkbox" name="rights" value="yes"> I have permission to monetize this destination (AdMaven links only).</label>':'')+'<button class="wide">Create short link →</button></form></section><section class="panel member-period"><div class="row"><h2>Today</h2><span class="muted">'+esc(dayLabel(today))+' · IST</span></div>'+metrics(todayViews)+'</section><section class="panel member-period"><div class="row"><h2>This month</h2><span class="muted">'+esc(new Intl.DateTimeFormat('en-IN',{month:'long',year:'numeric',timeZone:'UTC'}).format(localDate))+'</span></div>'+metrics(monthViews)+'</section><section class="panel member-period"><div class="row"><h2>Last 7 days</h2><span class="muted">Link visits</span></div><div class="traffic-chart">'+trafficChart+'</div><p class="member-note">Daily tracking from '+esc(dayLabel(firstDay))+'; earlier daily data is unavailable. Visits are not paid ad impressions.</p></section><div class="grid member-totals">'+card('All-time visits',fmt(stats.views))+card('Total links',fmt(stats.links))+card('Completed waits',fmt(totals.n))+card('Ads',user.role==='owner'&&adConfigured(env)?'Locker ready':'Pending')+'</div><section class="panel" id="my-links"><div class="row"><h2>My links</h2><span class="muted">'+fmt(filtered.n)+' matching</span></div>'+filter+(rows.length?linkRows(rows,origin,user):'<p>No matching links.</p>')+pagination+'</section></div></div>';
 return page(body,'Dashboard',user,error?400:200,notice,error);
}
async function admin(env,user){
 const stats=await one(env.DB,'SELECT (SELECT COUNT(*) FROM users) AS users,(SELECT COUNT(*) FROM links) AS links,(SELECT COALESCE(SUM(clicks),0) FROM links) AS clicks,(SELECT COUNT(*) FROM reports WHERE resolved=0) AS reports');
 const verification=await one(env.DB,'SELECT COUNT(*) AS links,COALESCE(SUM(completed),0) AS completed FROM verification_links');
 const reports=await all(env.DB,'SELECT r.id,r.slug,r.reason,l.destination,l.active FROM reports r JOIN links l ON l.slug=r.slug WHERE r.resolved=0 ORDER BY r.created DESC LIMIT 50');
 const users=await all(env.DB,'SELECT id,username,role,active FROM users ORDER BY created DESC LIMIT 50');
 const links=await all(env.DB,'SELECT l.slug,l.destination,l.active,l.clicks,u.username FROM links l JOIN users u ON u.id=l.user_id ORDER BY l.created DESC LIMIT 50');
 const csrf=hidden('csrf',user.csrf), open=await registrationOpen(env);
 const action=(path,name,val,label)=>'<form method="post" action="'+path+'">'+csrf+hidden(name,val)+'<button class="small danger">'+label+'</button></form>';
 return page('<div class="hero"><span class="pill">OWNER CONTROL</span><h1>Admin dashboard</h1><p>Monitor activity and manage reported links. AdMaven sponsored links are owner-only when configured. Monitor real link activity here.</p></div><div class="grid">'+card('Members',stats.users)+card('Links',stats.links)+card('Visits',stats.clicks)+card('Open reports',stats.reports)+'</div><section class="panel"><h2>Verification & advertising</h2><div class="grid">'+card('Timed links',fmt(verification.links))+card('Completed waits',fmt(verification.completed))+card('AdMaven',adConfigured(env)?'Key configured':'Not configured')+card('Revenue','Not connected')+'</div><p>Sponsored links use the external content locker. Counts are link activity, not paid ad impressions. Verify actual earnings in the provider dashboard.</p></section><section class="panel"><h2>Registration</h2><p>Public signups are '+(open?'open':'closed')+'. Open only once you have a moderation process.</p>'+action('/admin/signup','open',open?'0':'1',open?'Close signups':'Open signups')+'</section><section class="panel"><h2>Abuse reports</h2>'+(reports.map(r=>'<div class="linkrow"><strong>'+esc(r.slug)+'</strong><p>'+esc(r.destination)+'<br>'+esc(r.reason)+'</p><div class="actions">'+action('/admin/link','slug',r.slug,r.active===-1?'Enable link':'Disable link')+action('/admin/report','id',r.id,'Resolve report')+'</div></div>').join('')||'<p>No open reports.</p>')+'</section><section class="panel"><h2>Recent links</h2>'+links.map(l=>'<div class="linkrow"><div class="row"><strong>'+esc(l.slug)+' · '+esc(l.username)+'</strong>'+action('/admin/link','slug',l.slug,l.active===-1?'Enable':'Disable')+'</div><p>'+esc(l.destination)+' · '+fmt(l.clicks)+' visits</p></div>').join('')+'</section><section class="panel"><h2>Recent members</h2>'+users.map(v=>'<div class="linkrow row"><span>'+esc(v.username)+' · '+esc(v.role)+'</span>'+(v.role==='owner'?'Owner':action('/admin/user','id',v.id,v.active?'Suspend':'Restore'))+'</div>').join('')+'</section>','Owner',user);
}
function publicOrigin(env,url){
 if(env.PUBLIC_BASE_URL){
  try{const u=new URL(env.PUBLIC_BASE_URL);if(u.protocol==='https:'&&!u.username&&!u.password)return u.origin}catch{}
 }
 return url.origin;
}
async function route(req,env,ctx){
 const url=new URL(req.url), path=url.pathname, method=req.method, db=env.DB;
 if(path==='/health')return json({service:'jk-shortlink',configured:ready(env),earning_enabled:false,verification_enabled:true,admaven_configured:adConfigured(env)});
 if(path.startsWith('/ads/'))return new Response(null,{status:410,headers:headers()});
 if(path==='/app.js')return new Response(js,{headers:headers({'content-type':'application/javascript; charset=utf-8'})});
 const canonical=publicOrigin(env,url);
 if(path==='/robots.txt')return new Response('User-agent: *\nDisallow: /s/\nDisallow: /admin\nDisallow: /dashboard\nDisallow: /earnings\nDisallow: /api/\nDisallow: /api-settings\nDisallow: /login\nDisallow: /signup\nDisallow: /analytics\nDisallow: /qr\nDisallow: /security\nDisallow: /report\nSitemap: '+canonical+'/sitemap.xml\n',{headers:headers({'content-type':'text/plain'})});
 if(path==='/sitemap.xml')return new Response('<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>'+esc(canonical)+'/</loc></url></urlset>',{headers:headers({'content-type':'application/xml; charset=utf-8'})});
 if(!ready(env)){
  return page(landing()+'<section class="panel"><h2>Setup required</h2><p>Owner must configure the D1 binding and private Worker secrets before registration or link creation is available.</p></section>','Setup',null,path==='/'?200:503);
 }
 await init(db);
 // Public redirects do not require authentication or create a session.
 const match=path.match(/^\/s\/([a-z0-9][a-z0-9_-]{2,39})$/);
 if(match&&['GET','HEAD','POST'].includes(method)){
  const link=await one(db,'SELECT l.destination,l.active,l.slug,l.user_id,u.active AS owner_active,v.slug AS timed,m.locker_url FROM links l JOIN users u ON u.id=l.user_id LEFT JOIN verification_links v ON v.slug=l.slug LEFT JOIN monetized_links m ON m.slug=l.slug WHERE l.slug=?',match[1]);
  if(!link||link.active!==1||link.owner_active!==1)return page('<section class="panel"><h2>Link unavailable</h2><p>This link does not exist or has been disabled.</p><a href="/report?slug='+esc(match[1])+'">Report link</a></section>','Link unavailable',null,404);
  if(method==='POST'){
   if(!link.timed||!sameOrigin(req,url))return page('<h2>Invalid continuation</h2>','Forbidden',null,403);
   let f;try{f=await readForm(req)}catch{return page('<h2>Invalid continuation</h2>','Error',null,400);}
   if(!/^[a-f0-9]{64}$/.test(f.token||''))return page('<h2>Invalid continuation</h2>','Error',null,400);
   const key=await hash(f.token), t=now();
   const attempt=await one(db,'SELECT ready_at,expires FROM verification_attempts WHERE token_hash=? AND slug=?',key,link.slug);
   if(!attempt||attempt.expires<=t)return page('<section class="panel"><h2>Link session expired</h2><a class="btn" href="/s/'+esc(link.slug)+'">Start again</a></section>','Expired',null,410);
   if(attempt.ready_at>t)return page(verificationPage(link,f.token,attempt.ready_at-t),'Continue',null,425,'Please wait for the countdown.',true);
   const accepted=await one(db,'DELETE FROM verification_attempts WHERE token_hash=? AND slug=? AND ready_at<=? AND expires>? RETURNING slug',key,link.slug,t,t);
   if(!accepted)return page('<h2>Link session already used</h2><a href="/s/'+esc(link.slug)+'">Start again</a>','Expired',null,410);
   await run(db,'UPDATE verification_links SET completed=completed+1 WHERE slug=?',link.slug);
   return go(link.destination);
  }
  if((link.timed||link.locker_url)&&method==='HEAD')return new Response(null,{status:200,headers:headers({'content-type':'text/html; charset=utf-8'})});
  let token=null;
  if(link.timed){
   if(!await rate(env,'verify:'+ip(req),60,60))return page('<h2>Too many requests</h2><p>Try again in one minute.</p>','Wait',null,429);
   token=random();const t=now();
   await run(db,'INSERT INTO verification_attempts(token_hash,slug,ready_at,expires) VALUES(?,?,?,?)',await hash(token),link.slug,t+10,t+900);
  }
  if(method==='GET'){
   const country=/^[A-Z]{2}$/.test(req.cf?.country||'')?req.cf.country:'XX';
   const update=db.batch([q(db,'UPDATE links SET clicks=clicks+1 WHERE slug=?',link.slug),q(db,'INSERT INTO countries(slug,country,clicks) VALUES(?,?,1) ON CONFLICT(slug,country) DO UPDATE SET clicks=clicks+1',link.slug,country),q(db,'INSERT INTO member_daily_views(user_id,day,views) VALUES(?,?,1) ON CONFLICT(user_id,day) DO UPDATE SET views=views+1',link.user_id,localDay(now()))]).catch(()=>{});
   if(ctx?.waitUntil)ctx.waitUntil(update);else await update;
  }
  if(token)return page(verificationPage(link,token,10),'Continue',null);
  if(link.locker_url)return page('<div class="verify-shell"><section class="panel verify-card"><h1>Sponsored link</h1><p>This link uses an external AdMaven content locker. The provider may ask you to complete an offer before continuing. You can leave at any time.</p><div class="verify-destination"><span class="muted">Destination website</span><strong>'+esc(new URL(link.destination).hostname)+'</strong></div><a class="btn wide" rel="nofollow sponsored noreferrer" href="'+esc(link.locker_url)+'">Continue to AdMaven</a><p class="verify-note">Do not enter sensitive information or install anything you do not trust.</p><a href="/report?slug='+esc(link.slug)+'">Report this link</a></section></div>','Sponsored link',null);
  return new Response(null,{status:302,headers:headers({location:link.destination})});
 }
 // API keys are only accepted in the Authorization header, never a URL.
 if(path==='/api/v1/shorten'&&method==='POST'){
  const key=req.headers.get('authorization')?.match(/^Bearer (jk_[a-f0-9]{64})$/)?.[1];
  if(!key)return json({error:'Bearer API key required'},401);
  const user=await one(db,'SELECT u.id,u.role FROM api_keys k JOIN users u ON u.id=k.user_id WHERE k.hash=? AND u.active=1',await hash(key));
  if(!user)return json({error:'Invalid API key'},401);
  if(Number(req.headers.get('content-length')||0)>10000)return json({error:'Request too large'},413);
  let data;try{const raw=await req.text();if(raw.length>10000)throw Error();data=JSON.parse(raw);if(!data||typeof data!=='object')throw Error();}catch{return json({error:'Invalid JSON'},400);}
  if(data.mode!==undefined&&!['direct','verification','monetized'].includes(data.mode))return json({error:'Unsupported link mode'},400);
  try{return json(await createLink(env,user,data.url,data.alias,url.origin,data.mode||'direct',data.rights_confirmed===true),201)}catch(e){return json({error:e.message},400);}
 }
 const user=await current(req,env);
 if(method==='GET'){
  if(path==='/')return user?go('/dashboard'):page(landing(),'JK URL Shortener',null,200,'',false,{}, {url:canonical+'/',description:'JK Shortlink is a URL shortener with custom aliases, direct and timed browser links, analytics and API access.'});
  if(path==='/login'||path==='/signup'){
   if(user)return go('/dashboard');
   return page(authForm(path==='/signup',path==='/signup'&&!await registrationOpen(env)),path==='/signup'?'Create account':'Login');
  }
  if(path==='/terms')return page('<section class="panel"><h1>Terms & privacy</h1><p>Only shorten lawful URLs you are permitted to share. No phishing, malware, scams, harassment, infringing content, spam or deceptive redirects. Abuse may lead to link or account suspension. Ordinary clicks are counted, not verified ad impressions; no JK publisher payout program is currently active.</p><p>We keep account usernames, password hashes, session tokens in hashed form, URL destinations, aggregate country visit counts, abuse reports and short-lived hashed rate-limit keys. We do not store raw visitor IP addresses in the app. Do not put personal data in aliases. Report issues using the public report form.</p><p>Timed links store a short-lived random token hash and countdown expiry. Owner-created sponsored links use a third-party content locker; its privacy and offer terms apply when you choose to continue. Hosting logs may be processed by Cloudflare. Contact the operator via the report form for account or data requests.</p></section>','Terms & privacy',user);
  if(path==='/report')return page('<section class="panel auth"><h1>Report a link</h1><p>Report unsafe, illegal or misleading destinations.</p><form method="post" action="/report"><label class="field" for="slug">Short link alias (after /s/)</label><input name="slug" id="slug" required maxlength="40" value="'+esc(url.searchParams.get('slug')||'')+'"><label class="field" for="reason">Reason</label><textarea name="reason" id="reason" required maxlength="500" rows="4"></textarea><button class="wide">Submit report</button></form></section>','Report',user);
  if(!user)return go('/login');
  if(path==='/dashboard')return dashboard(env,user,url.origin,'',false,url.searchParams);
  if(path==='/earnings'){
   const stats=await one(db,'SELECT COUNT(*) AS links,COALESCE(SUM(clicks),0) AS views FROM links WHERE user_id=?',user.id);
   const totals=await one(db,'SELECT COALESCE(SUM(v.completed),0) AS n FROM verification_links v JOIN links l ON l.slug=v.slug WHERE l.user_id=?',user.id);
   return page('<section class="hero"><h1>Publisher earnings</h1><p>Track your link activity. Publisher payout accounting is not active.</p><a class="btn" href="/dashboard">Back to dashboard</a></section><div class="grid">'+card('Total links',fmt(stats.links))+card('Total visits',fmt(stats.views))+card('Completed waits',fmt(totals.n))+card('Earnings','Not enabled')+'</div><section class="panel"><h2>Advertising status</h2><p>AdMaven sponsored link creation is owner-only when configured. Actual revenue is reported in the AdMaven publisher dashboard; JK visits and waits are not paid ad impressions.</p></section><section class="panel"><h2>Withdrawals</h2><p>JK withdrawals are not available. The owner can review actual provider revenue and payment eligibility in AdMaven.</p><button disabled>Withdraw unavailable</button></section>','Earnings',user);
  }
  if(path==='/admin')return user.role==='owner'?admin(env,user):page('<h2>Access denied</h2>','Access denied',user,403);
  if(path==='/api-settings')return page('<section class="panel"><h2>ShortLink API</h2><p>Use your API key only from trusted server-side applications. Never put it in public code. Generate a new key to revoke the previous one.</p><form method="post" action="/api-key">'+hidden('csrf',user.csrf)+'<button>Generate / rotate key</button></form><h2 style="margin-top:24px">API endpoint</h2><p><code>POST '+esc(url.origin)+'/api/v1/shorten</code></p><p><code>Authorization: Bearer YOUR_KEY</code></p><p><code>{"url":"https://example.com","mode":"direct"}</code></p><p>Use <code>mode: verification</code> for a timed browser link. For configured owners, mode monetized requires rights_confirmed: true. No JK payout ledger is enabled.</p></section>','API',user);
  if(path==='/analytics'){
   const slug=url.searchParams.get('slug')||'';
   const l=await one(db,'SELECT slug,clicks,destination FROM links WHERE slug=? AND user_id=?',slug,user.id);
   if(!l)return page('<h2>Link not found</h2>','Analytics',user,404);
   const rows=await all(db,'SELECT country,clicks FROM countries WHERE slug=? ORDER BY clicks DESC LIMIT 100',slug);
   return page('<section class="panel"><div class="row"><h2>Link analytics</h2><a href="/dashboard">← Back</a></div><p>'+esc(url.origin+'/s/'+slug)+'</p><div class="grid">'+card('Total visits',fmt(l.clicks))+'</div><h2>Visits by country</h2><div class="chart">'+(rows.map(r=>'<div><div class="row"><span>'+esc(r.country==='XX'?'Unknown':r.country)+'</span><b>'+fmt(r.clicks)+'</b></div><div class="bar"><i style="width:'+Math.min(100,100*Number(r.clicks)/Math.max(1,l.clicks))+'%"></i></div></div>').join('')||'<p>No visits recorded yet.</p>')+'</div></section>','Analytics',user);
  }
  return page('<h2>Page not found</h2>','Not found',user,404);
 }
 if(method!=='POST')return json({error:'Method not allowed'},405);
 if(!sameOrigin(req,url))return page('<h2>Invalid request origin</h2>','Forbidden',user,403);
 let f;try{f=await readForm(req)}catch{return page('<h2>Request too large</h2>','Error',user,400);}
 if(path==='/login'||path==='/signup'){
  const signup=path==='/signup', username=String(f.username||'').trim().toLowerCase(), password=String(f.password||'');
  const fail=(message,status=400)=>page(authForm(signup,false),signup?'Create account':'Login',null,status,message,true);
  if(!await rate(env,'auth-ip:'+ip(req),12,900))return fail('Too many attempts. Try again in 15 minutes.',429);
  if(!/^[a-z0-9_]{3,32}$/.test(username)||password.length>128||!password)return fail('Invalid username or password.');
  if(!await rate(env,'auth-account:'+username,8,900))return fail('Too many attempts. Try again later.',429);
  if(signup){
   if(!await registrationOpen(env))return page(authForm(true,true),'Create account',null,403);
   if(username===ownerName(env)||password.length<12)return fail('Choose another username and a password of at least 12 characters.');
   const p=await passwordHash(password);
   const row=await one(db,'INSERT OR IGNORE INTO users(username,password_hash,created) VALUES(?,?,?) RETURNING id',username,p,now());
   if(!row)return fail('Username unavailable.');
   return startSession(env,row.id);
  }
  if(username===ownerName(env)){
   if(!timingEqual(await hash(password),await hash(env.OWNER_PASSWORD)))return fail('Invalid username or password.',401);
   await run(db,"INSERT INTO users(username,password_hash,role,created) VALUES(?,'!','owner',?) ON CONFLICT(username) DO NOTHING",username,now());
   const owner=await one(db,"SELECT id,role FROM users WHERE username=?",username);
   if(!owner||owner.role!=='owner')return fail('Owner account conflict. Contact support.',403);
   return startSession(env,owner.id);
  }
  const account=await one(db,'SELECT id,password_hash,active,role FROM users WHERE username=?',username);
  if(!account||account.role==='owner'||account.active!==1||!await checkPassword(password,account.password_hash))return fail('Invalid username or password.',401);
  return startSession(env,account.id);
 }
 if(path==='/report'){
  if(!await rate(env,'report:'+ip(req),5,3600))return page('<h2>Too many reports. Try later.</h2>','Report',user,429);
  const slug=String(f.slug||'').trim().toLowerCase(), reason=String(f.reason||'').trim();
  if(!reason||reason.length>500||!await one(db,'SELECT slug FROM links WHERE slug=?',slug))return page('<h2>Invalid report</h2><a href="/report">Try again</a>','Report',user,400);
  await run(db,'INSERT INTO reports(slug,reason,created) VALUES(?,?,?)',slug,reason,now());
  return page('<section class="panel"><h2>Report received</h2><p>Thank you. The operator can review this report.</p></section>','Report',user);
 }
 if(!user)return go('/login');
 if(!f.csrf||!timingEqual(f.csrf,user.csrf))return page('<h2>Invalid request token</h2>','Forbidden',user,403);
 if(path==='/logout'){await run(db,'DELETE FROM sessions WHERE hash=?',user.session_hash);return go('/',{'set-cookie':cookie('',0)});}
 if(path==='/links'){
  try{const link=await createLink(env,user,f.url,f.alias,url.origin,f.mode||'direct',f.rights==='yes');return dashboard(env,user,url.origin,'Created: '+link.url);}catch(e){return dashboard(env,user,url.origin,e.message,true);}
 }
 if(path==='/link-toggle'){
  await run(db,'UPDATE links SET active=1-active WHERE slug=? AND user_id=? AND active IN (0,1)',f.slug,user.id);return go('/dashboard');
 }
 if(path==='/api-key'){
  const token='jk_'+random();
  await run(db,'INSERT INTO api_keys(hash,user_id,created) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET hash=excluded.hash,created=excluded.created',await hash(token),user.id,now());
  return page('<section class="panel"><h2>Your new API key</h2><p>Copy it now. It will not be shown again. The previous key is revoked.</p><p class="secret">'+esc(token)+'</p><button class="copy" data-copy="'+esc(token)+'">Copy</button> <a href="/api-settings">Back</a></section>','API key',user);
 }
 if(path.startsWith('/admin/')){
  if(user.role!=='owner')return page('<h2>Access denied</h2>','Forbidden',user,403);
  if(path==='/admin/signup')await run(db,"INSERT INTO settings(name,value) VALUES('signups',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value",f.open==='1'?'1':'0');
  else if(path==='/admin/link')await run(db,'UPDATE links SET active=CASE WHEN active=-1 THEN 1 ELSE -1 END WHERE slug=?',f.slug);
  else if(path==='/admin/report')await run(db,'UPDATE reports SET resolved=1 WHERE id=?',Number(f.id)||0);
  else if(path==='/admin/user'){
   const uid=Number(f.id)||0;
   await db.batch([q(db,"UPDATE users SET active=1-active WHERE id=? AND role='member'",uid),q(db,"DELETE FROM sessions WHERE user_id=? AND EXISTS(SELECT 1 FROM users WHERE id=? AND active=0 AND role='member')",uid,uid)]);
  }else return json({error:'Not found'},404);
  return go('/admin');
 }
 return json({error:'Not found'},404);
}
export default {
 async fetch(req,env,ctx){try{return await route(req,env,ctx)}catch(e){console.error('Request failed',e?.name||'Error');return page('<section class="panel"><h2>Temporarily unavailable</h2><p>Please try again later. If this is a new deployment, check the D1 binding and Worker secrets.</p></section>','Unavailable',null,503);}},
 async scheduled(event,env,ctx){if(!ready(env))return;await init(env.DB);await env.DB.batch([q(env.DB,'DELETE FROM sessions WHERE expires<?',now()),q(env.DB,'DELETE FROM rate_limits WHERE expires<?',now()),q(env.DB,'DELETE FROM verification_attempts WHERE expires<?',now())]);}
};
