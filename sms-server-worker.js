// Voy Voye — SMS tasdiqlash serveri (Cloudflare Worker + KV + Eskiz.uz)
// Kerakli sozlamalar (Secrets): ESKIZ_EMAIL, ESKIZ_PASSWORD, SESSION_SECRET (uzun tasodifiy matn)
// Ixtiyoriy: SMS_FROM (Eskiz bergan jo'natuvchi, standart 4546), TEST_PHONE + TEST_CODE (Google tekshiruvi uchun)
// KV binding nomi: CODES
const H={'Access-Control-Allow-Origin':'*','Access-Control-Allow-Methods':'POST,OPTIONS','Access-Control-Allow-Headers':'Content-Type','Content-Type':'application/json'};
const J=(o,s=200)=>new Response(JSON.stringify(o),{status:s,headers:H});
const enc=new TextEncoder();
async function hmac(key,msg){const k=await crypto.subtle.importKey('raw',enc.encode(key),{name:'HMAC',hash:'SHA-256'},false,['sign']);const s=await crypto.subtle.sign('HMAC',k,enc.encode(msg));return [...new Uint8Array(s)].map(b=>b.toString(16).padStart(2,'0')).join('')}
async function eskizToken(env,force){
  if(!force){const t=await env.CODES.get('eskiz_token');if(t)return t}
  const f=new FormData();f.append('email',env.ESKIZ_EMAIL);f.append('password',env.ESKIZ_PASSWORD);
  const r=await fetch('https://notify.eskiz.uz/api/auth/login',{method:'POST',body:f});const j=await r.json();
  const t=j&&j.data&&j.data.token;if(!t)throw new Error('eskiz login');
  await env.CODES.put('eskiz_token',t,{expirationTtl:60*60*24*20});return t}
async function sendSms(env,phone,text){
  for(let i=0;i<2;i++){
    const t=await eskizToken(env,i==1);
    const f=new FormData();f.append('mobile_phone',phone.replace('+',''));f.append('message',text);f.append('from',env.SMS_FROM||'4546');
    const r=await fetch('https://notify.eskiz.uz/api/message/sms/send',{method:'POST',headers:{Authorization:'Bearer '+t},body:f});
    if(r.status!=401)return r.ok}
  return false}

// Firebase "custom token" yasash: mijoz telefon raqami bilan Firebase'ga ishonchli kiradi (uid = p998901234567)
// Secrets: FB_EMAIL (service account client_email), FB_KEY (service account private_key)
const b64u=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const b64s=s=>b64u(new TextEncoder().encode(s));
async function fbToken(env,uid){
  const now=Math.floor(Date.now()/1000);
  const h=b64s(JSON.stringify({alg:'RS256',typ:'JWT'}));
  const p=b64s(JSON.stringify({iss:env.FB_EMAIL,sub:env.FB_EMAIL,aud:'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit',iat:now,exp:now+3600,uid}));
  const pem=env.FB_KEY.replace(/\\n/g,'\n').replace(/-----[^-]+-----/g,'').replace(/\s+/g,'');
  const der=Uint8Array.from(atob(pem),c=>c.charCodeAt(0));
  const key=await crypto.subtle.importKey('pkcs8',der.buffer,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
  const sig=await crypto.subtle.sign('RSASSA-PKCS1-v1_5',key,new TextEncoder().encode(h+'.'+p));
  return h+'.'+p+'.'+b64u(sig)}

// ===== Haftalik hisobot: har 7 kunda egaga SMS (Cloudflare Cron Trigger) =====
// Qo'shimcha sozlamalar: FB_PROJECT (standart voyvoye-aa277), OWNER_PHONE (zaxira raqam), REPORT_KEY (qo'lda sinash uchun)
async function signJwt(env,claims){
  const h=b64s(JSON.stringify({alg:'RS256',typ:'JWT'})),p=b64s(JSON.stringify(claims));
  const pem=env.FB_KEY.replace(/\\n/g,'\n').replace(/-----[^-]+-----/g,'').replace(/\s+/g,'');
  const der=Uint8Array.from(atob(pem),c=>c.charCodeAt(0));
  const key=await crypto.subtle.importKey('pkcs8',der.buffer,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
  const sig=await crypto.subtle.sign('RSASSA-PKCS1-v1_5',key,new TextEncoder().encode(h+'.'+p));
  return h+'.'+p+'.'+b64u(sig)}
async function gToken(env){
  const now=Math.floor(Date.now()/1000);
  const jwt=await signJwt(env,{iss:env.FB_EMAIL,scope:'https://www.googleapis.com/auth/datastore',aud:'https://oauth2.googleapis.com/token',iat:now,exp:now+3600});
  const r=await fetch('https://oauth2.googleapis.com/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion='+jwt});
  const j=await r.json();if(!j.access_token)throw new Error('google token');return j.access_token}
const fv=v=>v==null?null:('integerValue' in v)?+v.integerValue:('doubleValue' in v)?v.doubleValue:('stringValue' in v)?v.stringValue:('arrayValue' in v)?(v.arrayValue.values||[]).map(fv):('mapValue' in v)?fm(v.mapValue.fields||{}):null;
const fm=f=>{const o={};for(const k in f)o[k]=fv(f[k]);return o};
async function weekly(env){
  const P=env.FB_PROJECT||'voyvoye-aa277',tk=await gToken(env);
  const base='https://firestore.googleapis.com/v1/projects/'+P+'/databases/(default)/documents';
  const H2={Authorization:'Bearer '+tk,'Content-Type':'application/json'};
  const od=await (await fetch(base+'/owner/settings',{headers:H2})).json();
  const own=od.fields?fm(od.fields):{perOrder:1000,hist:[{from:0,v:1000}],phone:env.OWNER_PHONE||'+998940072568'};
  const since=Date.now()-7*864e5;
  const q=await (await fetch(base+':runQuery',{method:'POST',headers:H2,body:JSON.stringify({structuredQuery:{from:[{collectionId:'orders'}],
    where:{fieldFilter:{field:{fieldPath:'t'},op:'GREATER_THAN_OR_EQUAL',value:{integerValue:String(since)}}},
    select:{fields:[{fieldPath:'s'},{fieldPath:'t'}]}}})})).json();
  const hist=own.hist&&own.hist.length?own.hist:[{from:0,v:own.perOrder||1000}];
  let n=0,fee=0;
  (Array.isArray(q)?q:[]).forEach(r=>{if(!r.document)return;const f=fm(r.document.fields||{});if(f.s!==4)return;n++;let v=hist[0].v;hist.forEach(x=>{if(x.from<=f.t)v=x.v});fee+=v});
  // DIQQAT: Eskiz'da tasdiqlangan hisobot shabloniga aynan mos bo'lishi kerak
  const text='Voy Voye: oxirgi 7 kunda '+n+' ta buyurtma, komissiya '+fee+' so‘m.';
  const sent=await sendSms(env,own.phone||env.OWNER_PHONE||'+998940072568',text);
  return {n,fee,sent}}
export default{async scheduled(ev,env,ctx){ctx.waitUntil(weekly(env))},async fetch(req,env){
  if(req.method=='OPTIONS')return new Response(null,{headers:H});
  if(new URL(req.url).pathname=='/report'){let k={};try{k=await req.json()}catch(e){}if(!env.REPORT_KEY||k.key!==env.REPORT_KEY)return J({ok:false},403);return J(await weekly(env))}
  if(req.method!='POST')return J({ok:false},405);
  const url=new URL(req.url);let b={};try{b=await req.json()}catch(e){}
  const phone=String(b.phone||'');
  if(!/^\+998\d{9}$/.test(phone))return J({ok:false,err:'Telefon raqam noto‘g‘ri'});
  const test=!!env.TEST_PHONE&&phone==env.TEST_PHONE;
  if(url.pathname=='/send-code'){
    const ip=req.headers.get('CF-Connecting-IP')||'x';
    if(await env.CODES.get('cd:'+phone))return J({ok:false,err:'Biroz kuting va qayta urinib ko‘ring'});
    const n=+(await env.CODES.get('ip:'+ip)||0);
    if(n>=10)return J({ok:false,err:'Juda ko‘p urinish. Keyinroq urinib ko‘ring'});
    await env.CODES.put('ip:'+ip,String(n+1),{expirationTtl:3600});
    await env.CODES.put('cd:'+phone,'1',{expirationTtl:60});
    if(test)return J({ok:true});
    const code=String(crypto.getRandomValues(new Uint32Array(1))[0]%9000+1000);
    await env.CODES.put('c:'+phone,JSON.stringify({h:await hmac(env.SESSION_SECRET,phone+code),a:0}),{expirationTtl:300});
    // DIQQAT: Eskiz'da tasdiqlangan SMS shablon matni shu bilan bir xil bo'lishi kerak
    const ok=await sendSms(env,phone,'Voy Voye: tasdiqlash kodi '+code+'. Kodni hech kimga bermang.');
    return ok?J({ok:true}):J({ok:false,err:'SMS yuborilmadi. Qayta urinib ko‘ring'})}
  if(url.pathname=='/verify-code'){
    const code=String(b.code||'');let good=false;
    if(test)good=code==env.TEST_CODE;
    else{
      const raw=await env.CODES.get('c:'+phone);
      if(!raw)return J({ok:false,err:'Kod muddati tugadi. Qaytadan oling'});
      const d=JSON.parse(raw);
      if(d.a>=5){await env.CODES.delete('c:'+phone);return J({ok:false,err:'Juda ko‘p xato urinish. Yangi kod oling'})}
      good=(await hmac(env.SESSION_SECRET,phone+code))==d.h;
      if(good)await env.CODES.delete('c:'+phone);
      else{d.a++;await env.CODES.put('c:'+phone,JSON.stringify(d),{expirationTtl:300})}}
    if(!good)return J({ok:false,err:'Kod noto‘g‘ri'});
    const exp=Date.now()+1000*60*60*24*90;
    let fb='';try{if(env.FB_KEY&&env.FB_EMAIL)fb=await fbToken(env,'p'+phone.replace('+',''))}catch(e){}
    return J({ok:true,token:phone+'.'+exp+'.'+await hmac(env.SESSION_SECRET,phone+'.'+exp),fbToken:fb})}
  return J({ok:false},404)}};
