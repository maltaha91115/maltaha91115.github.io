// Atelier Logy offline support: always try the network first (bypassing the browser cache),
// fall back to the saved copy when there is no internet.
// Bump CACHE on every change so phones pick up the new version.
const CACHE='logy-v23';
const FILES=['./','./index.html','./manifest.webmanifest','./icon-192.png','./icon-512.png','./icon-180.png','./logo.jpg','./logo-round.png','./banner.jpg','./qr.png'];
const CDN=['https://www.gstatic.com/firebasejs/','https://cdnjs.cloudflare.com/','https://fonts.googleapis.com/','https://fonts.gstatic.com/'];
self.addEventListener('install',e=>{e.waitUntil(caches.open(CACHE).then(c=>c.addAll(FILES.map(f=>new Request(f,{cache:'reload'})))));self.skipWaiting()});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k.startsWith('logy-')&&k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim()))});
self.addEventListener('fetch',e=>{
  if(e.request.method!=='GET')return;
  const url=new URL(e.request.url),scope=new URL(self.registration.scope).pathname;
  const mine=url.origin===location.origin&&url.pathname.startsWith(scope),cdn=CDN.some(p=>e.request.url.startsWith(p));
  if(!mine&&!cdn)return;
  const net=mine?fetch(e.request,{cache:'no-cache'}):fetch(e.request);
  e.respondWith(net.then(r=>{if(r.ok||r.type==='opaque'){const c=r.clone();caches.open(CACHE).then(x=>x.put(e.request,c))}return r})
    .catch(()=>caches.match(e.request,{ignoreSearch:mine}).then(r=>r||(mine?caches.match('./index.html'):Response.error()))));
});

// Phone notifications (Dec 2026). The free Worker (tools/push-worker) sends {kind, iv, e, at}: the text is locked with
// the shop key by the phone that recorded the sale, so only a shop member's phone can read it. This phone keeps its
// copy of the shop key in IndexedDB 'logy-push' (written by index.html while signed in, removed on sign-out).
const PUSH_TITLES={sale:'🛍️ بيعة جديدة',rent:'👗 حجز فستان',hand:'👗 تسليم / رجوع فستان',pay:'💵 دفعة من عميل',exp:'🧾 مصروف',buy:'📦 وارد جديد',test:'أتيليه لوجي'};
const PUSH_TABS={sale:'sales',rent:'rentals',hand:'rentals',pay:'customers',exp:'expenses',buy:'purchases'};
function pushKey(){return new Promise(ok=>{try{const q=indexedDB.open('logy-push',1);q.onupgradeneeded=()=>q.result.createObjectStore('k');
  q.onsuccess=()=>{try{const g=q.result.transaction('k').objectStore('k').get('shop');g.onsuccess=()=>ok(g.result||null);g.onerror=()=>ok(null)}catch(e){ok(null)}};q.onerror=()=>ok(null)}catch(e){ok(null)}})}
const unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function pushText(d){
  if(d.kind==='test')return {t:'الإشعارات شغالة ✓',b:'هيوصلك إشعار هنا أول ما حد يبيع أو يأجّر، حتى والتطبيق مقفول.'};
  const raw=await pushKey();if(!raw||!d.iv||!d.e)return null;
  const key=await crypto.subtle.importKey('raw',unb64(raw),{name:'AES-GCM'},false,['decrypt']);
  return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(d.iv)},key,unb64(d.e))));
}
self.addEventListener('push',e=>{
  let d={};try{d=e.data?e.data.json():{}}catch(x){}
  const base=self.registration.scope;
  e.waitUntil(pushText(d).catch(()=>null).then(m=>self.registration.showNotification((m&&m.t)||PUSH_TITLES[d.kind]||'أتيليه لوجي',{
    body:m?m.b:'فيه عملية جديدة اتسجلت. افتح التطبيق علشان تشوفها.',dir:'rtl',lang:'ar',
    icon:base+'icon-192.png',badge:base+'icon-192.png',timestamp:d.at||Date.now(),vibrate:[120,60,120],
    tag:d.kind==='test'?'logy-test':undefined,data:{url:base+(PUSH_TABS[d.kind]?'#'+PUSH_TABS[d.kind]:'')}})));
});
self.addEventListener('notificationclick',e=>{
  e.notification.close();const want=(e.notification.data&&e.notification.data.url)||self.registration.scope;
  e.waitUntil(self.clients.matchAll({type:'window',includeUncontrolled:true}).then(list=>{
    const w=list.find(c=>c.url.startsWith(self.registration.scope));
    if(w){w.postMessage({goTab:(want.split('#')[1]||'')});return w.focus()}
    return self.clients.openWindow(want)}));
});
