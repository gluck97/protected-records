// Memory-only bridge. The worker never receives a password or key.
const base = new URL(self.registration.scope);
self.addEventListener('install', e => e.waitUntil(self.skipWaiting()));
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
const owners = new Map();
self.addEventListener('message', e => {
  if (!e.source?.url || !isGate(e.source.url)) return;
  if (e.data?.action === 'open') {
    owners.set(e.data.id, e.source.id);
    e.ports[0].postMessage('ready');
  }
  if (e.data?.action === 'close') owners.delete(e.data.id);
});
function isGate(raw) {
  const u = new URL(raw);
  return u.origin === base.origin && [base.pathname, base.pathname+'index.html'].includes(u.pathname);
}
function request(owner,id,path) {
  return new Promise((resolve,reject) => {
    const channel=new MessageChannel();
    const timer=setTimeout(()=>{channel.port1.close();reject(Error())},1280000);
    channel.port1.onmessage=e=>{
      clearTimeout(timer);channel.port1.close();
      e.data?.bytes ? resolve(e.data) : reject(Error());
    };
    owner.postMessage({action:'read', id, path},[channel.port2]);
  });
}
async function load(id,path,req) {
  try {
    let owner=owners.has(id) && await self.clients.get(owners.get(id));
    let value;
    if (owner && isGate(owner.url)) value=await request(owner,id,path);
    else {
      const tabs=(await self.clients.matchAll({type:'window',includeUncontrolled:true})).filter(c=>isGate(c.url));
      value=await Promise.any(tabs.map(async c=>{
        const reply=await request(c,id,path);
        owners.set(id,c.id);return reply;
      }));
    }
    const {bytes,type}=value;
    const headers={'Content-Type':type,'Cache-Control':'private, no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Accept-Ranges':'bytes'};
    const range=/^bytes=(\d+)-(\d*)$/.exec(req.headers.get('Range')||'');
    if(range){
      const start=+range[1], end=range[2]?Math.min(+range[2],bytes.byteLength-1):bytes.byteLength-1;
      if(start>end)return new Response(null,{status:416});
      headers['Content-Range']='bytes '+start+'-'+end+'/'+bytes.byteLength;
      return new Response(bytes.slice(start,end+1),{status:206,headers});
    }
    return new Response(req.method==='HEAD'?null:bytes,{headers});
  }catch{
    return new Response('请回到网站首页重新解锁，或刷新后重试。',{status:403,headers:{'Content-Type':'text/plain;charset=utf-8','Cache-Control':'no-store'}});
  }
}
self.addEventListener('fetch', e=>{
  const u=new URL(e.request.url);
  if(u.origin!==base.origin||!u.pathname.startsWith(base.pathname))return;
  const match=/^view-([a-f0-9]{32})\/(.+)$/.exec(u.pathname.slice(base.pathname.length));
  if(match)e.respondWith(load(match[1],decodeURIComponent(match[2]),e.request));
});
