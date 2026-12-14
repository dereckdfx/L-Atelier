const {securityHeaders,sameOrigin,clientIp,rateLimit,readBody}=require('./_lib');
const articles=new Set(require('./_articles.json').map(a=>a.id));
const pages=new Set(['inicio','archivo','buscar','moda','belleza','celebridades','compras','cultura','el-taller','estilo-de-vida','pasarela']);
module.exports=async(req,res)=>{
  securityHeaders(res);
  const end=code=>res.status(code).end();
  if(req.method!=='POST')return end(405);
  if(!req.headers.origin||!sameOrigin(req)||req.headers['sec-gpc']==='1')return end(403);
  if(req.headers['content-type']!=='application/json'||Number(req.headers['content-length'])>512)return end(400);
  if(!rateLimit('metrics:'+clientIp(req),90,60000).ok)return end(429);
  const data=await readBody(req);
  if(!data||!['view','pulse'].includes(data.event)||!(data.page==='article'?articles.has(data.id):pages.has(data.page)))return end(400);
  console.info(JSON.stringify({metric:data.event,page:data.page,article:data.page==='article'?data.id:undefined}));
  return end(204);
};
