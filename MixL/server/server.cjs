const http = require('node:http')
const crypto = require('node:crypto')
const {GoogleAuth} = require('google-auth-library')
const auth = new GoogleAuth({
 credentials: JSON.parse(process.env.DRIVE_CREDENTIALS),
 scopes: ['https://www.googleapis.com/auth/drive.readonly']
})
async function accounts(){
 const client = await auth.getClient()
 const url = 'https://www.googleapis.com/drive/v3/files/'+encodeURIComponent(process.env.ACCOUNTS_ID)+'?alt=media'
 return (await client.request({url,timeout:6000})).data
}
const attempts = new Map()
let busy=false, total=0
setInterval(()=>{attempts.clear();total=0},60000).unref()
http.createServer(async(req,res)=>{
 function end(code){res.writeHead(code,{'Cache-Control':'no-store'}); res.end()}
 if(req.url==='/health' && req.method==='GET') return end(204)
 if(req.url!=='/login'||req.method!=='POST')return end(404)
 if(++total>100 || busy)return end(429)
 try{
 let body=''
 for await(const chunk of req){body+=chunk;if(body.length>4096)return end(413)}
 const form=new URLSearchParams(body),id=form.get('id'),pw=form.get('password')
 if(!id||!pw||id.length>128||pw.length>256)return end(401)
 const count=(attempts.get(id)||0)+1
 attempts.set(id,count)
 if(count>6||busy)return end(429)
 busy=true
 try{
 const db=await accounts()
 const user=Object.hasOwn(db,id)?db[id]:null
 const key=crypto.scryptSync(pw,user?.salt||'missing',32,{N:65536,maxmem:128*1024*1024})
 return end(user && user.suspended===false && crypto.timingSafeEqual(key,Buffer.from(user.hash,'hex'))?204:401)
 }finally{busy=false}
 }catch{return end(503)}
}).listen(Number(process.env.PORT||10000),'0.0.0.0')
