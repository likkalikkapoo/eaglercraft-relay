import http from "node:http";
import net from "node:net";
import dns from "node:dns/promises";
import { readFileSync, statSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { WebSocketServer } from "ws";
import { verifyScopedToken, verifyToken } from "./auth.js";
import { LanRoomRegistry } from "./lan-rooms.js";
import { concatBytes, isPrivateTarget, parseTarget, validateMinecraftHandshake } from "./protocol.js";
const MAX_HANDSHAKE_BYTES=65536;
function rejectUpgrade(socket,status,message){const body=message+"\n";socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`);}
async function assertPublicDestination(host,allowPrivate){if(allowPrivate)return;if(isPrivateTarget(host))throw new Error("private destinations are disabled");const addresses=await dns.lookup(host,{all:true,verbatim:true});if(!addresses.length||addresses.some(({address})=>isPrivateTarget(address)))throw new Error("target resolves to a private destination");}
export function createRelayServer(options={}){
const secret=options.secret??process.env.RELAY_SECRET,publicAccess=options.publicAccess??process.env.RELAY_PUBLIC==="1",allowPrivate=options.allowPrivate??process.env.RELAY_ALLOW_PRIVATE==="1";
const traceConnections=process.env.RELAY_TRACE==="1";
const allowedOrigins=String(options.allowedOrigins??process.env.RELAY_ALLOWED_ORIGINS??"").split(",").map(x=>x.trim()).filter(Boolean);
const maxBytesPerMinute=Number(options.maxBytesPerMinute??process.env.RELAY_MAX_BYTES_PER_MINUTE??67108864),maxLanBytesPerMinute=Number(options.maxLanBytesPerMinute??process.env.RELAY_MAX_LAN_BYTES_PER_MINUTE??536870912),maxLifetimeMs=Number(options.maxLifetimeMs??process.env.RELAY_MAX_LIFETIME_MS??21600000),maxLanPeers=Number(options.maxLanPeers??process.env.RELAY_MAX_LAN_PEERS??8);
const clientHtml=options.clientHtml??process.env.RELAY_CLIENT_HTML??"";
if(clientHtml)statSync(clientHtml);
if(!publicAccess&&(!secret||secret.length<16))throw new Error("RELAY_SECRET must be at least 16 characters unless RELAY_PUBLIC=1");
const server=http.createServer((req,res)=>{const pathname=new URL(req.url,"http://relay.invalid").pathname;const sendHtml=(file)=>{res.writeHead(200,{"content-type":"text/html; charset=utf-8","cache-control":"no-store"});res.end(readFileSync(new URL(file,import.meta.url),"utf8"));};const health={ok:true,protocol:"minecraft-java-byte-stream-v1",lan:true,public:publicAccess};if(pathname==="/"){sendHtml("../index.html");return;}if(pathname==="/health"){sendHtml("../health.html");return;}if(pathname==="/health.json"){res.writeHead(200,{"content-type":"application/json","cache-control":"no-store","access-control-allow-origin":"*","access-control-allow-methods":"GET, OPTIONS"});res.end(JSON.stringify(health));return;}res.writeHead(404,{"content-type":"application/json","cache-control":"no-store"});res.end(JSON.stringify({error:"not found"}));});
const sockets=new WebSocketServer({noServer:true,maxPayload:2097152,perMessageDeflate:false}),rooms=new LanRoomRegistry({maxPeers:maxLanPeers,maxLifetimeMs,maxBytesPerMinute:maxLanBytesPerMinute});
server.on("upgrade",async(req,socket,head)=>{try{const url=new URL(req.url,"http://relay.invalid"),origin=req.headers.origin??"";if(allowedOrigins.length&&!allowedOrigins.includes(origin))throw Error("origin is not allowed");let meta;
if(url.pathname==="/minecraft"){const target=parseTarget(url.searchParams.get("target"));if(!publicAccess)verifyToken(secret,url.searchParams.get("token"),target.canonical);await assertPublicDestination(target.host,allowPrivate);meta={mode:"minecraft",target};}
else if(url.pathname==="/lan/host"){if(!publicAccess)verifyScopedToken(secret,url.searchParams.get("token"),"lan-host");meta={mode:"lan-host"};}
else if(url.pathname==="/lan/join"){const code=String(url.searchParams.get("code")??"").toUpperCase();if(!/^[A-HJ-NP-Z2-9]{6,10}$/.test(code))throw Error("LAN room is unavailable");meta={mode:"lan-join",code};}
else throw Error("unknown relay path");sockets.handleUpgrade(req,socket,head,ws=>sockets.emit("connection",ws,req,meta));}catch(e){rejectUpgrade(socket,"401 Unauthorized",e.message);}});
sockets.on("connection",(ws,_req,meta)=>{if(meta.mode==="lan-host"){rooms.acceptHost(ws);return;}if(meta.mode==="lan-join"){rooms.acceptGuest(ws,meta.code);return;}
const target=meta.target,traceId=Math.random().toString(36).slice(2,8),tcp=net.createConnection({host:target.host,port:target.port});tcp.setNoDelay(true);tcp.setKeepAlive(true,30000);let accepted=false,pending=[],pendingBytes=0,ended=false,windowStarted=Date.now(),windowBytes=0,clientBytes=0,targetBytes=0;const trace=(message)=>{if(traceConnections)console.log(`[relay:${traceId}] ${target.canonical} ${message}`);};trace("opening");
const close=(code=1011,reason="relay closed")=>{if(ended)return;ended=true;trace(`closing code=${code} reason=${reason} clientBytes=${clientBytes} targetBytes=${targetBytes}`);tcp.destroy();if(ws.readyState===ws.OPEN||ws.readyState===ws.CONNECTING)ws.close(code,reason.slice(0,120));};
const life=setTimeout(()=>close(1000,"connection lifetime reached"),maxLifetimeMs);life.unref?.();
ws.on("message",(data,binary)=>{if(!binary)return close(1003,"binary frames required");const now=Date.now();if(now-windowStarted>=60000){windowStarted=now;windowBytes=0;}windowBytes+=data.byteLength;if(windowBytes>maxBytesPerMinute)return close(1008,"rate limit exceeded");const bytes=new Uint8Array(data.buffer,data.byteOffset,data.byteLength);clientBytes+=bytes.byteLength;
if(!accepted){pending.push(bytes.slice());pendingBytes+=bytes.byteLength;if(pendingBytes>MAX_HANDSHAKE_BYTES)return close(1008,"handshake too large");const all=concatBytes(pending,pendingBytes),check=validateMinecraftHandshake(all);if(check.status==="invalid")return close(1008,check.reason);if(check.status==="more")return; if(check.port!==target.port)return close(1008,"handshake target port mismatch");trace(`handshake protocol=${check.protocol} state=${check.nextState} host=${check.host} port=${check.port} bytes=${all.byteLength}`);accepted=true;pending=[];tcp.write(all);}else if(!tcp.write(bytes))ws._socket?.pause();});
tcp.on("drain",()=>ws._socket?.resume());tcp.on("connect",()=>trace("connected"));tcp.on("data",d=>{if(targetBytes===0)trace(`first response bytes=${d.byteLength} hex=${d.subarray(0,96).toString("hex")}`);targetBytes+=d.byteLength;if(ws.readyState===ws.OPEN)ws.send(d,{binary:true});});tcp.on("error",e=>{trace(`target error=${e.code??e.message}`);close(1011,"target connection failed");});tcp.on("close",()=>close(1000,"target closed"));ws.on("error",()=>close());ws.on("close",()=>{clearTimeout(life);if(!ended){ended=true;tcp.destroy();}});});
return server;
}
if(import.meta.url===pathToFileURL(process.argv[1]).href){const port=Number(process.env.PORT??8787);const server=createRelayServer();server.listen(port,"0.0.0.0",()=>console.log("Eaglercraft relay listening on port "+port));}
