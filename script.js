"use strict";
const state={packets:[],selected:null,counter:0,capturing:false,startTime:null,searchQuery:"",
  threatCount:0,aiCount:0,payloadPackets:[],
  threatCounts:{CRITICAL:0,HIGH:0,MEDIUM:0,LOW:0},threatTypes:{},
  geoPoints:[],aiAlerts:[]};
const PROTO_COLORS={TCP:"#3b9eff",UDP:"#00e5a0",ICMP:"#ff4455",DNS:"#ffb340",HTTP:"#9d7bff",HTTPS:"#00d4ff",OTHER:"#445566"};

const socket=io();
socket.on("connect",()=>log("Connected","ok"));
socket.on("disconnect",()=>{log("Disconnected","warn");setCapturing(false);});
socket.on("new_packet",(pkt)=>{
  pkt.id=++state.counter; state.packets.push(pkt); appendRow(pkt); updateFooterCount();
  if(pkt.payload&&pkt.payload.length>0){state.payloadPackets.push(pkt);appendPayloadItem(pkt);}
  addTotalPoint(state.counter);
});
socket.on("stats_update",(s)=>{updateStats(s);updateProtoDist(s);updateProtoChart(s);});
socket.on("rate_update",(r)=>updateRateChart(r));
socket.on("threat_alert",(t)=>{
  state.threatCount++;
  document.getElementById("s-threats").textContent=state.threatCount;
  document.getElementById("footerThreats").textContent="Threats: "+state.threatCount;
  addThreatAlert(t);
  state.threatCounts[t.level]=(state.threatCounts[t.level]||0)+1;
  document.getElementById("t-"+t.level).textContent=state.threatCounts[t.level];
  state.threatTypes[t.type]=(state.threatTypes[t.type]||0)+1;
  updateThreatTypes();
});
socket.on("geo_update",(geo)=>{addGeoPoint(geo);});
socket.on("ai_alert",(a)=>{
  state.aiCount++;
  document.getElementById("s-ai").textContent=a.score;
  document.getElementById("footerAI").textContent="AI: "+state.aiCount;
  addAIAlert(a);
  fetch("/api/ai_stats").then(r=>r.json()).then(s=>{
    document.getElementById("ai-total").textContent=s.total||0;
    document.getElementById("ai-avg").textContent=s.avg||0;
    document.getElementById("ai-max").textContent=s.max||0;
  });
});
socket.on("status_update",(d)=>{setCapturing(d.capturing);if(d.stats){updateStats(d.stats);updateProtoDist(d.stats);}});
socket.on("capture_error",(d)=>{log(d.message,"error");setCapturing(false);alert("Error: "+d.message);});

async function startCapture(){
  const iface=document.getElementById("ifaceSelect").value;
  const proto=document.getElementById("protoFilter").value;
  log(`Starting on ${iface||"default"} | ${proto}`,"ok");
  const r=await fetch("/api/start",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({interface:iface||null,proto})}).then(r=>r.json());
  if(r.status==="ok"){setCapturing(true);state.startTime=Date.now();startClock();log(r.message,"ok");}
  else{log(r.message,"error");alert(r.message);}
}
async function stopCapture(){
  const r=await fetch("/api/stop",{method:"POST"}).then(r=>r.json());
  log(r.message,r.status==="ok"?"warn":"error"); setCapturing(false);
}
async function clearPackets(){
  await fetch("/api/clear",{method:"POST"});
  state.packets=[];state.counter=0;state.selected=null;state.payloadPackets=[];
  state.threatCount=0;state.aiCount=0;state.geoPoints=[];state.aiAlerts=[];
  document.getElementById("packetBody").innerHTML="";
  document.getElementById("payloadList").innerHTML='<div class="no-payload">No payloads yet.</div>';
  document.getElementById("emptyState").classList.remove("hidden");
  document.getElementById("geoList").innerHTML='<div class="no-geo">No external IPs located yet.</div>';
  document.getElementById("mapDots").innerHTML="";
  document.getElementById("aiAlertsList").innerHTML='<div class="no-ai">AI monitoring active.</div>';
  document.getElementById("s-threats").textContent="0";
  document.getElementById("s-ai").textContent="0";
  document.getElementById("footerThreats").textContent="Threats: 0";
  document.getElementById("footerAI").textContent="AI: 0";
  ["CRITICAL","HIGH","MEDIUM","LOW"].forEach(l=>document.getElementById("t-"+l).textContent="0");
  ["ai-total","ai-avg","ai-max"].forEach(id=>document.getElementById(id).textContent="0");
  updateStats({total:0,TCP:0,UDP:0,ICMP:0,DNS:0,HTTP:0,HTTPS:0,OTHER:0});
  updateProtoDist({total:0});updateProtoChart({total:0});
  updateFooterCount();log("Cleared","warn");
}

function setCapturing(active){
  state.capturing=active;
  document.getElementById("btnStart").disabled=active;
  document.getElementById("btnStop").disabled=!active;
  const dot=document.getElementById("statusDot");
  const footer=document.getElementById("footerStatus");
  if(active){dot.className="brand-dot running";footer.textContent="● CAPTURING";footer.className="running";}
  else{dot.className="brand-dot idle";footer.textContent="● IDLE";footer.className="";}
  document.getElementById("footerIface").textContent="Interface: "+(document.getElementById("ifaceSelect").value||"auto");
}

function switchTab(name,btn){
  document.querySelectorAll(".tab-content").forEach(t=>t.classList.remove("active"));
  document.querySelectorAll(".tab-btn").forEach(b=>b.classList.remove("active"));
  document.getElementById("tab-"+name).classList.add("active");
  btn.classList.add("active");
  if(name==="graph")setTimeout(resizeCharts,50);
  if(name==="geomap")setTimeout(drawWorldMap,100);
}

// TABLE
const MAX_ROWS=500;
function appendRow(pkt){
  const tbody=document.getElementById("packetBody");
  document.getElementById("emptyState").classList.add("hidden");
  while(tbody.rows.length>=MAX_ROWS)tbody.deleteRow(0);
  if(!matchesSearch(pkt))return;
  const tr=document.createElement("tr");
  tr.className="row-new"+(pkt.threat?" threat-row":"");
  tr.dataset.id=pkt.id;
  const aiScore=pkt.ai_score||0;
  const aiColor=aiScore>=61?"#ff4455":aiScore>=31?"#ff8c42":"#445566";
  const threatBadge=pkt.threat?`<span class="threat-badge threat-${pkt.threat}">${pkt.threat}</span>`:`<span style="color:var(--text3)">—</span>`;
  tr.innerHTML=`<td>${pkt.id}</td><td>${pkt.timestamp}</td>
    <td><span class="badge badge-${pkt.proto}">${pkt.proto}</span></td>
    <td>${pkt.src}</td><td>${pkt.sport}</td><td>${pkt.dst}</td><td>${pkt.dport}</td>
    <td>${pkt.size}</td>
    <td><span style="font-family:var(--font-mono);font-size:10px;color:${aiColor}">${aiScore}</span></td>
    <td>${threatBadge}</td>
    <td title="${esc(pkt.info)}">${esc(pkt.info)}</td>`;
  tr.addEventListener("click",()=>selectRow(pkt.id,tr));
  tbody.appendChild(tr);
  if(document.getElementById("autoScroll").checked){
    const s=document.getElementById("tableScroll");s.scrollTop=s.scrollHeight;
  }
}

function selectRow(id,tr){
  document.querySelectorAll("tbody tr.selected").forEach(r=>r.classList.remove("selected"));
  tr.classList.add("selected");state.selected=id;
  const pkt=state.packets.find(p=>p.id===id);
  if(pkt)renderDetail(pkt);
}

function renderDetail(pkt){
  const body=document.getElementById("detailBody");
  const rows=[["timestamp",pkt.timestamp,""],["protocol",pkt.proto,protoClass(pkt.proto)],
    ["src IP",pkt.src,"blue"],["src port",pkt.sport,""],["dst IP",pkt.dst,"blue"],["dst port",pkt.dport,""],
    ["size",pkt.size+" bytes",""],["AI score",pkt.ai_score||0,"amber"],["threat",pkt.threat||"None",""],["info",pkt.info||"—",""]];
  body.innerHTML=rows.map(([k,v,c])=>`<div class="detail-row"><span class="detail-key">${k}</span><span class="detail-val ${c}">${esc(String(v))}</span></div>`).join("");
}

function protoClass(p){return{TCP:"blue",UDP:"green",DNS:"amber"}[p]||""}
function filterTable(){
  state.searchQuery=document.getElementById("searchBox").value.toLowerCase();
  Array.from(document.getElementById("packetBody").rows).forEach(tr=>{
    const pkt=state.packets.find(p=>p.id===parseInt(tr.dataset.id));
    tr.classList.toggle("hidden",pkt?!matchesSearch(pkt):false);
  });
}
function matchesSearch(pkt){
  if(!state.searchQuery)return true;
  return[pkt.src,pkt.dst,pkt.proto,pkt.sport,pkt.dport,pkt.info].some(v=>String(v).toLowerCase().includes(state.searchQuery));
}

// STATS
function updateStats(s){
  ["total","TCP","UDP","ICMP","DNS","HTTP","HTTPS"].forEach(k=>{
    const el=document.getElementById("s-"+k);if(el)el.textContent=(s[k]||0).toLocaleString();
  });
}
function updateProtoDist(stats){
  const total=stats.total||1;
  const el=document.getElementById("protoDist");
  if(!stats.total){el.innerHTML='<div class="dist-empty">Awaiting…</div>';return;}
  const protos=["TCP","UDP","DNS","HTTP","HTTPS","ICMP","OTHER"];
  el.innerHTML=protos.filter(p=>stats[p]>0).sort((a,b)=>(stats[b]||0)-(stats[a]||0)).map(p=>{
    const pct=Math.round((stats[p]||0)/total*100);
    return`<div class="dist-row"><span class="dist-label" style="color:${PROTO_COLORS[p]}">${p}</span>
      <div class="dist-bar-bg"><div class="dist-bar-fill" style="width:${pct}%;background:${PROTO_COLORS[p]}"></div></div>
      <span class="dist-pct">${pct}%</span></div>`;
  }).join("");
}

// THREATS
function addThreatAlert(t){
  const list=document.getElementById("threatList");
  list.querySelector(".no-threats")?.remove();
  const div=document.createElement("div");
  div.className=`threat-item ${t.level}`;
  div.innerHTML=`<div class="threat-item-header"><span class="threat-type" style="color:${t.color}">${t.icon} ${t.type.replace(/_/g," ")}</span><span class="threat-time">${t.timestamp}</span></div>
    <div class="threat-msg">${esc(t.message)}</div><div class="threat-ips">${t.src} → ${t.dst}</div>`;
  list.insertBefore(div,list.firstChild);
  while(list.children.length>100)list.removeChild(list.lastChild);
}
function clearThreats(){
  document.getElementById("threatList").innerHTML='<div class="no-threats">✅ No threats detected.</div>';
  document.getElementById("threatTypes").innerHTML="";
  state.threatCount=0;state.threatCounts={CRITICAL:0,HIGH:0,MEDIUM:0,LOW:0};state.threatTypes={};
  ["CRITICAL","HIGH","MEDIUM","LOW"].forEach(l=>document.getElementById("t-"+l).textContent="0");
  document.getElementById("s-threats").textContent="0";
  document.getElementById("footerThreats").textContent="Threats: 0";
}
function updateThreatTypes(){
  const el=document.getElementById("threatTypes");
  const entries=Object.entries(state.threatTypes).sort((a,b)=>b[1]-a[1]);
  const max=entries[0]?.[1]||1;
  el.innerHTML=entries.map(([type,count])=>`<div class="type-row">
    <span class="type-name">${type.replace(/_/g," ")}</span>
    <div class="type-bar-bg"><div class="type-bar-fill" style="width:${Math.round(count/max*100)}%"></div></div>
    <span class="type-count">${count}</span></div>`).join("");
}

// GEO MAP
function latLonToXY(lat,lon){
  const x=(lon+180)/360*1000;
  const y=(90-lat)/180*500;
  return{x,y};
}

function drawWorldMap(){
  const svg=document.getElementById("worldMap");
  if(svg.children.length>0)return;
  // Simplified world outline paths
  const continents=[
    // North America
    "M 120,80 L 200,70 L 240,100 L 250,140 L 220,170 L 180,190 L 150,200 L 120,180 L 100,150 Z",
    // South America
    "M 180,220 L 220,210 L 240,250 L 230,310 L 200,340 L 170,320 L 160,280 L 170,250 Z",
    // Europe
    "M 430,60 L 500,55 L 520,80 L 510,110 L 480,120 L 450,110 L 430,90 Z",
    // Africa
    "M 440,130 L 500,120 L 530,150 L 540,200 L 520,270 L 490,310 L 460,300 L 430,260 L 420,200 L 430,160 Z",
    // Asia
    "M 520,50 L 700,40 L 780,70 L 800,120 L 750,160 L 700,170 L 640,150 L 580,140 L 540,120 L 520,90 Z",
    // Australia
    "M 700,280 L 780,270 L 820,300 L 810,350 L 760,370 L 710,350 L 690,320 Z",
  ];
  continents.forEach(d=>{
    const path=document.createElementNS("http://www.w3.org/2000/svg","path");
    path.setAttribute("d",d);
    path.setAttribute("fill","#1e2d3d");
    path.setAttribute("stroke","#2a4060");
    path.setAttribute("stroke-width","1");
    svg.appendChild(path);
  });
  // Re-render existing geo points
  state.geoPoints.forEach(geo=>renderMapDot(geo));
}

function renderMapDot(geo){
  const wrap=document.getElementById("mapDots");
  const{x,y}=latLonToXY(geo.lat,geo.lon);
  const pct_x=(x/1000*100).toFixed(2);
  const pct_y=(y/500*100).toFixed(2);
  const dot=document.createElement("div");
  dot.className="map-dot";
  dot.style.left=pct_x+"%";
  dot.style.top=pct_y+"%";
  dot.title=`${geo.ip} — ${geo.city}, ${geo.country}`;
  dot.innerHTML=`<div class="map-dot-inner"></div><div class="map-dot-ring"></div>`;
  wrap.appendChild(dot);
}

function addGeoPoint(geo){
  state.geoPoints.push(geo);
  renderMapDot(geo);
  // Geo list
  const list=document.getElementById("geoList");
  list.querySelector(".no-geo")?.remove();
  const div=document.createElement("div");
  div.className="geo-item";
  div.innerHTML=`<div class="geo-ip">${geo.ip}</div>
    <div class="geo-loc">📍 ${geo.city}, ${geo.country} ${geo.countryCode}</div>
    <div class="geo-isp">${geo.isp||geo.org||""}</div>`;
  list.insertBefore(div,list.firstChild);
  while(list.children.length>50)list.removeChild(list.lastChild);
}

// AI ALERTS
function addAIAlert(a){
  const list=document.getElementById("aiAlertsList");
  list.querySelector(".no-ai")?.remove();
  const scoreColor=a.score>=61?"#ff4455":a.score>=31?"#ff8c42":"#00e5a0";
  const div=document.createElement("div");
  div.className="ai-alert-item";
  div.style.borderColor=a.color;
  div.innerHTML=`<div style="display:flex;justify-content:space-between;margin-bottom:3px">
    <span style="font-family:var(--font-mono);font-size:10px;color:${a.color};font-weight:600">${a.level} RISK — ${a.proto}</span>
    <span style="font-family:var(--font-mono);font-size:9px;color:var(--text3)">${a.timestamp}</span></div>
  <div class="ai-score-bar-wrap">
    <span class="ai-score-num" style="color:${scoreColor}">${a.score}</span>
    <div class="ai-score-bg"><div class="ai-score-fill" style="width:${a.score}%;background:${scoreColor}"></div></div>
  </div>
  <div style="font-family:var(--font-mono);font-size:10px;color:var(--text2);margin-top:3px">${a.src}</div>
  <div class="ai-reasons">${(a.reasons||[]).map(r=>`• ${esc(r)}`).join("<br>")}</div>`;
  list.insertBefore(div,list.firstChild);
  while(list.children.length>80)list.removeChild(list.lastChild);
}

// PAYLOAD
function appendPayloadItem(pkt){
  const list=document.getElementById("payloadList");
  list.querySelector(".no-payload")?.remove();
  const div=document.createElement("div");
  div.className="payload-item";div.dataset.id=pkt.id;
  div.innerHTML=`<div class="pi-header"><span class="pi-proto" style="color:${PROTO_COLORS[pkt.proto]}">${pkt.proto}</span><span class="pi-size">${pkt.payload.length}B</span></div>
    <div class="pi-ips">${pkt.src} → ${pkt.dst}</div>`;
  div.addEventListener("click",()=>showPayload(pkt.id,div));
  list.appendChild(div);
}
function showPayload(id,div){
  document.querySelectorAll(".payload-item.selected").forEach(e=>e.classList.remove("selected"));
  div.classList.add("selected");
  const pkt=state.packets.find(p=>p.id===id);
  if(!pkt?.payload)return;
  const p=pkt.payload;
  let hexRows="";
  for(let i=0;i<p.hex.length;i+=32){
    const addr=(i/2).toString(16).padStart(4,"0");
    const chunk=p.hex.slice(i,i+32);
    const bytes=chunk.match(/.{1,2}/g)||[];
    const ascii=bytes.map(b=>{const n=parseInt(b,16);return n>=32&&n<127?String.fromCharCode(n):"."}).join("");
    hexRows+=`<div class="hex-row"><span class="hex-addr">${addr}</span><span class="hex-bytes">${bytes.join(" ")}</span><span class="hex-ascii">${esc(ascii)}</span></div>`;
  }
  document.getElementById("payloadDetail").innerHTML=`
    <div class="payload-section"><div class="payload-section-title">PACKET INFO</div>
      <div style="font-family:var(--font-mono);font-size:10px;color:var(--text2)">${pkt.proto} | ${pkt.src}:${pkt.sport} → ${pkt.dst}:${pkt.dport} | ${pkt.size}B</div></div>
    <div class="payload-section"><div class="payload-section-title">HEX DUMP</div>
      <div class="hex-dump">${hexRows||"<span style='color:var(--text3)'>No data</span>"}</div></div>
    <div class="payload-section"><div class="payload-section-title">ASCII VIEW</div>
      <div class="ascii-display">${esc(p.ascii)||"<span style='color:var(--text3)'>No printable ASCII</span>"}</div></div>`;
}

// CHARTS
const cOpts={responsive:true,maintainAspectRatio:false,animation:{duration:200},
  plugins:{legend:{labels:{color:"#7a8fa6",font:{family:"Share Tech Mono",size:10}}}}};
const rateCtx=document.getElementById("rateChart").getContext("2d");
const rateChart=new Chart(rateCtx,{type:"line",data:{labels:Array(60).fill(""),
  datasets:[{label:"Packets/sec",data:Array(60).fill(0),borderColor:"#00e5a0",backgroundColor:"rgba(0,229,160,.08)",borderWidth:1.5,fill:true,tension:0.4,pointRadius:0}]},
  options:{...cOpts,scales:{x:{display:false},y:{ticks:{color:"#445566",font:{family:"Share Tech Mono",size:9}},grid:{color:"rgba(30,45,61,.8)"},beginAtZero:true}}}});
function updateRateChart(r){rateChart.data.datasets[0].data=[...r];rateChart.data.labels=Array(r.length).fill("");rateChart.update("none");}

const protoCtx=document.getElementById("protoChart").getContext("2d");
const protoChart=new Chart(protoCtx,{type:"doughnut",data:{labels:["TCP","UDP","DNS","HTTP","HTTPS","ICMP","OTHER"],
  datasets:[{data:[0,0,0,0,0,0,0],backgroundColor:["#3b9eff","#00e5a0","#ffb340","#9d7bff","#00d4ff","#ff4455","#445566"],borderWidth:0}]},options:{...cOpts}});
function updateProtoChart(s){protoChart.data.datasets[0].data=["TCP","UDP","DNS","HTTP","HTTPS","ICMP","OTHER"].map(k=>s[k]||0);protoChart.update("none");}

const totalCtx=document.getElementById("totalChart").getContext("2d");
const totalData=[],totalLabels=[];
const totalChart=new Chart(totalCtx,{type:"line",data:{labels:totalLabels,datasets:[{label:"Total Packets",data:totalData,borderColor:"#3b9eff",backgroundColor:"rgba(59,158,255,.08)",borderWidth:1.5,fill:true,tension:0.3,pointRadius:0}]},
  options:{...cOpts,scales:{x:{ticks:{color:"#445566",font:{family:"Share Tech Mono",size:8},maxTicksLimit:10},grid:{color:"rgba(30,45,61,.8)"}},y:{ticks:{color:"#445566",font:{family:"Share Tech Mono",size:9}},grid:{color:"rgba(30,45,61,.8)"},beginAtZero:true}}}});
function addTotalPoint(c){const t=new Date().toLocaleTimeString("en-GB",{hour12:false});totalLabels.push(t);totalData.push(c);if(totalLabels.length>120){totalLabels.shift();totalData.shift();}totalChart.update("none");}
function resizeCharts(){rateChart.resize();protoChart.resize();totalChart.resize();}

// CLOCK
let clockInterval=null;
function startClock(){
  if(clockInterval)clearInterval(clockInterval);
  clockInterval=setInterval(()=>{
    if(!state.capturing){clearInterval(clockInterval);return;}
    const s=Math.floor((Date.now()-state.startTime)/1000);
    document.getElementById("footerTime").textContent=[Math.floor(s/3600),Math.floor((s%3600)/60),s%60].map(x=>String(x).padStart(2,"0")).join(":");
  },1000);
}
function updateFooterCount(){document.getElementById("footerCount").textContent="Packets: "+state.packets.length.toLocaleString();}

// LOG
function log(msg,type=""){
  const body=document.getElementById("logBody");
  const now=new Date().toLocaleTimeString("en-GB",{hour12:false});
  const el=document.createElement("div");
  el.className="log-entry";
  el.innerHTML=`<span class="log-time">${now}</span><span class="log-msg ${type}">${esc(msg)}</span>`;
  body.appendChild(el);body.scrollTop=body.scrollHeight;
  while(body.children.length>100)body.removeChild(body.firstChild);
}

function esc(s){return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;")}

document.addEventListener("DOMContentLoaded",()=>{
  log("Advanced Dashboard v4.0 loaded","ok");
  log("Select interface and press START","");
  log("⚠ Run as Administrator!","warn");
  drawWorldMap();
});
