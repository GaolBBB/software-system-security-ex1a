"use strict";
const $ = id => document.getElementById(id);
const node = (tag, text, cls) => {
  const el = document.createElement(tag);
  if (text !== undefined) el.textContent = text;
  if (cls) el.className = cls;
  return el;
};
const state = {rows: [], tab: "packets", selected: null, members: new Map(),
               status: "就绪", busy: false, pending: false, detailSerial: 0};
const endpoints = r => [endpoint(r.src,r.sport),endpoint(r.dst,r.dport)];
const endpoint = (address,port) => port == null ? address :
  (address.includes(":") ? "[" + address + "]" : address) + ":" + port;
const sizeText = n => n < 1024 ? n + " B" : (n/1024).toFixed(1) + " KiB";

function notice(message) {
  $("notice").textContent = message || "";
  $("notice").hidden = !message;
}
async function api(path, body) {
  const opts = body === undefined ? {} : { method:"POST", body, headers:{"X-Workbench":"1"} };
  const response = await fetch("/api/" + path, opts);
  const data = await response.json();
  if (!response.ok) throw Error(data.error || response.statusText);
  return data;
}
function controls() {
  const live = state.status === "采集中";
  $("start").disabled = state.busy || live || !$("device").value;
  $("stop").disabled = state.busy || !live;
  $("sample").disabled = $("import").disabled = state.busy || live;
  $("export").disabled = !state.rows.length;
  $("device").disabled = $("bpf").disabled = live;
}
function applySnapshot(data, reset=false) {
  state.rows = data.rows;
  state.status = data.status;
  state.ownerWarning = data.owner_warning || "";
  state.members = new Map();
  for (const row of data.rows) {
    for (const owner of row.owners) {
      if (!state.members.has(owner.pid)) state.members.set(owner.pid,new Set());
      state.members.get(owner.pid).add(row.stream);
    }
  }
  $("status").textContent = data.status;
  $("source").textContent = data.source;
  $("light").classList.toggle("live",data.status === "采集中");
  $("total").textContent = data.rows.length;
  $("bytes").textContent = sizeText(data.bytes);
  if (reset) {
    state.selected = null; state.detailSerial++;
    $("detail").textContent = "选择一个数据包查看分层字段和原始字节。";
    $("detailId").textContent = ""; $("expr").value = ""; setTab("packets",false);
  }
  if (data.error) notice(data.error);
  controls(); draw();
}
async function mutate(path,body,reset) {
  if (state.busy) return;
  state.busy=true; controls(); notice("");
  try {
    await api(path,body);
    applySnapshot(await api("state"),reset);
  } catch (err) {notice(err.message);}
  finally {state.busy=false; controls();}
}
function setTab(tab,render=true) {
  state.tab=tab;
  document.querySelectorAll("[data-tab]").forEach(b=>b.classList.toggle("active",b.dataset.tab===tab));
  $("packetView").hidden=tab!=="packets"; $("groupView").hidden=tab==="packets";
  if (render) draw();
}
function applyExpr(value) {
  $("expr").value=value; setTab("packets"); $("packets").parentElement.parentElement.scrollTop=0;
}
function activateRow(tr,action) {
  tr.className="selectable"; tr.tabIndex=0;
  tr.onclick=action;
  tr.onkeydown=e=>{if(e.key==="Enter" || e.key===" "){e.preventDefault();action();}};
}
function cell(tr, value, cls) {tr.append(node("td",value,cls));}
function badge(label) {return node("span",label,"badge " + label.toLowerCase());}

function drawPackets() {
  const input=$("expr"), body=$("packets"), expr=input.value.trim();
  let rows;
  try {
    rows=state.rows.filter(compileFilter(expr,state.members));
    input.classList.remove("invalid"); input.removeAttribute("aria-invalid");
  } catch(err) {
    input.classList.add("invalid"); input.setAttribute("aria-invalid","true");
    $("shown").textContent="表达式有误"; $("empty").textContent=err.message;
    $("empty").hidden=false; body.replaceChildren(); return;
  }
  document.querySelectorAll("#chips button").forEach(b=>b.classList.toggle("chosen",b.dataset.expr===expr));
  $("shown").textContent=rows.length + " / " + state.rows.length + " 包";
  $("empty").hidden=!!rows.length;
  $("empty").textContent=state.rows.length ? "当前条件没有匹配的数据包。" : "开始采集或打开实验样本。";
  const fragment=document.createDocumentFragment(), t0=state.rows[0]?.ts || 0;
  for (const r of rows) {
    const tr=node("tr"); tr.dataset.id=r.id;
    activateRow(tr,()=>selectPacket(r.id));
    if (r.id===state.selected) tr.classList.add("selected");
    cell(tr,r.id,"num"); cell(tr,(r.ts-t0).toFixed(4),"num");
    cell(tr,(r.src || "—")+" → "+(r.dst || "—"),"addr");
    const proto=node("td"); proto.append(badge(r.protocols.at(-1) || "帧"));tr.append(proto);
    cell(tr,r.length,"num"); cell(tr,r.summary,"summary"); fragment.append(tr);
  }
  body.replaceChildren(fragment);
  if (state.selected !== null && !rows.some(r=>r.id===state.selected)) {
    state.selected=null;state.detailSerial++;$("detailId").textContent="";
    $("detail").textContent="选择一个数据包查看分层字段和原始字节。";
  }
}
function addButton(parent,text,action) {
  const b=node("button",text,"linkbtn"); b.onclick=action; parent.append(b);
}
async function selectPacket(id) {
  const version=++state.detailSerial;
  state.selected=id;
  document.querySelectorAll("#packets tr.selected").forEach(r=>r.classList.remove("selected"));
  document.querySelector('#packets tr[data-id="'+id+'"]')?.classList.add("selected");
  try {
    const r=await api("packet/"+id);
    if (version!==state.detailSerial) return;
    $("detailId").textContent="#"+id+" · "+r.length+" B";
    const content=$("detail"); content.replaceChildren(); content.scrollTop=0;
    if (r.stream) addButton(content,"查看 TCP 会话 #"+r.stream,()=>applyExpr("stream="+r.stream));
    for (const [layer,fields] of Object.entries(r.details)) {
      content.append(node("h3",layer));
      const dl=node("dl");
      for (const [key,val] of Object.entries(fields)) {
        dl.append(node("dt",key),node("dd",typeof val==="object" ? JSON.stringify(val) : val));
      }
      content.append(dl);
    }
    if (r.stream) {
      content.append(node("h3","本机进程"));
      content.append(node("div",r.owners.length ? r.owners.map(o=>
        (o.side==="src" ? "源" : "目的")+" · "+o.name+" / "+o.pid).join("　") : "此包无可确认的进程采样"));
    }
    content.append(node("h3","原始字节 · HEX"));
    const hex=r.hex.match(/.{1,32}/g) || [];
    content.append(node("pre",hex.map((line,i)=>(i*16).toString(16).padStart(4,"0")+"   "+
                     line.match(/../g).join(" ")).join("\n")));
  } catch(err) {notice(err.message);}
}
function groupRows() {
  const flows=new Map(), processes=new Map();
  for (const r of state.rows) {
    if (!r.stream) continue;
    const [src,dst]=endpoints(r);
    if (!flows.has(r.stream)) flows.set(r.stream,{left:src,right:dst,up:0,down:0,bytes:0,http:0});
    const flow=flows.get(r.stream);
    if (src===flow.left) flow.up++; else flow.down++;
    flow.bytes+=r.length; if (r.http_target) flow.http++;
    for (const owner of r.owners) {
      if (!processes.has(owner.pid)) processes.set(owner.pid,{name:owner.name,packets:new Set()});
      processes.get(owner.pid).packets.add(r.id);
    }
  }
  const isFlow=state.tab==="streams", header=node("tr"), body=$("groups");
  (isFlow ? ["会话","端点 A","端点 B","A → B 包","B → A 包","总字节","HTTP 请求","操作"] :
      ["PID","进程名","已关联 TCP 会话","有归属证据的包","操作"]).forEach(t=>header.append(node("th",t)));
  $("groupHead").replaceChildren(header);body.replaceChildren();
  if (isFlow) {
    for (const [id,f] of flows) {
      const tr=node("tr");
      ["#"+id,f.left,f.right,f.up,f.down,f.bytes,f.http].forEach(v=>cell(tr,v,"mono"));
      const td=node("td");addButton(td,"查看会话",()=>applyExpr("stream="+id));tr.append(td);body.append(tr);
    }
  } else {
    for (const [pid,p] of [...processes].sort((a,b)=>a[0]-b[0])) {
      const tr=node("tr"), ids=[...state.members.get(pid)].sort((a,b)=>a-b);
      [pid,p.name,ids.map(id=>"#"+id).join("、"),p.packets.size].forEach(v=>cell(tr,v,"mono"));
      const td=node("td");addButton(td,"查看该进程的流",()=>applyExpr("pid="+pid));tr.append(td);body.append(tr);
    }
  }
  const n=isFlow ? flows.size:processes.size;
  $("groupTitle").textContent=isFlow ? "双向 TCP 会话":"已确认的本机进程";
  $("groupCount").textContent=n+(isFlow ? " 个会话":" 个进程");
  $("groupEmpty").hidden=n>0;
  $("groupEmpty").textContent=isFlow ? "当前数据没有 TCP 会话。" :
    (state.ownerWarning || "当前数据没有同时采样到的进程证据。普通 PCAP 不含 PID，可打开实验样本查看已记录的归属。");
}
function draw() {if(state.tab==="packets") drawPackets(); else groupRows();}
document.querySelectorAll("[data-tab]").forEach(b=>b.onclick=()=>setTab(b.dataset.tab));
for (const label of ["全部", ...protocolNames]) {
  const b=node("button",label), expr=label==="全部" ? "" : label;
  b.dataset.expr=expr;b.onclick=()=>applyExpr(expr);$("chips").append(b);
}
$("expr").oninput=drawPackets;$("clear").onclick=()=>applyExpr("");
$("sample").onclick=()=>mutate("sample","",true);
$("start").onclick=()=>mutate("start",JSON.stringify({interface:$("device").value,filter:$("bpf").value}),true);
$("stop").onclick=()=>mutate("stop","",false);
$("import").onclick=()=>$("file").click();
$("file").onchange=async e=>{const f=e.target.files[0];if(f) await mutate("import",f,true);e.target.value="";};
$("export").onclick=()=>{const a=node("a");a.href="/api/export";a.download="capture.pcap";a.click();};

async function init() {
  try {
    const names=await api("interfaces");
    for (const name of names) {const opt=node("option",name);opt.value=name;$("device").append(opt);}
    if(names.includes("lo0")) $("device").value="lo0";
  } catch(err){notice(err.message);}
  try {applySnapshot(await api("state"));} catch(err){notice(err.message);}
  setInterval(async ()=>{
    if(state.pending||state.busy||state.status!=="采集中")return;
    state.pending=true;
    try {const data=await api("state");if(!state.busy&&state.status==="采集中")applySnapshot(data);}
    catch(err){notice(err.message);}
    finally{state.pending=false;}
  },850);
}
init();
