"use strict";
const $ = s => document.querySelector(s);
const token = location.hash.slice(1);
history.replaceState(null, "", "/");
let page = "Home", state, busy = false, pending = [];
let notify=false,expiryTimer,closed=false;
const content = $("#content"), dialog = $("dialog"), section = $("dialog section");
const paths = {
  Home:"M3 10L12 3L21 10V21H14V14H10V21H3Z",
  People:"M16 21V19A5 5 0 0 0 11 14H7A5 5 0 0 0 2 19V21M13 7A4 4 0 1 1 5 7A4 4 0 1 1 13 7M16 3A4 4 0 0 1 16 11M22 21V19A5 5 0 0 0 18 14",
  Actions:"M13 2L4 14H11L10 22L20 9H13Z",
  Inbox:"M3 14L6 4H18L21 14V20H3ZM3 14H9L10 16H14L15 14H21",
  Shares:"M6 13L17 19M6 11L17 5M8 12A3 3 0 1 1 2 12A3 3 0 1 1 8 12M22 5A3 3 0 1 1 16 5A3 3 0 1 1 22 5M22 19A3 3 0 1 1 16 19A3 3 0 1 1 22 19",
  Activity:"M2 12H7L10 4L14 20L17 12H22",
  Devices:"M2 4H18V16H2ZM6 20H14M10 16V20M15 10H22V21H15Z"
};
function el(tag, cls="", text=""){
  const e = document.createElement(tag); e.className=cls; e.textContent=text; return e;
}
function box(cls,...children){
  const e=el("div",cls); e.append(...children.filter(Boolean)); return e;
}
const p = text=>el("p","",text);
const pre = data=>el("pre","",typeof data==="string"?data:JSON.stringify(data,null,2));
const badge = s=>el("span","badge "+s,s);
const time = t=>t ? new Date(t*1000).toLocaleString() : "No expiry";
const label = key=>state.devices?.find(d=>d.endpointId===key)?.name||key.slice(0,12);
const text = s=>String(s).replace(/[\u202a-\u202e\u2066-\u2069\u200e\u200f]/gu, c=>"\\u"+c.charCodeAt(0).toString(16));
function field(name,e){
  const l=el("label","",name); l.append(e);return l;
}
function choice(items){
  const s=el("select");
  for(const [id,title] of items)s.add(new Option(text(title),id));
  return s;
}
function number(value,max){
  const n=el("input"); n.type="number"; n.min=1;n.max=max;n.value=value;return n;
}
const expiredMessage="This private link is missing or has expired. Open the current link from Loop.";
function closeSession(){
  clearTimeout(expiryTimer);
  closed=true;
  dialog.close();section.replaceChildren();content.replaceChildren();$("nav").replaceChildren();
  pending=[];state=null;notify=false;
  $("#title").textContent=$("#error").textContent="";
  $("#identity").textContent="Disconnected";$("h1").textContent="Session closed";
  $("#context").textContent="LOOP";$("#refresh").disabled=true;
  $("#message").textContent=expiredMessage;
}
async function api(op,data={}){
  const response=await fetch("/api",{method:"POST",headers:{"Authorization":"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify({...data,op})});
  if(response.status===403||closed)throw Object.assign(Error(expiredMessage),{code:"expired_session"});
  const body=await response.json();
  const ttl=response.headers.get("X-Loop-Remaining-Ms");
  if(closed||ttl==="0")throw Object.assign(Error(expiredMessage),{code:"expired_session"});
  if(ttl!==null&&!expiryTimer)expiryTimer=setTimeout(closeSession,Number(ttl));
  if(!response.ok)throw Object.assign(Error(body.error||"Loop could not complete the request."),{code:body.code});
  return body;
}
async function execute(fn){
  if(busy)return;
  busy=true;
  $("#message").textContent=$("#error").textContent="";
  try{await fn();}catch(e){
    if(e.code==="expired_session"||closed)return closeSession();
    $(dialog.open?"#error":"#message").textContent=text(e.message);
  }
  finally{busy=false;}
}
function button(name,fn,cls=""){
  const b=el("button",cls,name);
  b.onclick=()=>execute(async()=>{b.disabled=true;try{await fn()}finally{b.disabled=false}});
  return b;
}
const primary=(title,fn)=>button(title,fn,"primary");
function row(title,detail,...actions){
  return box("row",box("",el("h3","",text(title)),p(text(detail))),box("buttons",...actions));
}
function list(items,empty){
  return items.length?box("list",...items):box("card",p(empty));
}
function title(name,more){
  return box("title",el("h2","",name),more);
}
function show(name,...nodes){
  $("#title").textContent=name;
  $("#error").textContent="";
  section.replaceChildren(...nodes);
  if(!dialog.open)dialog.showModal();
  dialog.scrollTop=0;
}
$("#close").onclick=()=>dialog.close();
// The browser may dispatch an earlier close after a new dialog opens.
dialog.onclose=()=>{if(!dialog.open)section.replaceChildren()};
async function update(op,params){
  await api(op,params);
  dialog.close();
  await refresh();
}
function confirmChange(name,detail,fn,danger=false){
  show(name,pre(detail),box("buttons",button("Cancel",()=>dialog.close()),button(name,fn,danger?"danger":"primary")));
}
function budget(name,nodes,fn){
  const uses=number(10,100),minutes=number(60,1440);
  show(name,...nodes,field("Total attempts · 1 to 100",uses),field("Duration in minutes · up to one day",minutes),
    p("Additional calls can use new input. The provider validates each call."),
    box("buttons",primary(name,()=>fn({uses:uses.valueAsNumber,seconds:minutes.valueAsNumber*60}))));
}
async function review(ticket){
  const r=await api("review",{ticket});
  if(r.person)return reviewQuestion(r,ticket);
  const nodes=[p(text(r.target)+" · "+label(r.peer)),pre(r.peer),p("Decision deadline · "+time(r.decisionDeadline))];
  if(r.execute)nodes.push(title("Exact input"),pre(text(JSON.stringify(r.input))));
  else nodes.push(p("This asks for future permission. Nothing runs on approval."));
  if(r.action){
    const d=el("details");d.append(el("summary","","Provider configuration"),pre(text(JSON.stringify(r.action,null,2))));nodes.push(d);
  }
  if(r.status!=="waiting"){
    show("Request · "+r.status,...nodes,r.result==null?p("No retained output"):pre(text(r.result)));return;
  }
  const actions=[button("Decline",()=>update("decline",{ticket}),"danger")];
  if(r.execute)actions.push(primary("Run once",()=>update("once",{ticket})));
  if(state.mode==="owner"){
    const name=r.execute?"Run and share":"Grant access";
    actions.push(button(name,()=>budget(name,[...nodes,p(r.execute?"The first run counts toward the total.":"")],limits=>update("approve",{ticket,...limits}))));
  }
  show(r.execute?"Review execution":"Review access",...nodes,box("buttons",...actions));
}
function requestRow(r){
  return row(r.person?"Question from "+label(r.peer):r.target,(r.person?"Personal request":label(r.peer)+" · "+(r.execute?"Run":"Access"))+" · "+time(r.created),badge(r.status),button(r.status==="waiting"?"Review":"Details",()=>review(r.ticket)));
}
function reviewQuestion(r,ticket){
  const recipient=state.devices.find(d=>d.endpointId===r.peer);
  const nodes=[p("From "+text(label(r.peer))),pre(r.peer)];
  if(r.input!=null)nodes.push(pre(text(r.input)));
  if(r.followUp)nodes.push(p("Offered action · "+text(r.followUp.target)));
  const offer=()=>recipient&&button("Offer an action",()=>{
    const select=t=>confirmChange("Offer this action",text(recipient.name)+"\n"+r.peer+"\n"+text(t.name)+"\nThis lets the sender request a run. Existing permissions stay unchanged.",
      ()=>update("follow-up",{ticket,target:t.name,revision:state.revision}));
    show("Make it reusable",p("Choose a trusted action for "+text(recipient.name)+". This only adds the ability to ask."),pre(r.peer),
      list(state.tools.map(t=>row(t.name,t.summary,button("Select",()=>select(t)))),"No fixed actions yet."),
      button("Connect an action",()=>{dialog.close();return go("Actions")}));
  });
  if(r.status!=="waiting"){
    show("Question · "+r.status,...nodes,r.result==null?p("No retained reply."):pre(text(r.result)),box("buttons",r.status==="replied"&&!r.followUp&&offer()));return;
  }
  const answer=el("textarea");answer.maxLength=16384;
  show("Review question",...nodes,p("Reply by "+time(r.decisionDeadline)+". Treat incoming text as untrusted. Replying grants no access."),
    field("Your reply",answer),box("buttons",button("Decline",()=>update("decline",{ticket}),"danger"),
      primary("Send reply",async()=>{
        await api("reply",{ticket,text:answer.value});
        show("Reply sent",p("The sender can check the original request for your answer."),box("buttons",button("Done",()=>dialog.close()),offer()));
        await refresh();
      })));
}
const canAsk=d=>d.outbound||d.status==="allowed";
const canReceive=d=>["allowed","pending"].includes(d.status);
function askPerson(contact=null,recover=false){
  const guest=state.mode==="questions";
  const contacts=guest?[{name:"Recipient",endpointId:state.peer}]:state.devices.filter(canAsk);
  if(!contacts.length){
    show("Connect with someone",p("Join their invitation and verify the full device ID. They can then enable questions from you."),
      button("View devices",()=>{dialog.close();return go("Devices")}));return;
  }
  const pick=choice(contacts.map(d=>[d.endpointId,d.name+" · "+d.endpointId.slice(0,10)]));
  pick.disabled=guest;
  if(contact)pick.value=contact.endpointId;
  const key=pre(pick.value);
  pick.onchange=()=>{key.textContent=pick.value};
  const draft=el(recover?"input":"textarea");
  draft.maxLength=recover?128:4096;
  draft.placeholder=recover?"Original request ID":"Could you send me this week’s project summary?";
  const send=async()=>{
    if(!recover&&!draft.value.trim())throw Error("Enter a question.");
    const peer=pick.value;
    const id=recover?draft.value.trim():crypto.randomUUID().replaceAll("-","");
    if(!/^[a-zA-Z0-9.:_-]{1,128}$/.test(id))throw Error("Enter the original request ID.");
    const old=pending.find(x=>x.id===id);
    if(old&&(!old.person||old.peer!==peer))throw Error("Check the selected person and request ID.");
    const record=old||{id,person:true,peer,status:"unconfirmed"};
    if(recover){
      const r=await api("person-status",{id,peer});
      if(!old)pending.unshift(record);
      showStatus(record,r);return;
    }
    if(new TextEncoder().encode(draft.value).length>4096)throw Error("Shorten the question to 4,096 UTF-8 bytes.");
    draft.readOnly=true;
    pick.disabled=true;
    let result;
    try{
      result=await api("ask-person",{id,peer,text:draft.value});
    }catch(error){
      if(error.code==="question_not_sent"){
        draft.readOnly=false;
        pick.disabled=guest;
        draft.focus();
      }else{
        pending.unshift(record);
        if(dialog.open)show("Check delivery",pre(id),p("Delivery is uncertain. Check this request before sending another question."),button("Check status",()=>check(record)));
        await draw();
      }
      throw error;
    }
    pending.unshift(record);
    if(dialog.open)showStatus(record,result);
    else{record.status=result.status;await draw()}
  };
  show(recover?"Find a question":"Ask a person",field("Recipient",pick),key,
    p(recover?"Check an earlier request on this device. Nothing will be resent.":guest?"The sending device owner can check the reply. Verify the recipient before sending.":"Verify the device ID before sending. The recipient must have enabled questions from you."),
    field(recover?"Request ID":"What do you need?",draft),
    box("buttons",primary(recover?"Find request":"Send question",send),
      !recover&&!guest&&button("Queue or repeat",()=>schedule(pick.value,draft.value))));
}
function schedule(peer,question){
  if(!question.trim()||new TextEncoder().encode(question).length>4096)throw Error("Enter a question of up to 4,096 UTF-8 bytes.");
  const count=number(1,30),hours=number(24,168);
  hours.disabled=true;
  count.oninput=()=>{hours.disabled=count.valueAsNumber===1};
  const id=crypto.randomUUID().replaceAll("-","");
  show("Queue or repeat",p("The first attempt starts now. Leave Loop running on this device. The recipient must have enabled questions."),
    pre(text(label(peer))+"\n"+peer),pre(text(question)),field("Total deliveries · 1 to 30",count),field("Hours between deliveries · 1 to 168",hours),
    primary("Review schedule",()=>{
      if(!count.reportValidity()||!hours.reportValidity())return;
      const total=count.valueAsNumber,every=total===1?0:hours.valueAsNumber*3600;
      if(!total||total>1&&!every)throw Error("Choose a delivery count and interval.");
      const timing=total===1?"One question":total+" questions, every "+every/3600+" hours";
      confirmChange("Queue question",timing+"\n"+text(label(peer))+"\n"+peer+"\n\n"+text(question),async()=>{
        const result=await api("queue",{peer,text:question,id,count:total,every});
        show("Question queued",pre(result.id),p("Check delivery or stop future attempts in Activity."),primary("View outbox",outbox));
      });
    }));
}
async function outbox(){
  const {items}=await api("outbox");
  const rows=items.map(item=>{
    const {id,peer,delivered,count}=item;
    const details=()=>{
      const stop=button("Stop schedule",()=>confirmChange("Stop schedule",id+"\n"+peer+"\nAlready sent or in-flight questions may still arrive.",async()=>{
        await api("stop-queue",{id});await outbox();
      },true),"danger");
      const checks=delivered.map((operation,index)=>row("Delivery "+(index+1),operation,button("Check reply",async()=>{
        await check({id:operation,peer,person:true});
      })));
      show("Scheduled question",pre(text(label(peer))+"\n"+peer+"\n"+id),
        p(item.everySeconds?"Every "+item.everySeconds/3600+" hours":"One delivery"),
        p(item.nextDue?"Next due · "+time(item.nextDue):"Schedule · "+item.state),
        list(checks,"No confirmed deliveries yet."),box("buttons",button("Back to outbox",outbox),item.nextDue&&stop));
    };
    return row(label(peer),delivered.length+" of "+count+" delivered",badge(item.state),button("Details",details));
  });
  show("Outbox",list(rows,"Your queued questions will appear here."),button("Refresh outbox",outbox));
}
function contactRow(d){
  const peer=d.endpointId;
  const receiving=state.receiving?.includes(peer);
  const toggle=receiving?"Stop questions":"Allow questions";
  const detail=receiving?"Pending questions from this device will close. Existing action permissions stay unchanged.":"This device can send you text questions. No commands or other access are granted.";
  return row(d.name,peer,
    canAsk(d)&&button("Ask",()=>askPerson(d)),
    canReceive(d)&&button(toggle,()=>confirmChange(toggle,text(d.name)+"\n"+peer+"\n"+detail,()=>update("receive",{peer,enabled:!receiving}),receiving)));
}
function permission(d,t,op){
  const info={peer:d.endpointId,target:t,revision:state.revision};
  const subject=pre(text(d.name)+"\n"+d.endpointId+"\n"+t);
  if(op==="grant")budget("Grant access",[subject,p("This permits future calls. No command runs now.")],v=>update(op,{...info,...v}));
  else confirmChange("Allow requests",subject.textContent+"\nOnly the ability to ask is added.",()=>update(op,info));
}
function shareDialog(target){
  const contacts=state.devices.filter(d=>["allowed","pending"].includes(d.status));
  if(!contacts.length){show("Pair a contact first",p("Invite their device, then verify the full key before sharing."),button("View devices",()=>{dialog.close();return go("Devices")}));return}
  const pick=choice(contacts.map(d=>[d.endpointId,d.name+" · "+d.endpointId.slice(0,10)]));
  const selected=()=>contacts.find(d=>d.endpointId===pick.value);
  show("Share "+target,field("Paired recipient",pick),p("Allow requests to review each input, or grant a limited number of future calls."),
    box("buttons",primary("Allow requests",()=>permission(selected(),target,"publish")),button("Grant access",()=>permission(selected(),target,"grant"))));
}
function shareRows(){
  const rows=[];
  for(const item of state.access){
    const peers=state.devices.filter(d=>d.deviceId===item.deviceId);
    for(const [target,g] of Object.entries(item.grants||{})){
      const paused=g.pausedRemaining!=null;
      const active=(g.expiresAt==null||g.expiresAt*1000>Date.now())&&g.remaining!==0;
      const left=g.pausedRemaining??g.remaining;
      const actions=[badge(paused?"paused":active?"active":"ended")];
      if(peers.length===1&&item.source!=="network"){
        const peer=peers[0].endpointId;
        const info={peer,target,revision:state.revision};
        const details=text(item.peer)+"\n"+peer+"\n"+text(target);
        const control=(name,op)=>button(name,()=>confirmChange(name,details,()=>update(op,info),op==="revoke"),op==="revoke"?"danger":"");
        if(paused)actions.push(control("Resume","resume"));
        else if(active&&left!=null&&!g.parent&&!g.delegatable)actions.push(control("Pause","pause"));
        if(left>1&&(active||paused))actions.push(button("Reduce",()=>{
          const count=number(left-1,left-1);
          show("Reduce balance",pre(details),field("New remaining attempts",count),primary("Save reduction",()=>update("reduce",{...info,remaining:count.valueAsNumber})));
        }));
        actions.push(control("Revoke","revoke"));
      }
      rows.push(row(target+" · "+item.peer,(left??"Unlimited")+" remaining · "+time(g.expiresAt)+" · "+item.source,...actions));
    }
  }
  return rows;
}
function offerRows(){
  return state.offers.map(o=>row(o.target,label(o.peer)+" can request access",button("Hide",()=>confirmChange("Hide offer",o.peer+"\n"+o.target+"\nExisting grants will remain.",()=>update("hide",{...o,revision:state.revision})))));
}
async function check(request,op="status"){
  const entry=typeof request==="string"?pending.find(x=>x.id===request):request;
  const route=entry.person?(op==="cancel"?"cancel-person":"person-status"):op;
  showStatus(entry,await api(route,entry));
}
function showStatus(entry,r){
  const {id}=entry;
  entry.status=r.status;
  const buttons=[button("Check again",()=>check(entry))];
  if(entry.person&&state.mode==="owner"&&r.followUp){
    const {target,offer}=r.followUp;
    buttons.push(primary("Request "+text(target),()=>compose(entry.peer,target,offer)));
  }
  if(r.status==="waiting")buttons.push(button("Cancel request",()=>check(entry,"cancel"),"danger"));
  const detail=entry.person?"Question to "+text(label(entry.peer)):entry.target;
  const note=entry.person&&r.status==="waiting"?(state.mode==="questions"?"Keep this tab open to check your reply before the link expires.":"Keep the request ID above to check your reply later in Activity."):r.status==="unknown"?"Verify the effect before trying again.":"No retained output.";
  show("Request · "+r.status,pre(detail+"\n"+entry.peer+"\n"+id),r.result==null?p(note):pre(text(r.result)),box("buttons",...buttons));
  if(["Activity","Home"].includes(page)||state.mode!=="owner")draw();
}
function compose(peer,target,offer){
  const input=el("textarea");input.maxLength=4096;input.placeholder="Enter the exact text to send";
  const send=async access=>{
    const id=crypto.randomUUID().replaceAll("-","");
    const record={id,target,peer,status:"submitting"};
    pending.unshift(record);
    if(offer){
      show("Submitting request",pre(id),button("Check status",()=>check(id)));
      const result=await api("ask",{...record,offer,input:access?null:input.value});
      record.status=result.status;
      await check(id);
    }else{
      pending.shift();show("Running",pre(id));
      const result=await api("run",{...record,input:input.value});
      show("Run result",pre(result));
    }
  };
  show(text(target),p(offer?"The provider and its owner can read your input.":"This will use your existing permission."),pre(peer),
    field("Input",input),box("buttons",primary(offer?"Request run":"Run",()=>send(false)),offer&&state.mode==="owner"&&button("Ask for access only",()=>send(true))));
}
function remoteRows(peer,offers,granted=[]){
  const names=new Set(granted.map(g=>g.name));
  return [...granted.map(t=>row(t.name,"Shared with you",primary("Run",()=>compose(peer,t.name)))),
    ...offers.filter(o=>!names.has(o.target)).map(o=>row(o.target,"Requestable",button("Ask",()=>compose(peer,o.target,o.offer))))];
}
async function cloudTools(connection){
  const group=await api("cloud-tools",{connection});
  show(text(connection),p("Connected through "+text(group.hub)),
    list(group.tools.map(tool=>row(tool,"Cloud",button("Inspect",async()=>{
      const details=await api("cloud-inspect",{connection,tool});
      const input=el("textarea"); input.value="{}";
      show(text(tool),p(text(details.description||"")),pre(details.inputSchema),
        field("Arguments · JSON",input),p("Preview sends these arguments to Cloud for policy review."),
        primary("Preview",async()=>{
          const r=await api("cloud-preview",{connection,tool,arguments:JSON.parse(input.value)});
          show("Confirm Cloud action",pre([r.plan.hub,r.plan.connection,r.plan.tool].join("\n")),
            pre(r.arguments),p("Runs with the selected Cloud connection. This can change external data."),
            primary("Run in Cloud",async()=>{
              show("Running in Cloud",p("If interrupted, check Cloud activity before retrying."));
              show("Cloud response",pre(await api("cloud-run",{token:r.token})));
            }));
        }));
    }))),"No available tools."));
}
async function discover(d){
  const r=await api("discover",{peer:d.endpointId});
  const nodes=[pre(r.provider)];
  if(r.acceptsRequests)nodes.push(primary("Ask a person",()=>askPerson(d)));
  show(text(d.name),...nodes,list(remoteRows(d.endpointId,r.offers,r.granted),"No available actions on this provider."));
}
function callerRows(){
  const saved=state.mode==="owner"?(state.sent||[]).filter(r=>r.person&&/^[a-zA-Z0-9.:_-]{1,128}$/.test(r.id)&&
    !pending.some(x=>x.peer===r.peer&&x.id===r.id)).sort((a,b)=>b.created-a.created):[];
  return [...pending,...saved].map(r=>row(r.person?"Question to "+label(r.peer):r.target,r.status+(r.created?" · "+time(r.created):""),button("Check",()=>check(r))));
}
function stat(name,value,dest){
  const e=dest?button("",()=>go(dest),"stat"):box("stat");
  e.append(el("span","",name),el("strong","",value));return e;
}
async function myLoop(){
  show("My Loop",p("Checking your devices and shared resources…"));
  const home=await api("home");
  if(!dialog.open)return;
  const nodes=home.identity?[p("Loop ID"),pre(home.identity.id)]:[p("This workspace shows a limited view.")];
  for(const [key,heading] of [["devices","Devices"],["agents","Agents"],["people","People"]]){
    const entries=home[key];
    if(entries.length)nodes.push(title(heading),list(entries.map(d=>row(d.name,[d.location,d.availability].filter(Boolean).join(" · "))),""));
  }
  for(const [key,heading] of [["resources","Your resources"],["incoming","Shared with you"]]){
    const entries=home[key];
    if(entries.length)nodes.push(title(heading),list(entries.map(r=>row(r.target,r.kind)),""));
  }
  nodes.push(box("buttons",button("Browse actions",()=>{dialog.close();return go("Actions")}),button("Manage shares",()=>{dialog.close();return go("Shares")})));
  show(text(home.identity?.name||"My Loop"),...nodes);
}
function drawHome(){
  const hero=box("hero",el("h2","","What do you need?"),p("Ask someone in your Loop or use an action they’ve shared with you."),
    box("buttons",primary("Ask a person",()=>askPerson()),button("Browse actions",()=>go("Actions")),button("My Loop",myLoop)));
  const art=document.createElementNS("http://www.w3.org/2000/svg","svg");
  art.setAttribute("viewBox","0 0 310 220"); art.setAttribute("aria-hidden","true");
  for(let i=0;i<13;i++){
    const path=document.createElementNS(art.namespaceURI,"path");
    path.setAttribute("d","M155 110 C100 -10 6 25 6 110 C6 195 100 230 155 110 S304 25 304 110 S210 230 155 110");
    path.setAttribute("transform","rotate("+(i*3-24)+" 155 110) scale(1 "+(1-i*.034)+") translate(0 "+i*3.2+")");
    path.setAttribute("fill","none");path.setAttribute("stroke","#5caa88");path.setAttribute("stroke-width","1.15");art.append(path);
  }
  hero.append(art);
  const waiting=state.requests.filter(r=>r.status==="waiting");
  const shares=shareRows();
  content.append(hero,box("stats",stat("Waiting for you",waiting.length,"Inbox"),stat("Local actions",state.tools.length,"Actions"),stat("Grants",shares.length,"Shares"),stat("Paired devices",state.devices.length,"Devices")),
    title("Inbox",button("View all",()=>go("Inbox"))),list(waiting.slice(0,3).map(requestRow),"You're up to date. New requests will appear here."),
    title("Recent activity",button("View activity",()=>go("Activity"))),list([...callerRows(),...state.requests.filter(r=>r.status!=="waiting").sort((a,b)=>b.created-a.created).map(requestRow)].slice(0,4),"Sent requests and completed decisions will appear here."));
}
function addPrivate(){
  const program=el("input"),name=el("input"),description=el("input"),args=el("textarea");
  program.placeholder="/absolute/path/to/program";name.placeholder="build.status";
  description.placeholder="Show the latest build result";args.placeholder="One argument per line";
  show("Connect a fixed command",p("Use a program you trust. It will run with your account permissions and accept caller input. Avoid shells, interpreters and credentials."),
    field("Program or installed command",program),field("Action name",name),field("What it does",description),field("Fixed arguments · optional",args),
    primary("Review action",async()=>{
      const report=await api("preview",{program:program.value,target:name.value,description:description.value,args:args.value?args.value.split("\n"):[]});
      show("Review private action",pre(text(JSON.stringify(report.action,null,2))),
        p("No one receives access. This installs a trusted command without executing it. Review its input handling before sharing."),
        box("buttons",primary("Connect privately",()=>update("connect",{token:report.token}))));
    }));
}
async function toggleNotifications(){
  if(!notify&&await Notification.requestPermission()!=="granted"){
    throw Error("Allow notifications in your browser to use alerts in this tab.");
  }
  notify=!notify;
  await draw();
}
function draw(){
  const owner=state.mode==="owner";
  $("#identity").textContent=owner?text(state.name):"Restricted view";
  $("#context").textContent=owner?"MY WORKSPACE":"LOOP · "+state.mode.toUpperCase();
  $("h1").textContent=page;
  $("nav").replaceChildren();
  content.replaceChildren();
  if(state.mode==="display"){
    document.body.className="display";
    content.append(box("stats",stat("Waiting",state.waiting),stat("Paired",state.devices),stat("Offers",state.offers),stat("Requests",state.activity)),p("Updated "+new Date().toLocaleTimeString()));return;
  }
  if(owner)for(const [name,path] of Object.entries(paths)){
    const b=button("",()=>go(name),name===page?"active":"");
    const svg=document.createElementNS("http://www.w3.org/2000/svg","svg");
    svg.setAttribute("viewBox","0 0 24 24");svg.setAttribute("fill","none");svg.setAttribute("stroke","currentColor");svg.setAttribute("stroke-width","1.7");
    const icon=document.createElementNS(svg.namespaceURI,"path");icon.setAttribute("d",path);svg.append(icon);b.append(svg,el("span","",name));
    if(name===page)b.setAttribute("aria-current","page");
    const count=state.requests.filter(r=>r.status==="waiting").length;
    if(name==="Inbox"&&count)b.append(el("b","",count));
    $("nav").append(b);
  }
  if(state.mode==="questions"){
    content.append(box("card",p("Your question goes to one device through a guest link. The recipient sees the sending device and a guest label."),pre(state.peer),
      primary("Ask a person",()=>askPerson())),title("This session"),list(callerRows(),"No questions sent from this tab."));return;
  }
  if(state.mode==="companion"){
    content.append(p("Requests use this Loop device's identity."),pre(state.peer),list(remoteRows(state.peer,state.offers),"The selected action is unavailable."),title("This session"),list(callerRows(),"No submissions yet."));return;
  }
  if(page==="Home")drawHome();
  if(page==="Inbox"){
    if(owner&&"Notification" in window&&window.isSecureContext){
      content.append(title("Pending requests",button(notify?"Turn off alerts":"Turn on alerts",toggleNotifications)),p("Alerts check for new requests while this tab is open. They hide names and messages."));
    }
    content.append(list(state.requests.filter(r=>r.status==="waiting").map(requestRow),"No pending requests."));
  }
  if(page==="People"){
    const contacts=state.devices.filter(d=>canAsk(d)||canReceive(d));
    content.append(title("Contacts",button("Pair a device",()=>go("Devices"))),
      p("A name is a label. Verify the device ID with the person before sharing. Allow questions to receive text from a particular device."),
      list(contacts.map(contactRow),"Pair with someone to ask a question or receive one."));
  }
  if(page==="Activity")content.append(title("Sent",box("buttons",button("Find a question",()=>askPerson(null,true)),button("Outbox",outbox))),list(callerRows(),"No sent requests yet."),title("Received"),list(state.requests.slice().sort((a,b)=>b.created-a.created).map(requestRow),"No incoming requests."));
  if(page==="Shares")content.append(title("Permissions"),list(shareRows(),"No grants yet."),title("Requestable actions"),list(offerRows(),"No published offers."));
  if(page==="Actions"){
    content.append(title("On this device",button("Connect an action",addPrivate)),p("Fixed commands can still perform sensitive work. Review the adapter before sharing."),
      list(state.tools.map(t=>row(t.name,t.summary,button("Share",()=>shareDialog(t.name)))),"No fixed actions yet. Connect a trusted program to get started."),
      title("Other devices"),list(state.devices.filter(d=>d.outbound||d.status==="allowed").map(d=>row(d.name,d.endpointId,button("Browse",()=>discover(d)))),"Pair a provider to see its actions."),
      title("Inventory"),p(state.cloud?"Includes authorized Cloud connections. Credentials stay with their source.":"Core only. Start with --cloud to include hosted connections."),
      button("Load inventory",async()=>{
        const result=await api("inventory");
        show("Inventory",p("Core · "+result["loop-core"].status+"   Cloud · "+result["loop-cloud"].status),list(result.inventory.map(x=>row(x.label,x.source+" · "+x.type,x.source==="loop-cloud"&&x.details.id&&button("Browse",()=>cloudTools(x.details.id)))),"No results."));
      }));
  }
  if(page==="Devices"){
    content.append(box("card",title("This device"),p(text(state.name)),pre(state.owner),box("buttons",primary("Create invitation",()=>confirmChange("Create invitation","One use, expires in an hour. Pairing grants no actions.",async()=>{
      const r=await api("invite");show("Private invitation",p("Send this ticket only to the intended contact. Verify the full endpoint before sharing."),pre(r.ticket));
    })),button("Join a device",()=>{
      const t=el("textarea");show("Pair a contact",field("Private invitation",t),p("Verify who sent it before connecting."),primary("Join",async()=>{const reply=await api("join",{invitation:t.value});await refresh();show("Verify provider",pre(reply));}));
    }))),title("Paired devices"),list(state.devices.map(d=>row(d.name,d.endpointId,badge(d.status))),"No paired devices."));
  }
}
async function refresh(){
  const known=notify?new Set(state.requests.map(r=>r.ticket)):null;
  state=await api("snapshot");
  if(known&&state.mode==="owner"&&state.requests.some(r=>r.status==="waiting"&&!known.has(r.ticket))){
    try{
      const alert=new Notification("Loop · New request",{body:"Open your Inbox to review.",tag:"loop-inbox"});
      alert.onclick=()=>{window.focus();execute(()=>go("Inbox"))};
    }catch{notify=false;$("#message").textContent="Browser alerts are unavailable. Check the Inbox here."}
  }
  if(state.mode!=="owner")page=({review:"Inbox",companion:"Request an action",display:"Overview",questions:"Ask a question"})[state.mode];
  await draw();
}
async function go(next){page=next;await refresh();window.scrollTo(0,0);}
$("#refresh").onclick=()=>execute(refresh);
execute(refresh);
setInterval(()=>{if(!dialog.open&&state&&(notify||(!document.hidden&&(state.mode!=="owner"||page==="Inbox"||page==="Home"))))execute(refresh)},15000);
