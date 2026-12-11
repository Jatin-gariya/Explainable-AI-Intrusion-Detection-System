const requiredColumns = ["duration","packet_count","byte_count","syn_count","ack_count","fin_count","rst_count","unique_ports","flow_rate","byte_rate"];
let allAlerts = [];

function updateClock(){
  document.getElementById("clock").textContent = new Intl.DateTimeFormat("en-GB",{hour:"2-digit",minute:"2-digit",second:"2-digit",weekday:"short",day:"2-digit",month:"short"}).format(new Date());
}
setInterval(updateClock,1000); updateClock();

document.querySelectorAll(".nav-item").forEach(button=>button.addEventListener("click",()=>showView(button.dataset.view,button)));
document.querySelectorAll("[data-view]").forEach(element=>{if(!element.classList.contains("nav-item")){element.addEventListener("click",()=>showView(element.dataset.view));}});

function showView(viewName,source){
  document.querySelectorAll(".view").forEach(v=>v.classList.remove("active"));
  document.getElementById(viewName+"View").classList.add("active");
  document.querySelectorAll(".nav-item").forEach(n=>n.classList.remove("active"));
  const nav=document.querySelector(`.nav-item[data-view="${viewName}"]`); if(nav) nav.classList.add("active");
  const titles={overview:"Threat Overview",analyze:"Traffic Analysis",alerts:"Detection Alerts",model:"Model Monitor"};
  document.getElementById("pageTitle").textContent=titles[viewName];
}

document.getElementById("themeButton").addEventListener("click",()=>document.body.classList.toggle("dark"));

async function refreshStatus(){
  try{
    const health=await fetch("/health").then(r=>r.json());
    document.getElementById("systemStatus").textContent=health.model_loaded?"Operational":"Model missing";
    document.getElementById("modelStatus").textContent=health.model_loaded?"Loaded":"Missing";
  }catch{document.getElementById("systemStatus").textContent="API offline";}
}

async function refreshAlerts(){
  try{
    const data=await fetch("/alerts?limit=100").then(r=>r.json());
    allAlerts=data.alerts||[];
    document.getElementById("activeAlerts").textContent=allAlerts.length;
    document.getElementById("alertNavCount").textContent=allAlerts.length;
    renderAlerts(); renderChart(); renderSeverity();
  }catch(error){console.error(error);}
}

function formatTime(value){return new Intl.DateTimeFormat("en-GB",{hour:"2-digit",minute:"2-digit",second:"2-digit",day:"2-digit",month:"short"}).format(new Date(value));}

function alertRow(alert){
  const attackClass=alert.attack?"attack":"benign";
  const severityBackground = alert.severity === "critical" ? "#fff0f1" : alert.severity === "high" ? "#fff3e6" : "#edf2ff";
  const severityColor = alert.severity === "critical" ? "#c94450" : alert.severity === "high" ? "#c77a22" : "#5578ff";
  return `<tr><td>${formatTime(alert.timestamp)}</td><td><span class="status-pill ${attackClass}">${alert.attack ? "Attack" : "Benign"}</span></td><td>${Math.round(alert.confidence * 100)}%</td><td><span class="severity" style="background:${severityBackground};color:${severityColor}">${alert.severity}</span></td></tr>`;
}

function renderAlerts(){
  document.getElementById("recentAlerts").innerHTML=allAlerts.length?allAlerts.slice(0,5).map(alertRow).join(""):`<tr><td colspan="4" class="empty-row">No alerts in this session</td></tr>`;
  document.getElementById("allAlerts").innerHTML=allAlerts.length?allAlerts.map(alertRow).join(""):`<tr><td colspan="4" class="empty-row">No alerts detected</td></tr>`;
}

function renderChart(){
  const chart=document.getElementById("trafficChart");
  if(!allAlerts.length){chart.innerHTML=`<div class="empty-state">Run traffic analysis to populate this chart</div>`;return;}
  const values=allAlerts.slice(0,30).reverse().map(a=>a.confidence*100);
  chart.innerHTML=values.map(v=>`<div class="chart-bar" style="height:${Math.max(8,v)}%" title="${Math.round(v)}% confidence"></div>`).join("");
}

function renderSeverity(){
  const counts={critical:0,high:0,medium:0,low:0}; allAlerts.forEach(a=>{if(counts[a.severity]!==undefined)counts[a.severity]++;});
  const total=allAlerts.length;
  document.getElementById("severityTotal").textContent=total;
  document.getElementById("criticalCount").textContent=counts.critical;
  document.getElementById("highCount").textContent=counts.high;
  document.getElementById("mediumCount").textContent=counts.medium;
  document.getElementById("lowCount").textContent=counts.low;
  const crit=counts.critical/Math.max(total,1)*100,high=counts.high/Math.max(total,1)*100,medium=counts.medium/Math.max(total,1)*100;
  const donut=document.getElementById("severityDonut");
  donut.style.background=`conic-gradient(#ef5a67 0 ${crit}%,#ff9f43 ${crit}% ${crit+high}%,#f3c969 ${crit+high}% ${crit+high+medium}%,#55c78a ${crit+high+medium}% 100%)`;
}

async function refreshMetrics(){
  try{
    const data=await fetch("/metrics").then(r=>r.json());
    const m=data.evaluation||{};
    const percent=v=>v==null?"—":`${(v*100).toFixed(1)}%`;
    document.getElementById("accuracy").textContent=percent(m.accuracy);
    document.getElementById("f1").textContent=percent(m.f1);
    document.getElementById("metricRows").innerHTML=[["Accuracy",m.accuracy],["Precision",m.precision],["Recall",m.recall],["F1 Score",m.f1],["ROC-AUC",m.roc_auc]].map(([n,v])=>`<div class="metric-row"><span>${n}</span><b>${percent(v)}</b></div>`).join("");
  }catch(error){console.error(error);}
}

document.getElementById("threshold").addEventListener("input",e=>document.getElementById("thresholdValue").textContent=e.target.value+"%");
document.getElementById("refreshAlerts").addEventListener("click",refreshAlerts);

document.getElementById("flowForm").addEventListener("submit",async event=>{
  event.preventDefault();
  const form=new FormData(event.target); const payload={}; for(const key of requiredColumns)payload[key]=Number(form.get(key));
  const threshold=Number(document.getElementById("threshold").value)/100;
  try{
    const result=await fetch(`/predict?threshold=${threshold}`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)}).then(r=>r.json());
    if(result.error){alert(result.error);return;} showResult(result);
    await refreshAlerts();
  }catch(error){alert("Unable to contact the detection API.");}
});

function showResult(result){
  document.getElementById("resultPlaceholder").classList.add("hidden");
  const panel=document.getElementById("analysisResult"); panel.classList.remove("hidden"); panel.classList.toggle("attack",result.attack);
  document.getElementById("resultTitle").textContent=result.attack?"Intrusion Detected":"Benign Flow";
  document.getElementById("resultIcon").textContent=result.attack?"!":"✓";
  document.getElementById("resultSeverity").textContent=result.severity;
  document.getElementById("resultTime").textContent=formatTime(result.timestamp);
  const confidence=Math.round(result.confidence*100); document.getElementById("confidenceValue").textContent=confidence+"%";
  document.getElementById("confidenceRing").style.background=`conic-gradient(${result.attack?"#ef5a67":"#4f79ff"} 0 ${confidence}%,#edf1f7 ${confidence}% 100%)`;
}

function parseCSV(text){
  const rows=[]; let row=[]; let value=""; let quoted=false;
  for(let i=0;i<text.length;i++){
    const char=text[i];
    if(char==='"'){if(quoted&&text[i+1]==='"'){value+='"';i++;}else{quoted=!quoted;}}
    else if(char===','&&!quoted){row.push(value.trim().replace(/^\uFEFF/,""));value="";}
    else if((char==='\n'||char==='\r')&&!quoted){if(char==='\r'&&text[i+1]==='\n')i++;row.push(value.trim());if(row.some(v=>v!==""))rows.push(row);row=[];value="";}
    else{value+=char;}
  }
  if(value||row.length){row.push(value.trim());rows.push(row);}
  if(!rows.length)return [];
  const headers=rows.shift().map(h=>h.trim());
  return rows.map(values=>{const record={};headers.forEach((header,i)=>{const raw=String(values[i]??"").replace(/,/g,"");const parsed=Number(raw);record[header]=Number.isFinite(parsed)?parsed:raw;});return record;});
}

function getCICValue(record,key,defaultValue=0){
  const found=Object.keys(record).find(k=>k.trim().toLowerCase()===key.toLowerCase());
  const value=found===undefined?defaultValue:record[found];
  return Number.isFinite(value)?value:defaultValue;
}

function adaptCICRecord(record){
  const packetCount=getCICValue(record,"Total Fwd Packets")+getCICValue(record,"Total Backward Packets");
  const byteCount=getCICValue(record,"Total Length of Fwd Packets")+getCICValue(record,"Total Length of Bwd Packets");
  const destinationPort=getCICValue(record,"Destination Port");
  return {
    duration:getCICValue(record,"Flow Duration")/1000000,
    packet_count:packetCount,
    byte_count:byteCount,
    syn_count:getCICValue(record,"SYN Flag Count"),
    ack_count:getCICValue(record,"ACK Flag Count"),
    fin_count:getCICValue(record,"FIN Flag Count"),
    rst_count:getCICValue(record,"RST Flag Count"),
    unique_ports:destinationPort>0?1:0,
    flow_rate:getCICValue(record,"Flow Packets/s"),
    byte_rate:getCICValue(record,"Flow Bytes/s")
  };
}

const csvFile=document.getElementById("csvFile");
csvFile.addEventListener("change",()=>{const file=csvFile.files[0];document.getElementById("csvName").textContent=file?.name||"No file selected";document.getElementById("replayButton").disabled=!file;});

document.getElementById("replayButton").addEventListener("click",async()=>{
  const file=csvFile.files[0]; if(!file)return;
  const rows=parseCSV(await file.text());
  const hasCICColumns=rows.length>0&&Object.keys(rows[0]).some(k=>k.trim().toLowerCase()==="flow duration");
  const records=(hasCICColumns?rows.map(adaptCICRecord):rows).filter(r=>requiredColumns.every(k=>r[k]!==undefined&&Number.isFinite(r[k]))).slice(0,250);
  if(!records.length){alert("The CSV is not a supported project flow CSV or CIC-IDS2017 MachineLearningCVE CSV.");return;}
  const progress=document.getElementById("replayProgress");progress.classList.remove("hidden");
  const threshold=Number(document.getElementById("threshold").value)/100;
  for(let i=0;i<records.length;i++){
    await fetch(`/predict?threshold=${threshold}`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(records[i])}).then(r=>r.json());
    const pct=Math.round((i+1)/records.length*100);document.getElementById("replayPercent").textContent=pct+"%";document.getElementById("replayBar").style.width=pct+"%";document.getElementById("replayStatus").textContent=`Analyzing record ${i+1} of ${records.length}`;
  }
  await refreshAlerts();document.getElementById("replayStatus").textContent="Replay complete";
});

refreshStatus();refreshAlerts();refreshMetrics();
setInterval(refreshAlerts,5000);
