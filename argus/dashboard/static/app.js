/* Argus dashboard client. Keep untrusted packet-derived values out of HTML parsing. */
const alertList = document.getElementById("alert-list");
const liveIndicator = document.getElementById("live-indicator");
const filterRow = document.getElementById("filter-row");
const legendEl = document.getElementById("severity-legend");
const DETECTOR_LABELS = { port_scan: "Port Scan", host_scan: "Host Sweep", syn_flood: "SYN Flood", arp_spoof: "ARP Spoofing" };
const SEVERITIES = ["critical", "high", "medium", "low"];
let activeFilter = "all";
let loadedAlertIds = new Set();

const root = getComputedStyle(document.documentElement);
const COLORS = Object.fromEntries(["critical","high","medium","low","accent","border","text-dim","text-faint","surface"]
  .map((key) => [key.replace(/-([a-z])/g, (_, c) => c.toUpperCase()), root.getPropertyValue(`--${key}`).trim()]));
const MONO_FONT = "'IBM Plex Mono', monospace";
const SANS_FONT = "'IBM Plex Sans', sans-serif";
const chartLibLoaded = typeof Chart !== "undefined";
if (chartLibLoaded) { Chart.defaults.font.family = SANS_FONT; Chart.defaults.color = COLORS.textDim; }
else console.warn("Chart.js unavailable; alert feed remains active.");

let severityChart = null;
let timelineChart = null;
try {
  if (chartLibLoaded) {
    severityChart = new Chart(document.getElementById("severity-chart"), {
      type: "doughnut",
      data: { labels: ["Critical","High","Medium","Low"], datasets: [{ data:[0,0,0,0],
        backgroundColor: SEVERITIES.map((s) => COLORS[s]), borderColor: COLORS.surface, borderWidth:2 }] },
      options: { cutout:"68%", plugins:{legend:{display:false},tooltip:{enabled:false}}, animation:{duration:250}, responsive:true, maintainAspectRatio:false }
    });
    timelineChart = new Chart(document.getElementById("timeline-chart"), {
      type:"line", data:{labels:[],datasets:[{data:[],borderColor:COLORS.accent,backgroundColor:"rgba(79,169,140,.12)",fill:true,tension:.35,pointRadius:0,borderWidth:1.5}]},
      options:{animation:false,responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false},tooltip:{enabled:false}},
        scales:{x:{grid:{display:false},ticks:{font:{family:MONO_FONT,size:9},maxTicksLimit:6,color:COLORS.textFaint}},
          y:{beginAtZero:true,grid:{color:COLORS.border},ticks:{font:{family:MONO_FONT,size:9},precision:0,color:COLORS.textFaint}}}}
    });
  }
} catch (error) { console.warn("Chart initialization failed:", error); severityChart = null; timelineChart = null; }

const BUCKET_SECONDS=5, WINDOW_SECONDS=60, NUM_BUCKETS=WINDOW_SECONDS/BUCKET_SECONDS;
let buckets=new Array(NUM_BUCKETS).fill(0);
function bucketLabels() {
  const now=Math.floor(Date.now()/1000);
  return Array.from({length:NUM_BUCKETS},(_,i)=>new Date((now-(NUM_BUCKETS-1-i)*BUCKET_SECONDS)*1000)
    .toLocaleTimeString([],{minute:"2-digit",second:"2-digit"}));
}
function refreshTimeline() {
  if (!timelineChart) return;
  timelineChart.data.labels=bucketLabels();
  timelineChart.data.datasets[0].data=[...buckets];
  timelineChart.update("none");
}
function pushToTimeline(){buckets[buckets.length-1]+=1;refreshTimeline();}
function rollTimelineBuckets(){buckets.push(0);buckets.shift();refreshTimeline();}
window.setInterval(rollTimelineBuckets,BUCKET_SECONDS*1000);

function formatTime(timestamp) {
  const date=new Date(Number(timestamp)*1000);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleTimeString([],{hour12:false});
}
function applyFilter(){
  alertList.querySelectorAll(".log-row").forEach((row)=>{
    row.classList.toggle("is-hidden",activeFilter!=="all"&&row.dataset.severity!==activeFilter);
  });
}
function makeCell(className,value){
  const cell=document.createElement("span"); cell.className=className; cell.textContent=String(value ?? ""); return cell;
}
function renderAlert(alert){
  if (!alert || !Number.isFinite(Number(alert.id)) || loadedAlertIds.has(alert.id)) return;
  const alertId=String(alert.id); loadedAlertIds.add(alertId);
  const empty=alertList.querySelector(".empty-state"); if(empty) empty.remove();
  const row=document.createElement("div");
  const severity=SEVERITIES.includes(alert.severity)?alert.severity:"low";
  row.className=`log-row sev-${severity}`; row.dataset.severity=severity; row.dataset.alertId=alertId;
  row.append(
    makeCell("col-time",formatTime(alert.timestamp)),
    makeCell("col-severity",severity),
    makeCell("col-detector",DETECTOR_LABELS[alert.category] || alert.category || "Unknown"),
    makeCell("col-message",alert.message || "")
  );
  if(activeFilter!=="all"&&severity!==activeFilter) row.classList.add("is-hidden");
  alertList.prepend(row);
  while(alertList.children.length>150) {
    const removed=alertList.lastElementChild;
    if(removed?.dataset?.alertId) loadedAlertIds.delete(removed.dataset.alertId);
    alertList.removeChild(removed);
  }
}
async function fetchJson(url){
  const response=await fetch(url,{headers:{Accept:"application/json"}});
  if(!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
  return response.json();
}
async function loadInitialAlerts(){
  try {
    const alerts=await fetchJson("/api/alerts");
    alerts.slice().reverse().forEach(renderAlert);
  } catch(error){console.error("Unable to load alert history:",error);}
}
function renderLegend(counts){
  legendEl.replaceChildren();
  SEVERITIES.forEach((severity)=>{
    const item=document.createElement("li"), swatch=document.createElement("span");
    swatch.className="legend-swatch"; swatch.style.background=COLORS[severity];
    item.append(swatch,document.createTextNode(`${severity[0].toUpperCase()+severity.slice(1)} · ${counts[severity]||0}`));
    legendEl.append(item);
  });
}
async function pollStats(){
  try{
    const stats=await fetchJson("/api/stats"), bySev=stats.by_severity||{};
    document.getElementById("stat-packets").textContent=Number(stats.packets_processed||0).toLocaleString();
    document.getElementById("stat-total").textContent=stats.total_alerts||0;
    SEVERITIES.forEach((severity)=>{document.getElementById(`stat-${severity}`).textContent=bySev[severity]||0;});
    if(severityChart){severityChart.data.datasets[0].data=SEVERITIES.map((s)=>bySev[s]||0);severityChart.update("none");}
    renderLegend(bySev);
  }catch(error){console.error("Unable to refresh dashboard statistics:",error);}
}
function setConnectionState(connected){
  liveIndicator.style.background=connected?"var(--accent)":"var(--critical)";
  liveIndicator.style.animation=connected?"":"none";
  liveIndicator.setAttribute("aria-label",connected?"Connected":"Disconnected");
}
function connectStream(){
  const source=new EventSource("/api/stream");
  source.onopen=()=>setConnectionState(true);
  source.onmessage=(event)=>{
    try{const alert=JSON.parse(event.data);renderAlert(alert);pushToTimeline();pollStats();}
    catch(error){console.error("Received an invalid alert event:",error);}
  };
  source.onerror=()=>setConnectionState(false); // EventSource retries automatically.
}
filterRow.addEventListener("click",(event)=>{
  const button=event.target.closest(".filter-btn");if(!button)return;
  filterRow.querySelectorAll(".filter-btn").forEach((item)=>item.classList.remove("is-active"));
  button.classList.add("is-active");activeFilter=button.dataset.filter;applyFilter();
});
loadInitialAlerts();pollStats();connectStream();window.setInterval(pollStats,4000);
