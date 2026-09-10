const alertList = document.getElementById("alert-list");
const liveIndicator = document.getElementById("live-indicator");
const filterRow = document.getElementById("filter-row");
const legendEl = document.getElementById("severity-legend");

let alertCount = 0;
let activeFilter = "all";

const DETECTOR_LABELS = {
  port_scan: "Port Scan",
  syn_flood: "SYN Flood",
  arp_spoof: "ARP Spoofing",
};

const root = getComputedStyle(document.documentElement);
const COLORS = {
  critical: root.getPropertyValue("--critical").trim(),
  high: root.getPropertyValue("--high").trim(),
  medium: root.getPropertyValue("--medium").trim(),
  low: root.getPropertyValue("--low").trim(),
  accent: root.getPropertyValue("--accent").trim(),
  border: root.getPropertyValue("--border").trim(),
  textDim: root.getPropertyValue("--text-dim").trim(),
  textFaint: root.getPropertyValue("--text-faint").trim(),
};
const MONO_FONT = "'IBM Plex Mono', monospace";
const SANS_FONT = "'IBM Plex Sans', sans-serif";

const chartLibLoaded = typeof Chart !== "undefined";
if (chartLibLoaded) {
  Chart.defaults.font.family = SANS_FONT;
  Chart.defaults.color = COLORS.textDim;
} else {
  console.warn("Chart.js did not load (CDN blocked or offline) — charts will be hidden, but the alert feed and packet counter still work normally.");
}

// ---------- Severity donut ----------

let severityChart = null;
try {
  severityChart = new Chart(document.getElementById("severity-chart"), {
  type: "doughnut",
  data: {
    labels: ["Critical", "High", "Medium", "Low"],
    datasets: [
      {
        data: [0, 0, 0, 0],
        backgroundColor: [COLORS.critical, COLORS.high, COLORS.medium, COLORS.low],
        borderColor: root.getPropertyValue("--surface").trim(),
        borderWidth: 2,
      },
    ],
  },
  options: {
    cutout: "68%",
    plugins: { legend: { display: false }, tooltip: { enabled: false } },
    animation: { duration: 300 },
    responsive: true,
    maintainAspectRatio: false,
  },
  });
} catch (err) {
  console.warn("Severity chart failed to initialize (Chart.js may not have loaded):", err);
}

function renderLegend(counts) {
  const entries = [
    ["Critical", COLORS.critical, counts.critical || 0],
    ["High", COLORS.high, counts.high || 0],
    ["Medium", COLORS.medium, counts.medium || 0],
    ["Low", COLORS.low, counts.low || 0],
  ];
  legendEl.innerHTML = entries
    .map(
      ([label, color, value]) => `
      <li>
        <span class="legend-swatch" style="background:${color}"></span>
        ${label} · ${value}
      </li>`
    )
    .join("");
}

// ---------- Timeline (rolling 60s, 5s buckets) ----------

const BUCKET_SECONDS = 5;
const WINDOW_SECONDS = 60;
const NUM_BUCKETS = WINDOW_SECONDS / BUCKET_SECONDS;
let buckets = new Array(NUM_BUCKETS).fill(0);

function bucketLabels() {
  const now = Math.floor(Date.now() / 1000);
  const labels = [];
  for (let i = NUM_BUCKETS - 1; i >= 0; i--) {
    const t = now - i * BUCKET_SECONDS;
    labels.push(new Date(t * 1000).toLocaleTimeString([], { minute: "2-digit", second: "2-digit" }));
  }
  return labels;
}

let timelineChart = null;
try {
  timelineChart = new Chart(document.getElementById("timeline-chart"), {
  type: "line",
  data: {
    labels: bucketLabels(),
    datasets: [
      {
        data: [...buckets],
        borderColor: COLORS.accent,
        backgroundColor: "rgba(79, 169, 140, 0.12)",
        fill: true,
        tension: 0.35,
        pointRadius: 0,
        borderWidth: 1.5,
      },
    ],
  },
  options: {
    animation: { duration: 250 },
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { display: false }, tooltip: { enabled: false } },
    scales: {
      x: {
        grid: { display: false },
        ticks: { font: { family: MONO_FONT, size: 9 }, maxTicksLimit: 6, color: COLORS.textFaint },
      },
      y: {
        beginAtZero: true,
        grid: { color: COLORS.border },
        ticks: { font: { family: MONO_FONT, size: 9 }, precision: 0, color: COLORS.textFaint },
      },
    },
  },
  });
} catch (err) {
  console.warn("Timeline chart failed to initialize (Chart.js may not have loaded):", err);
}

function pushToTimeline() {
  buckets[buckets.length - 1] += 1;
  if (!timelineChart) return;
  timelineChart.data.datasets[0].data = [...buckets];
  timelineChart.update("none");
}

function rollTimelineBuckets() {
  buckets.push(0);
  buckets.shift();
  if (!timelineChart) return;
  timelineChart.data.labels = bucketLabels();
  timelineChart.data.datasets[0].data = [...buckets];
  timelineChart.update("none");
}
setInterval(rollTimelineBuckets, BUCKET_SECONDS * 1000);


// ---------- Alert log ----------

function formatTime(ts) {
  const d = new Date(ts * 1000);
  return d.toLocaleTimeString([], { hour12: false });
}

function applyFilter() {
  const rows = alertList.querySelectorAll(".log-row");
  rows.forEach((row) => {
    const matches = activeFilter === "all" || row.dataset.severity === activeFilter;
    row.classList.toggle("is-hidden", !matches);
  });
}

function renderAlert(alert) {
  if (alertCount === 0) {
    alertList.innerHTML = "";
  }
  alertCount += 1;

  const row = document.createElement("div");
  row.className = `log-row sev-${alert.severity}`;
  row.dataset.severity = alert.severity;
  row.innerHTML = `
    <span class="col-time">${formatTime(alert.timestamp)}</span>
    <span class="col-severity">${alert.severity}</span>
    <span class="col-detector">${DETECTOR_LABELS[alert.category] || alert.category}</span>
    <span class="col-message">${alert.message}</span>
  `;
  if (activeFilter !== "all" && alert.severity !== activeFilter) {
    row.classList.add("is-hidden");
  }
  alertList.prepend(row);

  while (alertList.children.length > 150) {
    alertList.removeChild(alertList.lastChild);
  }
}

function loadInitialAlerts() {
  fetch("/api/alerts")
    .then((r) => r.json())
    .then((alerts) => {
      alerts.slice().reverse().forEach(renderAlert);
    });
}

function pollStats() {
  fetch("/api/stats")
    .then((r) => r.json())
    .then((stats) => {
      document.getElementById("stat-packets").textContent =
        stats.packets_processed.toLocaleString();
      document.getElementById("stat-total").textContent = stats.total_alerts;
      const bySev = stats.by_severity || {};
      document.getElementById("stat-critical").textContent = bySev.critical || 0;
      document.getElementById("stat-high").textContent = bySev.high || 0;
      document.getElementById("stat-medium").textContent = bySev.medium || 0;
      document.getElementById("stat-low").textContent = bySev.low || 0;

      if (severityChart) {
        severityChart.data.datasets[0].data = [
          bySev.critical || 0,
          bySev.high || 0,
          bySev.medium || 0,
          bySev.low || 0,
        ];
        severityChart.update("none");
      }
      renderLegend(bySev);
    });
}

function connectStream() {
  const source = new EventSource("/api/stream");
  source.onmessage = (evt) => {
    const alert = JSON.parse(evt.data);
    renderAlert(alert);
    pushToTimeline();
    pollStats();
  };
  source.onerror = () => {
    liveIndicator.style.background = "var(--critical)";
    liveIndicator.style.animation = "none";
  };
}

filterRow.addEventListener("click", (evt) => {
  const btn = evt.target.closest(".filter-btn");
  if (!btn) return;
  filterRow.querySelectorAll(".filter-btn").forEach((b) => b.classList.remove("is-active"));
  btn.classList.add("is-active");
  activeFilter = btn.dataset.filter;
  applyFilter();
});

loadInitialAlerts();
pollStats();
connectStream();
setInterval(pollStats, 4000);
