import { useState, useEffect, useRef, useCallback, useMemo } from "react";
import Globe from "react-globe.gl";
import { 
  ClockIcon, 
  Cog6ToothIcon, 
  XMarkIcon, 
  BellIcon, 
  BoltIcon, 
  ChartBarIcon, 
  ChartPieIcon, 
  SignalIcon, 
  ShieldExclamationIcon, 
  StarIcon as StarSolidIcon,
  ShieldCheckIcon,
  CpuChipIcon,
  TicketIcon,
  ArrowPathIcon,
  DocumentArrowDownIcon,
  PresentationChartLineIcon,
  MapIcon,
  ClipboardDocumentListIcon,
  CalendarDaysIcon,
  BellAlertIcon,
  InformationCircleIcon
} from "@heroicons/react/24/outline";
import { StarIcon as StarOutlineIcon } from "@heroicons/react/24/outline";
import { StarIcon as StarFilledIcon } from "@heroicons/react/24/solid";

const RULE_DESCRIPTIONS = {
  5710: "SSH Authentication Failed",
  5712: "SSHD Brute Force – Multiple Failures",
  5715: "SSHD Authentication Success",
  1002: "Unknown Problem Somewhere in the System",
  2932: "Shellshock Attack Attempt",
  31103: "Web Attack – SQL Injection Attempt",
  31106: "Web Attack – XSS Attempt",
  40101: "Firewall – Connection Blocked",
  40112: "Firewall – Port Scan Detected",
  50003: "Rootkit Indicator Found",
  60101: "File Integrity – Critical File Modified",
  60102: "File Integrity – New File in Sensitive Dir",
  80700: "Malware Signature Detected",
  80790: "Ransomware Behavior Detected",
  60122: "Logon Failure - Unknown user or bad password",
};


const SEVERITIES = ["critical", "high", "medium", "low"];

// ─── SEVERITY CONFIG ─────────────────────────────────────────────────────────
const SEV = {
  critical: { color: "#ff2d55", bg: "rgba(255,45,85,0.12)", label: "CRITICAL", icon: "" },
  high:     { color: "#ff6b35", bg: "rgba(255,107,53,0.12)", label: "HIGH",     icon: "" },
  medium:   { color: "#ffd60a", bg: "rgba(255,214,10,0.12)", label: "MEDIUM",   icon: "" },
  low:      { color: "#30d158", bg: "rgba(48,209,88,0.12)",  label: "LOW",      icon: "" },
};

// ─── SIMPLE PDF GENERATOR (HTML→print) ───────────────────────────────────────
function generatePDFReport(alerts, agentsList = []) {
  if (!Array.isArray(agentsList)) agentsList = [];

  const critCount = alerts.filter(a => a.severity === "critical").length;
  const highCount = alerts.filter(a => a.severity === "high").length;
  const medCount  = alerts.filter(a => a.severity === "medium").length;
  const lowCount  = alerts.filter(a => a.severity === "low").length;
  const topAgents = {};
  alerts.forEach(a => { topAgents[a.agent_name] = (topAgents[a.agent_name] || 0) + 1; });
  const sortedAgents = Object.entries(topAgents).sort((a,b)=>b[1]-a[1]).slice(0,5);

  const html = `<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>Wazuh Security Report</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;600&family=IBM+Plex+Sans:wght@300;400;600;700&display=swap');
  *{margin:0;padding:0;box-sizing:border-box}
  body{font-family:'IBM Plex Sans',sans-serif;background:#0a0e1a;color:#e0e6f0;padding:40px}
  .header{border-bottom:2px solid #ff2d55;padding-bottom:24px;margin-bottom:32px}
  .logo{font-size:11px;letter-spacing:4px;color:#ff2d55;text-transform:uppercase;margin-bottom:8px}
  h1{font-size:28px;font-weight:700;color:#fff;margin-bottom:4px}
  .meta{font-size:12px;color:#8892a4;font-family:'IBM Plex Mono',monospace}
  .grid{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:32px}
  .stat{background:#111827;border:1px solid #1e2d45;border-radius:8px;padding:20px;text-align:center}
  .stat .num{font-size:36px;font-weight:700;font-family:'IBM Plex Mono',monospace}
  .stat .lbl{font-size:11px;letter-spacing:2px;color:#8892a4;text-transform:uppercase;margin-top:4px}
  .critical .num{color:#ff2d55} .high .num{color:#ff6b35} .medium .num{color:#ffd60a} .low .num{color:#30d158}
  h2{font-size:14px;letter-spacing:3px;text-transform:uppercase;color:#8892a4;margin-bottom:16px;border-left:3px solid #ff2d55;padding-left:12px}
  table{width:100%;border-collapse:collapse;margin-bottom:32px;font-size:12px}
  th{background:#111827;color:#8892a4;letter-spacing:1px;text-transform:uppercase;padding:10px 14px;text-align:left;font-size:10px}
  td{padding:10px 14px;border-bottom:1px solid #1e2d45;font-family:'IBM Plex Mono',monospace;font-size:11px}
  tr:hover td{background:rgba(255,255,255,0.02)}
  .badge{display:inline-block;padding:2px 8px;border-radius:3px;font-size:10px;font-weight:600;letter-spacing:1px}
  .critical{background:rgba(255,45,85,0.15);color:#ff2d55}
  .high{background:rgba(255,107,53,0.15);color:#ff6b35}
  .medium{background:rgba(255,214,10,0.15);color:#ffd60a}
  .low{background:rgba(48,209,88,0.15);color:#30d158}
  .footer{margin-top:48px;padding-top:16px;border-top:1px solid #1e2d45;font-size:10px;color:#4a5568;text-align:center;letter-spacing:2px}
  .section{background:#0d1320;border:1px solid #1e2d45;border-radius:8px;padding:24px;margin-bottom:24px}
  .summary-text{font-size:13px;line-height:1.8;color:#b0bec5}
  @media print{body{background:#fff;color:#000} .stat{border:1px solid #ccc;background:#f8f8f8} table{font-size:11px} .num{color:inherit!important}}
</style>
</head>
<body>
<div class="header">
  <div class="logo">ThreatScribe | Cognitive SOC</div>
  <h1>Security Incident Report</h1>
  <div class="meta">Generated: ${new Date().toUTCString()} &nbsp;|&nbsp; Period: Last 24 Hours &nbsp;|&nbsp; Classification: CONFIDENTIAL</div>
</div>

<div class="grid">
  <div class="stat critical"><div class="num">${critCount}</div><div class="lbl">Critical</div></div>
  <div class="stat high"><div class="num">${highCount}</div><div class="lbl">High</div></div>
  <div class="stat medium"><div class="num">${medCount}</div><div class="lbl">Medium</div></div>
  <div class="stat low"><div class="num">${lowCount}</div><div class="lbl">Low</div></div>
</div>

<div class="section">
  <h2>Executive Summary</h2>
  <p class="summary-text">
    During the monitored period, the Wazuh SIEM detected a total of <strong>${alerts.length}</strong> security events across
    <strong>${agentsList.filter(a=>a.status==='active').length}</strong> active agents. 
    ${critCount > 0 ? `<strong style="color:#ff2d55">${critCount} critical severity</strong> alerts require immediate attention.` : "No critical alerts were detected."}
    ${highCount > 3 ? `Elevated high-severity activity (${highCount} events) suggests potential targeted attack patterns.` : ""}
    The most affected agent was <strong>${sortedAgents[0]?.[0] || "N/A"}</strong> with ${sortedAgents[0]?.[1] || 0} events.
    MITRE ATT&CK techniques observed span multiple phases including Initial Access, Execution, and Lateral Movement tactics.
  </p>
</div>

<h2>Top Alerts by Severity</h2>
<table>
  <thead><tr><th>Alert ID</th><th>Timestamp</th><th>Severity</th><th>Agent</th><th>Description</th><th>Src IP</th><th>MITRE</th></tr></thead>
  <tbody>
    ${alerts.filter(a=>a.severity==='critical'||a.severity==='high').slice(0,20).map(a=>`
    <tr>
      <td>${a.id}</td>
      <td>${new Date(a.timestamp).toLocaleString()}</td>
      <td><span class="badge ${a.severity}">${a.severity.toUpperCase()}</span></td>
      <td>${a.agent_name}</td>
      <td>${a.description}</td>
      <td>${a.src_ip}</td>
      <td>${a.mitre_tactic}</td>
    </tr>`).join('')}
  </tbody>
</table>

<h2>Top Affected Agents</h2>
<table>
  <thead><tr><th>Agent Name</th><th>Alert Count</th><th>Risk Level</th></tr></thead>
  <tbody>
    ${sortedAgents.map(([name,count])=>`
    <tr>
      <td>${name}</td>
      <td>${count}</td>
      <td><span class="badge ${count>15?'critical':count>8?'high':count>4?'medium':'low'}">${count>15?'CRITICAL':count>8?'HIGH':count>4?'MEDIUM':'LOW'}</span></td>
    </tr>`).join('')}
  </tbody>
</table>

<h2>Full Alert Log</h2>
<table>
  <thead><tr><th>#</th><th>Time</th><th>Sev</th><th>Rule</th><th>Description</th><th>Agent</th><th>Status</th></tr></thead>
  <tbody>
    ${alerts.slice(0,40).map((a,i)=>`
    <tr>
      <td>${i+1}</td>
      <td>${new Date(a.timestamp).toLocaleTimeString()}</td>
      <td><span class="badge ${a.severity}">${a.severity.toUpperCase()}</span></td>
      <td>${a.rule_id}</td>
      <td>${a.description}</td>
      <td>${a.agent_name}</td>
      <td>${a.status}</td>
    </tr>`).join('')}
  </tbody>
</table>

<div class="footer">THREATSCRIBE | COGNITIVE CYBER COMMAND &nbsp;|&nbsp; AUTO-GENERATED SECURITY REPORT &nbsp;|&nbsp; ${new Date().getFullYear()}</div>
</body>
</html>`;

  const blob = new Blob([html], { type: "text/html" });
  const url = URL.createObjectURL(blob);
  const win = window.open(url, "_blank");
  if (win) {
    win.onload = () => {
      setTimeout(() => { win.print(); }, 500);
    };
  }
}

// ─── MINI CHART COMPONENTS ────────────────────────────────────────────────────
function SparkBar({ data, color, height = 40 }) {
  const max = Math.max(...data, 1);
  return (
    <div style={{ display: "flex", alignItems: "flex-end", gap: 2, height }}>
      {data.map((v, i) => (
        <div key={i} style={{
          flex: 1, background: color,
          height: `${(v / max) * 100}%`,
          minHeight: v > 0 ? 2 : 0,
          borderRadius: "2px 2px 0 0",
          opacity: 0.7 + (i / data.length) * 0.3,
          transition: "height 0.3s ease",
        }} />
      ))}
    </div>
  );
}

function DonutChart({ data }) {
  const total = data.reduce((s, d) => s + d.value, 0);
  let offset = 0;
  const r = 42, cx = 50, cy = 50, circumference = 2 * Math.PI * r;
  const slices = data.map(d => {
    const pct = total > 0 ? d.value / total : 0;
    const dash = pct * circumference;
    const gap = circumference - dash;
    const slice = { ...d, offset, dash, gap };
    offset += dash;
    return slice;
  });
  return (
    <svg viewBox="0 0 100 100" width="120" height="120">
      <circle cx={cx} cy={cy} r={r} fill="none" stroke="#1e2d45" strokeWidth="12" />
      {slices.map((s, i) => (
        <circle key={i} cx={cx} cy={cy} r={r} fill="none"
          stroke={s.color} strokeWidth="12"
          strokeDasharray={`${s.dash} ${s.gap}`}
          strokeDashoffset={-s.offset}
          transform={`rotate(-90 ${cx} ${cy})`}
          style={{ transition: "stroke-dasharray 0.5s ease" }}
        />
      ))}
      <text x={cx} y={cy} textAnchor="middle" dominantBaseline="middle"
        fill="#fff" fontSize="14" fontWeight="700" fontFamily="IBM Plex Mono">
        {total}
      </text>
      <text x={cx} y={cy + 14} textAnchor="middle" dominantBaseline="middle"
        fill="#8892a4" fontSize="6" fontFamily="IBM Plex Sans">
        ALERTS
      </text>
    </svg>
  );
}

// ─── IP TO GEO MAPPING ───────────────────────────────────────────────────────
const IP_CACHE = new Map();
const mockCoords = [
  { lat: 40.7128, lng: -74.0060 }, // New York
  { lat: 51.5074, lng: -0.1278 },  // London
  { lat: 35.6895, lng: 139.6917 }, // Tokyo
  { lat: 21.0285, lng: 105.8542 }, // Hanoi
  { lat: -33.8688, lng: 151.2093 }, // Sydney
  { lat: 19.0760, lng: 72.8777 },  // Mumbai
  { lat: 37.7749, lng: -122.4194 }, // SF
  { lat: 55.7558, lng: 37.6173 },   // Moscow
  { lat: 31.2304, lng: 121.4737 },  // Shanghai
  { lat: 39.9042, lng: 116.4074 },  // Beijing
  { lat: 1.3521,  lng: 103.8198 },  // Singapore
  { lat: 48.8566, lng: 2.3522 },    // Paris
];

// Consistent hashing for text-based "IPs" with jitter to prevent stacking
const COUNTRIES = ["Uzbekistan", "Bolivia", "Peru", "Venezuela", "Russia", "China", "Germany", "United States", "India"];
function getStableCoords(text, seed = "0") {
  if (!text) return { ...mockCoords[0], country: COUNTRIES[0] };
  let hash = 0;
  for (let i = 0; i < text.length; i++) {
    hash = ((hash << 5) - hash) + text.charCodeAt(i);
    hash |= 0; 
  }
  
  // Seed hash for jitter
  let seedHash = 0;
  for (let i = 0; i < seed.length; i++) {
    seedHash = ((seedHash << 5) - seedHash) + seed.charCodeAt(i);
    seedHash |= 0;
  }

  const idx = Math.abs(hash) % mockCoords.length;
  const countryIdx = Math.abs(hash) % COUNTRIES.length;
  
  // Apply a small deterministic jitter so pings don't overlap perfectly
  const jitterLat = (Math.abs(seedHash % 100) / 100) * 8 - 4; // +/- 4 degrees
  const jitterLng = (Math.abs((seedHash >> 2) % 100) / 100) * 8 - 4;

  return { 
    lat: mockCoords[idx].lat + jitterLat, 
    lng: mockCoords[idx].lng + jitterLng, 
    country: COUNTRIES[countryIdx] 
  };
}

async function getIpCoords(ip, alertId = "0") {
  if (!ip || ip === "internal" || ip === "external" || ip === "N/A" || ip.startsWith("10.") || ip.startsWith("192.168.")) {
    return getStableCoords(ip || "unknown", alertId);
  }
  if (IP_CACHE.has(ip)) return IP_CACHE.get(ip);
  try {
    const res = await fetch(`https://ipapi.co/${ip}/json/`);
    const data = await res.json();
    if (data.latitude && data.longitude) {
      const coords = { lat: data.latitude, lng: data.longitude, country: data.country_name || "Unknown" };
      IP_CACHE.set(ip, coords);
      return coords;
    }
  } catch (e) { console.error("GeoIP Fetch Error:", e); }
  
  return getStableCoords(ip, alertId);
}

// ─── 3D GLOBE COMPONENT ──────────────────────────────────────────────────────
function GlobalGlobe({ alerts, isBackground = false, activeTab = "", cmdViewMode = "global" }) {
  const globeRef = useRef();
  const [data, setData] = useState([]);
  const [intel, setIntel] = useState([]);
  const [countries, setCountries] = useState({ features: [] });

  // Load country boundaries
  useEffect(() => {
    fetch("https://raw.githubusercontent.com/vasturiano/react-globe.gl/master/example/datasets/ne_110m_admin_0_countries.geojson")
      .then(res => res.json())
      .then(setCountries);
  }, []);

  // Fetch Global Intel (Live Feed) - IBM Style
  useEffect(() => {
    const fetchIntel = () => {
      fetch("/api/intel/live")
        .then(res => res.json())
        .then(resData => {
            const mappedIntel = resData.map(d => ({
                ...d,
                color: d.severity === "high" ? "#ff6b35" : "#0a84ff", // Orange for High, Blue for Med
                size: 0.2
            }));
            setIntel(mappedIntel);
        })
        .catch(err => console.error("Intel fetch failed:", err));
    };
    
    fetchIntel();
    const timer = setInterval(fetchIntel, 4000); // Pulse every 4s
    return () => clearInterval(timer);
  }, []);

  // Map local alerts to coordinates
  useEffect(() => {
    const mapAlerts = async () => {
      const points = await Promise.all(
        alerts.filter(a => a.src_ip).slice(0, 20).map(async a => {
          const coords = await getIpCoords(a.src_ip, a.id);
          return {
            ...coords,
            ip: a.src_ip,
            severity: a.severity,
            size: a.severity === "critical" ? 0.8 : 0.5,
            color: "#ff2d55", // Mission Critical RED
            isLocal: true
          };
        })
      );
      setData(points);
    };
    mapAlerts();
  }, [alerts]);

  // Combined Dataset
  const combinedData = [...data, ...intel];

  // Dynamic View Transitions
  useEffect(() => {
    if (activeTab === "global" && globeRef.current && !isBackground) {
      if (cmdViewMode === "local") {
        globeRef.current.pointOfView({ lat: 20, lng: 77, altitude: 1.2 }, 2500);
      } else {
        globeRef.current.pointOfView({ lat: 20, lng: 40, altitude: 3.8 }, 3000); 
      }
    }
  }, [activeTab, cmdViewMode, isBackground]);

  return (
    <div style={{
      position: isBackground ? "fixed" : "relative",
      inset: 0,
      zIndex: isBackground ? 0 : 1,
      opacity: isBackground ? 0.35 : 1,
      pointerEvents: isBackground ? "none" : "auto",
      width: "100%",
      height: isBackground ? "100vh" : "100%",
      display: "flex",
      justifyContent: "center",
      alignItems: "center",
      background: isBackground ? "radial-gradient(circle at top right, #0a1325, #070c16)" : "transparent"
    }}>
      <Globe
        ref={globeRef}
        globeImageUrl="//unpkg.com/three-globe/example/img/earth-night.jpg"
        bumpImageUrl="//unpkg.com/three-globe/example/img/earth-topology.png"
        backgroundImageUrl="//unpkg.com/three-globe/example/img/night-sky.png"
        
        enableAutoRotate={true}
        autoRotateSpeed={isBackground ? 0.4 : 0.8}
        
        polygonsData={countries.features}
        polygonCapColor={() => "rgba(0, 0, 0, 0)"}
        polygonSideColor={() => "rgba(0, 0, 0, 0)"}
        polygonStrokeColor={() => "rgba(255, 255, 255, 0.08)"}
        
        ringsData={combinedData}
        ringColor={d => d.color}
        ringMaxRadius={d => d.isLocal ? d.size * 5 : d.size * 3}
        ringPropagationSpeed={d => d.isLocal ? 2 : 4}
        ringRepeatPeriod={d => d.isLocal ? 1000 : 800}

        pointsData={combinedData}
        pointColor={d => d.color}

        labelsData={isBackground ? [] : data}
        labelLat={d => d.lat}
        labelLng={d => d.lng}
        labelText={d => d.ip}
        labelSize={1.2}
        labelDotRadius={0.4}
        labelColor={d => d.color}
        labelAltitude={0.02}
        
        atmosphereColor="#ff2d55"
        atmosphereAltitude={0.12}
        
        backgroundColor="rgba(0,0,0,0)"
        animateIn={true}
      />
    </div>
  );
}

// ─── MAIN APP ─────────────────────────────────────────────────────────────────
const API_BASE = window.location.hostname === "localhost" ? "http://localhost:5000" : `http://${window.location.hostname}:5000`;

export default function WazuhSOC() {
  const [alerts, setAlerts] = useState([]);
  const [agentsList, setAgentsList] = useState([]);
  const [activeTab, setActiveTab] = useState("dashboard");
  const [cmdViewMode, setCmdViewMode] = useState("global"); // global, local
  const [tickets, setTickets] = useState([]);
  const [activeTicket, setActiveTicket] = useState(null);
  const [ticketFilter, setTicketFilter] = useState("unresolved"); // unresolved, resolved, all
  const [showManualTicket, setShowManualTicket] = useState(false);
  const [ticketTitle, setTicketTitle] = useState('');
  const [ticketDescription, setTicketDescription] = useState('');
  const [ticketSeverity, setTicketSeverity] = useState('medium');
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [filterSev, setFilterSev] = useState("all");
  const [filterStatus, setFilterStatus] = useState("all");
  const [search, setSearch] = useState("");
  const [liveMode, setLiveMode] = useState(true);
  const [newAlertFlash, setNewAlertFlash] = useState(false);
  const [notifications, setNotifications] = useState([]);
  const [wazuhConfig, setWazuhConfig] = useState({ host: "https://10.70.65.155:55000", user: "admin", connected: true });
  const [showConfig, setShowConfig] = useState(false);
  const [bookmarks, setBookmarks] = useState(() => {
    const saved = localStorage.getItem("wazuh_bookmarks");
    return saved ? JSON.parse(saved) : [];
  });
  
  // Time Filtering State
  const [timeRange, setTimeRange] = useState("all");
  const [customRange, setCustomRange] = useState({ start: "", end: "" });
  const [isIslandExpanded, setIsIslandExpanded] = useState(false);

  // VirusTotal Intel States
  const [vtSearch, setVtSearch] = useState("");
  const [vtResult, setVtResult] = useState(null);
  const [vtLoading, setVtLoading] = useState(false);

  const handleVTSearch = async () => {
    if (!vtSearch) return;
    setVtLoading(true);
    setVtResult(null);
    try {
      const res = await fetch(`${API_BASE}/api/intel/vt/check?hash=${vtSearch}`);
      const data = await res.json();
      setVtResult(data);
    } catch (e) {
      setVtResult({ error: "Failed to connect to Intelligence Engine" });
    } finally {
      setVtLoading(false);
    }
  };

  useEffect(() => {
    localStorage.setItem("wazuh_bookmarks", JSON.stringify(bookmarks));
  }, [bookmarks]);

  const toggleBookmark = (id) => {
    setBookmarks(prev => prev.includes(id) ? prev.filter(b => b !== id) : [...prev, id]);
  };

  const [showDebug, setShowDebug] = useState(false);
  const [debugData, setDebugData] = useState(null);
  const [backendHealth, setBackendHealth] = useState(false);

  const fetchDebug = () => {
    fetch(`${API_BASE}/api/debug`)
      .then(r => r.json())
      .then(setDebugData)
      .catch(() => setDebugData({ status: "error" }));
    setShowDebug(true);
  };

  const checkHealth = useCallback(() => {
    fetch(`${API_BASE}/api/debug`)
      .then(r => r.json())
      .then(data => {
        setBackendHealth(data.status === "online");
        setDebugData(data); // Store for detail viewing
      })
      .catch(() => {
        setBackendHealth(false);
        setDebugData(null);
      });
  }, []);

  const sendTestAlert = () => {
    const mock = {
      rule: { id: "60122", level: 12, description: "DIAGNOSTIC TEST: Login Failure from TEST-AGENT" },
      agent: { id: "001", name: "DIAGNOSTIC-AGENT", ip: "10.0.0.99" },
      timestamp: new Date().toISOString()
    };
    fetch(`${API_BASE}/api/webhook`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(mock)
    }).then(() => refreshData());
  };

  useEffect(() => {
    checkHealth();
    const h = setInterval(checkHealth, 5000);
    return () => clearInterval(h);
  }, [checkHealth]);

  // ML Anomaly state
  const [mlAnomalies, setMlAnomalies] = useState([]);
  const [mlStats, setMlStats] = useState({ total_anomalies: 0, critical_strikes: 0, unique_ips: 0, rule_level_breakdown: {} });
  const [mlLoading, setMlLoading] = useState(false);
  const [mlModelLoaded, setMlModelLoaded] = useState(false);
  const alertIdRef = useRef(1);

  // Fetch Real Data from Backend
  const [connError, setConnError] = useState(null);

  const refreshData = useCallback(() => {
    setIsRefreshing(true);
    
    // Fetch Alerts
    fetch(`${API_BASE}/alerts`)
      .then(res => {
        if (!res.ok) throw new Error("Wazuh Session Expired");
        return res.json();
      })
      .then(data => {
        if (Array.isArray(data)) {
          if (alerts.length > 0 && data.length > 0 && data[0].id !== alerts[0].id) {
            setNewAlertFlash(true);
            setTimeout(() => setNewAlertFlash(false), 2000);
          }
          setAlerts(data);
          setConnError(null);
        }
      })
      .catch(err => setConnError(err.message))
      .finally(() => {
        setTimeout(() => setIsRefreshing(false), 800);
      });

    // Fetch Agents
    fetch(`${API_BASE}/agents`)
      .then(res => {
        if (!res.ok) throw new Error("Wazuh Session Expired");
        return res.json();
      })
      .then(data => {
        if (Array.isArray(data)) {
           setAgentsList(data);
        }
      })
      .catch(err => console.error("Agents fetch error:", err));
  }, [alerts, API_BASE]);

  useEffect(() => {
    refreshData();
    if (liveMode) {
      const interval = setInterval(refreshData, 10000); // Polling every 10s
      return () => clearInterval(interval);
    }
  }, [liveMode, refreshData]);

  // Fetch ML data when the ML tab is active
  const fetchMlData = useCallback(() => {
    setMlLoading(true);
    Promise.all([
      fetch(`${API_BASE}/ml/anomalies`).then(r => r.json()).catch(() => ({ anomalies: [], total: 0 })),
      fetch(`${API_BASE}/ml/stats`).then(r => r.json()).catch(() => ({ total_anomalies: 0, critical_strikes: 0, unique_ips: 0, rule_level_breakdown: {} })),
      fetch(`${API_BASE}/ml/health`).then(r => r.json()).catch(() => ({ model_loaded: false })),
    ]).then(([anomData, statsData, healthData]) => {
      setMlAnomalies(anomData.anomalies || []);
      setMlStats(statsData);
      setMlModelLoaded(healthData.model_loaded || false);
      setMlLoading(false);
    });
  }, []);

  const fetchTickets = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/tickets`);
      const data = await res.json();
      setTickets(data);
    } catch (e) { console.error("Ticket Fetch Error:", e); }
  }, []);

  useEffect(() => {
    if (activeTab === "ml") fetchMlData();
    if (activeTab === "tickets") fetchTickets();
  }, [activeTab, fetchMlData, fetchTickets]);

  const filteredAlerts = alerts.filter(a => {
    if (filterSev !== "all" && a.severity !== filterSev) return false;
    if (filterStatus !== "all" && a.status !== filterStatus) return false;
    if (search && !a.description.toLowerCase().includes(search.toLowerCase()) &&
        !a.agent_name.toLowerCase().includes(search.toLowerCase()) &&
        !a.src_ip.includes(search) && !a.id.includes(search)) return false;

    // Time Filtering Logic
    if (timeRange !== "all") {
      const alertTime = new Date(a.timestamp).getTime();
      const now = Date.now();
      
      if (timeRange === "15m") return now - alertTime <= 15 * 60000;
      if (timeRange === "1h") return now - alertTime <= 3600000;
      if (timeRange === "4h") return now - alertTime <= 14400000;
      if (timeRange === "24h") return now - alertTime <= 86400000;
      if (timeRange === "custom") {
        const start = customRange.start ? new Date(customRange.start).getTime() : null;
        const end = customRange.end ? new Date(customRange.end).getTime() : null;
        
        if (!start && !end) return true; // Default to all if no dates picked
        if (start && !end) return alertTime >= start;
        if (!start && end) return alertTime <= end;
        return alertTime >= start && alertTime <= end;
      }
      return false; // Fallback
    }
    return true;
  });

  const latestAlertTime = alerts.length > 0 ? new Date(alerts[0].timestamp) : null;
  const timeSinceLastAlert = latestAlertTime ? Math.floor((Date.now() - latestAlertTime.getTime()) / 1000) : null;

  const formatAge = (ts) => {
    const s = Math.floor((Date.now() - new Date(ts).getTime()) / 1000);
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.floor(s/60)}m ago`;
    if (s < 86400) return `${Math.floor(s/3600)}h ago`;
    return `${Math.floor(s/86400)}d ago`;
  };

  const counts = SEVERITIES.reduce((acc, s) => ({ ...acc, [s]: (filteredAlerts||[]).filter(Boolean).filter(a => a?.severity === s).length }), {});
  const hourlyData = Array.from({ length: 24 }, (_, i) => {
    const h = new Date(); h.setHours(h.getHours() - (23 - i), 0, 0, 0);
    const next = new Date(h); next.setHours(h.getHours() + 1);
    return (filteredAlerts||[]).filter(Boolean).filter(a => { const t = new Date(a?.timestamp); return t >= h && t < next; }).length;
  });

  const donutData = SEVERITIES.map(s => ({ value: counts[s] || 0, color: SEV[s]?.color || "#4a5568", label: s }));
  const topRules = Object.entries(
    (filteredAlerts||[]).filter(Boolean).reduce((acc, a) => ({ ...acc, [a?.description || "Unknown"]: (acc[a?.description || "Unknown"] || 0) + 1 }), {})
  ).sort((a, b) => b[1] - a[1]).slice(0, 6);
  const createTicket = async (alert, type = "Wazuh Alert") => {
    try {
      const res = await fetch(`${API_BASE}/api/tickets/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ alert, type })
      });
      const data = await res.json();
      if (data.status === "success") {
        setNotifications([{ id: Date.now(), title: "Ticket Generated", msg: `Incident ${data.ticket.id} drafted.`, type: "success" }, ...notifications].slice(0, 5));
        fetchTickets();
      }
    } catch (e) { console.error("Ticket Creation Error:", e); }
  };

  const updateTicket = async (tid, updates) => {
    try {
      await fetch(`${API_BASE}/api/tickets/update`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: tid, updates, user: "Brijesh Upadhyay" })
      });
      fetchTickets();
    } catch (e) { console.error("Update Error:", e); }
  };

  const styles = {
    app: { 
      height: "100vh", 
      background: "transparent", 
      color: "#e0e6f0", 
      fontFamily: "'IBM Plex Sans', sans-serif", 
      display: "flex", 
      overflow: "hidden",
    },
    sidebar: {
      width: 260,
      background: "rgba(13, 19, 32, 0.8)",
      borderRight: "1px solid rgba(26, 37, 64, 0.5)",
      display: "flex",
      flexDirection: "column",
      height: "100vh",
      position: "relative",
      top: 0,
      backdropFilter: "blur(20px)",
      zIndex: 10,
      padding: "32px 16px",
      perspective: "1000px",
    },
    sidebarBrand: {
      display: "flex",
      flexDirection: "column",
      alignItems: "center",
      textAlign: "center",
      marginBottom: 48,
      cursor: "pointer",
      transition: "all 0.4s cubic-bezier(0.175, 0.885, 0.32, 1.275)",
    },
    sidebarNav: {
      display: "flex",
      flexDirection: "column",
      gap: 12,
      flex: 1,
    },
    sidebarBtn: (active) => ({
      padding: "16px 24px",
      borderRadius: "12px",
      fontSize: "11px",
      fontWeight: 800,
      letterSpacing: "2.5px",
      border: active ? "1px solid rgba(255,45,85,0.3)" : "1px solid transparent",
      cursor: "pointer",
      transition: "all 0.3s cubic-bezier(0.19, 1, 0.22, 1)",
      background: active ? "rgba(255,45,85,0.1)" : "transparent",
      color: active ? "#ff2d55" : "#8892a4",
      textTransform: "uppercase",
      display: "block",
      width: "100%",
      textAlign: "left",
      transformStyle: "preserve-3d",
      boxShadow: active ? "0 10px 20px rgba(0,0,0,0.3)" : "none",
    }),
    contentLayout: {
      flex: 1,
      display: "flex",
      flexDirection: "column",
      minWidth: 0,
      height: "100vh",
      overflowY: "auto",
      position: "relative",
    },
    topbar: { 
      background: "rgba(13,19,32,0.7)", 
      border: "1px solid rgba(255,255,255,0.05)", 
      padding: "0 24px", 
      display: "flex", 
      alignItems: "center", 
      justifyContent: "space-between",
      gap: 20, 
      height: 54, 
      borderRadius: "27px",
      position: "fixed", 
      top: 20, 
      right: 24,
      left: 284,
      zIndex: 100, 
      backdropFilter: "blur(20px)",
      boxShadow: "0 10px 30px rgba(0,0,0,0.4), inset 0 0 0 1px rgba(255,255,255,0.05)",
      transition: "all 0.4s cubic-bezier(0.19, 1, 0.22, 1)",
      overflow: "hidden",
    },
    islandExpanded: {
      height: 400,
      borderRadius: "24px",
      alignItems: "flex-start",
      padding: "24px",
    },
    timeBadge: {
      padding: "6px 14px",
      background: "rgba(255,255,255,0.05)",
      borderRadius: "15px",
      fontSize: 10,
      fontWeight: 700,
      color: "#00d9ff",
      cursor: "pointer",
      border: "1px solid rgba(0,217,255,0.2)",
      transition: "all 0.2s",
      display: "flex",
      alignItems: "center",
      gap: 8
    },
    timeOption: (active) => ({
      padding: "8px 16px",
      borderRadius: "8px",
      fontSize: 11,
      fontWeight: 700,
      background: active ? "rgba(255,45,85,0.1)" : "rgba(255,255,255,0.03)",
      color: active ? "#ff2d55" : "#8892a4",
      border: `1px solid ${active ? "#ff2d55" : "rgba(255,255,255,0.05)"}`,
      cursor: "pointer",
      transition: "all 0.2s",
    }),
    logo: { display: "flex", alignItems: "center", gap: 12, marginRight: 8, cursor: "pointer", transition: "opacity 0.2s" },
    logoIcon: { 
      width: 42, 
      height: 42, 
      background: "transparent", 
      borderRadius: 8, 
      display: "flex", 
      alignItems: "center", 
      justifyContent: "center", 
      overflow: "hidden",
      boxShadow: "0 0 20px rgba(0,217,255,0.2)"
    },
    logoText: { fontSize: 18, fontWeight: 800, letterSpacing: 1.5, color: "#fff", background: "linear-gradient(to right, #fff, #8892a4)", WebkitBackgroundClip: "text", WebkitTextFillColor: "transparent" },
    logoSub: { fontSize: 9, letterSpacing: 5, color: "#00d9ff", textTransform: "uppercase", marginTop: 2, fontWeight: 700 },
    nav: { display: "flex", gap: 8, flex: 1, marginLeft: 24 },
    navBtn: (active) => ({
      padding: "8px 18px", 
      borderRadius: "20px", 
      fontSize: 11, 
      fontWeight: 700, 
      letterSpacing: "0.5px",
      border: "none", 
      cursor: "pointer", 
      transition: "all 0.3s cubic-bezier(0.4, 0, 0.2, 1)",
      background: active ? "rgba(255,45,85,0.12)" : "transparent",
      color: active ? "#ff2d55" : "#8892a4",
      textTransform: "uppercase",
    }),
    liveBtn: { 
      padding: "6px 16px", 
      borderRadius: "20px", 
      fontSize: 10, 
      fontWeight: 800, 
      letterSpacing: 1.5, 
      border: "none", 
      cursor: "pointer", 
      textTransform: "uppercase", 
      transition: "all 0.3s" 
    },
    main: { 
      flex: 1, 
      padding: "32px 24px", 
      maxWidth: 1800, 
      margin: "0 auto", 
      width: "100%" 
    },
    grid4: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))", gap: 20, marginBottom: 24 },
    grid2: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(400px, 1fr))", gap: 20, marginBottom: 24 },
    grid3: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))", gap: 20, marginBottom: 24 },
    card: { 
      background: "rgba(13, 19, 32, 0.6)", 
      border: "1px solid rgba(26, 37, 64, 0.5)", 
      borderRadius: 16, 
      padding: 24,
      backdropFilter: "blur(10px)",
      boxShadow: "0 8px 32px rgba(0,0,0,0.2)"
    },
    statCard: (sev) => ({
      background: "rgba(13,19,32,0.7)", 
      border: `1px solid ${SEV[sev].color}33`,
      borderRadius: 16, 
      padding: 24, 
      position: "relative", 
      overflow: "hidden",
      backdropFilter: "blur(10px)",
      boxShadow: `0 10px 30px -10px ${SEV[sev].color}22`,
      cursor: "pointer",
      transition: "all 0.3s cubic-bezier(0.4, 0, 0.2, 1)",
    }),
    statNum: (sev) => ({ fontSize: 48, fontWeight: 700, color: SEV[sev].color, fontFamily: "'IBM Plex Mono',monospace", lineHeight: 1 }),
    statLabel: { fontSize: 11, letterSpacing: 2, color: "#8892a4", textTransform: "uppercase", marginTop: 8, fontWeight: 600 },
    cardTitle: { 
      fontSize: 11, 
      letterSpacing: 2.5, 
      color: "#8892a4", 
      textTransform: "uppercase", 
      marginBottom: 20, 
      display: "flex", 
      alignItems: "center", 
      gap: 10,
      fontWeight: 700
    },
    badge: (sev) => ({
      display: "inline-block", 
      padding: "3px 10px", 
      borderRadius: 6, 
      fontSize: 9, 
      fontWeight: 800,
      letterSpacing: 1, 
      background: SEV[sev].bg, 
      color: SEV[sev].color,
      textTransform: "uppercase"
    }),
    table: { width: "100%", borderCollapse: "separate", borderSpacing: "0 4px", fontSize: 12 },
    th: { 
      padding: "12px 16px", 
      textAlign: "left", 
      fontSize: 9, 
      letterSpacing: 2, 
      color: "#8892a4", 
      textTransform: "uppercase", 
      background: "transparent",
      fontWeight: 700
    },
    td: { 
      padding: "14px 16px", 
      background: "rgba(255,255,255,0.02)",
      borderTop: "1px solid rgba(255,255,255,0.02)",
      borderBottom: "1px solid rgba(255,255,255,0.02)",
      fontFamily: "'IBM Plex Mono',monospace", 
      fontSize: 11,
    },
    filterBar: { display: "flex", gap: 12, marginBottom: 20, flexWrap: "wrap", alignItems: "center" },
    filterBtn: (active) => ({
      padding: "7px 16px", 
      borderRadius: "20px", 
      fontSize: 10, 
      fontWeight: 700, 
      letterSpacing: 1,
      border: `1px solid ${active ? "#ff2d55" : "rgba(26, 37, 64, 0.8)"}`,
      background: active ? "rgba(255,45,85,0.15)" : "rgba(7,12,22,0.3)",
      color: active ? "#ff2d55" : "#8892a4", 
      cursor: "pointer", 
      transition: "all 0.2s cubic-bezier(0.4, 0, 0.2, 1)",
    }),
    searchBox: { 
      flex: 1, 
      minWidth: 240, 
      padding: "8px 16px", 
      borderRadius: "20px", 
      border: "1px solid rgba(26, 37, 64, 0.8)", 
      background: "rgba(7,12,22,0.3)", 
      color: "#e0e6f0", 
      fontSize: 12, 
      fontFamily: "'IBM Plex Mono',monospace", 
      outline: "none",
      transition: "all 0.3s",
    },
    pdfBtn: { 
      padding: "8px 20px", 
      borderRadius: "20px", 
      fontSize: 10, 
      fontWeight: 800, 
      letterSpacing: 1.5, 
      border: "none", 
      cursor: "pointer", 
      background: "linear-gradient(135deg,#ff2d55,#ff6b35)", 
      color: "#fff", 
      textTransform: "uppercase", 
      transition: "all 0.3s",
      boxShadow: "0 4px 15px rgba(255,45,85,0.3)",
    },
    modal: { position: "fixed", inset: 0, background: "rgba(0,0,0,0.85)", zIndex: 200, display: "flex", alignItems: "center", justifyContent: "center", backdropFilter: "blur(8px)" },
    modalBox: { 
      background: "#0d1320", 
      border: "1px solid rgba(26, 37, 64, 0.8)", 
      borderRadius: 20, 
      padding: 40, 
      maxWidth: 600, 
      width: "90%", 
      maxHeight: "85vh", 
      overflowY: "auto",
      boxShadow: "0 25px 50px -12px rgba(0,0,0,0.5)"
    },
    notif: (sev) => {
      const color = SEV[sev || "low"]?.color || "#0a84ff";
      return {
        background: "rgba(13,19,32,0.95)",
        border: `1px solid ${color}`, 
        borderRadius: 12, 
        padding: "16px 20px",
        maxWidth: 360, 
        boxShadow: `0 10px 40px -10px ${color}66`,
        animation: "slideIn 0.4s cubic-bezier(0.16, 1, 0.3, 1)",
        backdropFilter: "blur(10px)"
      };
    },
    agentDot: (status) => ({
      width: 10, height: 10, borderRadius: "50%", background: status === "active" ? "#30d158" : "#ff2d55",
      display: "inline-block", marginRight: 10,
      boxShadow: status === "active" ? "0 0 10px #30d158" : "0 0 10px #ff2d55",
    }),
  };

  const totalOpen = alerts.filter(a => a.status === "open").length;

  return (
    <div style={styles.app}>
      {/* 3D ROTATING BACKGROUND */}
      <GlobalGlobe alerts={alerts} isBackground={true} />
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;600;700&family=IBM+Plex+Sans:wght@300;400;600;700&display=swap');
        
        html, body {
          margin: 0;
          padding: 0;
          background: #070c16;
          color: #e0e6f0;
          overflow-x: hidden;
          -webkit-font-smoothing: antialiased;
        }

        * { box-sizing: border-box; }
        
        /* Premium Scrollbar */
        ::-webkit-scrollbar { width: 8px; height: 8px; }
        ::-webkit-scrollbar-track { background: rgba(7, 12, 22, 1); }
        ::-webkit-scrollbar-thumb { 
          background: rgba(26, 37, 64, 1); 
          border-radius: 4px;
          border: 2px solid rgba(7, 12, 22, 1);
        }
        ::-webkit-scrollbar-thumb:hover { background: rgba(255, 45, 85, 0.4); }

        @keyframes slideIn { from { transform: translateX(100%); opacity: 0; } to { transform: translateX(0); opacity: 1; } }
        @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.6; } }
        @keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
        @keyframes flash { 0%,100% { background: rgba(13,19,32,0.6); } 50% { background: rgba(255,45,85,0.12); } }
        
        tr:hover td { 
          background: rgba(255, 255, 255, 0.05) !important; 
          transition: background 0.2s ease;
        }

        td:first-child { border-radius: 8px 0 0 8px; }
        td:last-child { border-radius: 0 8px 8px 0; }

        input:focus { border-color: #ff2d55 !important; background: rgba(7,12,22,0.5) !important; }
        
        button:hover { filter: brightness(1.2); }
        button:not([disabled]):hover { transform: translateY(-1px); }

        .nav-btn:hover { color: #fff !important; background: rgba(255,255,255,0.05) !important; }
        .logo:hover { opacity: 0.8; }
        .stat-card:hover { 
          transform: translateY(-4px); 
          background: rgba(13,19,32,0.9) !important; 
          border-color: rgba(255,255,255,0.1) !important;
        }
        
        button {
          outline: none;
          transition: all 0.2s cubic-bezier(0.4, 0, 0.2, 1);
        }
        
        button:active {
          transform: scale(0.95);
        }

        input::placeholder { color: #4a5568; }
        
        .premium-text-shadow {
           text-shadow: 0 0 10px rgba(255,255,255,0.1);
        }

        .sidebar-btn:hover {
          background: rgba(255,255,255,0.03) !important;
          color: #fff !important;
          transform: translateZ(20px) rotateY(5deg);
          box-shadow: -5px 5px 15px rgba(0,0,0,0.3);
        }
        
        .sidebar-btn:active {
          transform: translateZ(10px) scale(0.98);
        }

        .sidebar-brand:hover {
          transform: scale(1.02) translateZ(30px);
        }

        .sidebar-brand:hover img {
          filter: drop-shadow(0 0 15px rgba(0,217,255,0.4));
        }

        @keyframes sidebarReveal {
          from { transform: translateX(-100%) rotateY(-20deg); opacity: 0; }
          to { transform: translateX(0) rotateY(0); opacity: 1; }
        }
      `}</style>

      {/* SIDEBAR NAVIGATION */}
      <div style={{ ...styles.sidebar, animation: "sidebarReveal 0.8s cubic-bezier(0.16, 1, 0.3, 1)" }}>
        <div 
          className="sidebar-brand" 
          style={styles.sidebarBrand} 
          onClick={() => setActiveTab("dashboard")}
        >
          <div style={{ ...styles.logoIcon, width: 60, height: 60, marginBottom: 16 }}>
            <img src="/threatscribe_logo.png" alt="ThreatScribe Logo" style={{ width: "100%", height: "100%", objectFit: "cover" }} />
          </div>
          <div>
            <div style={{ ...styles.logoText, fontSize: 22 }}>THREATSCRIBE</div>
            <div style={styles.logoSub}>Cognitive Defense</div>
          </div>
        </div>

        <nav style={{ ...styles.sidebarNav, gap: 4 }}>
          {[
            {
              id: "dashboard",
              label: "Dashboard",
              icon: <ChartBarIcon style={{ width: 14, height: 14 }} />
            },
            {
              id: "global",
              label: "Global Command",
              icon: <MapIcon style={{ width: 14, height: 14 }} />
            },
            {
              id: "alerts",
              label: "Alerts",
              icon: <BellIcon style={{ width: 14, height: 14 }} />
            },
            {
              id: "agents",
              label: "Agents",
              icon: <SignalIcon style={{ width: 14, height: 14 }} />
            },
            {
              id: "reports",
              label: "Reports",
              icon: <DocumentArrowDownIcon style={{ width: 14, height: 14 }} />
            },
            {
              id: "custom",
              label: "Custom Workspace",
              icon: <StarOutlineIcon style={{ width: 14, height: 14 }} />
            },
            {
              id: "ml",
              label: "ML Anomaly",
              icon: <CpuChipIcon style={{ width: 14, height: 14 }} />
            },
            {
              id: "tickets",
              label: "Tickets",
              icon: <TicketIcon style={{ width: 14, height: 14 }} />
            },
            {
              id: "intel",
              label: "Threat Intel",
              icon: <ShieldCheckIcon style={{ width: 14, height: 14 }} />
            }
          ].map((item) => (
            <button 
              key={item.id} 
              className="sidebar-btn"
              style={{
                ...styles.sidebarBtn(activeTab === item.id),
                display: "flex",
                alignItems: "center",
                gap: 12
              }} 
              onClick={() => setActiveTab(item.id)}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </nav>

        <div style={{ marginTop: "auto", paddingTop: 24, borderTop: "1px solid rgba(26, 37, 64, 0.3)" }}>
          <div style={{ fontSize: 10, color: "#4a5568", textAlign: "center", letterSpacing: 1 }}>
            V2.4.0-STABLE
          </div>
        </div>
      </div>

      <div style={styles.contentLayout}>
        {/* DYNAMIC ISLAND TOPBAR */}
        <div style={{ 
          ...styles.topbar, 
          ...(isIslandExpanded ? styles.islandExpanded : {}) 
        }}>
          {!isIslandExpanded ? (
            <>
              <div style={{ fontSize: 12, fontWeight: 700, color: "#8892a4", letterSpacing: 2 }}>
                {activeTab.toUpperCase()} <span style={{ opacity: 0.3, margin: "0 8px" }}>/</span> COMMAND CENTER
              </div>

              <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
                <div style={{ ...styles.timeBadge, position: "relative" }} onClick={() => setIsIslandExpanded(true)}>
                  {timeRange !== "all" && <div style={{ position: "absolute", top: -2, right: -2, width: 8, height: 8, borderRadius: "50%", background: "#ff2d55", boxShadow: "0 0 10px #ff2d55", animation: "pulse 1.5s infinite" }} />}
                  <ClockIcon style={{ width: 14, height: 14, color: "#00d9ff" }} />
                  {timeRange === "all" ? "LIVE REAL-TIME" : `LAST ${timeRange.toUpperCase()}`}
                  <span style={{ opacity: 0.5, fontSize: 8 }}>▼</span>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                  <div style={{ width: 8, height: 8, borderRadius: "50%", background: backendHealth ? "#30d158" : "#ff453a", boxShadow: backendHealth ? "0 0 10px #30d158" : "0 0 10px #ff453a" }} />
                  <span style={{ fontSize: 9, color: "#8892a4", fontWeight: 700 }}>
                    SYS: {backendHealth ? "ONLINE" : "OFFLINE"}
                  </span>
                  {backendHealth && (
                    <div style={{ display: "flex", alignItems: "center", gap: 6, marginLeft: 10, paddingLeft: 10, borderLeft: "1px solid rgba(255,255,255,0.1)" }}>
                       <div style={{ width: 6, height: 6, borderRadius: "50%", background: debugData?.manager_status === "healthy" ? "#30d158" : "#ff9500" }} />
                       <span style={{ fontSize: 8, color: "#4a5568", fontWeight: 700 }}>WAZUH: {debugData?.manager_status?.toUpperCase() || "CHECKING..."}</span>
                    </div>
                  )}
                </div>
                <button style={{ ...styles.pdfBtn, padding: "6px 16px", fontSize: 9 }} onClick={() => generatePDFReport(filteredAlerts, agentsList)}>
                  DOWNLOAD REPORT
                </button>
                <button onClick={() => setShowConfig(true)} style={{ background: "transparent", border: "none", color: "#8892a4", display: "flex", alignItems: "center", cursor: "pointer" }}>
                  <Cog6ToothIcon style={{ width: 18, height: 18 }} />
                </button>
              </div>
            </>
          ) : (
            <div style={{ width: "100%" }}>
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 20 }}>
                <div style={{ fontSize: 14, fontWeight: 700, color: "#fff" }}>Time Intelligence Selection</div>
                <button onClick={() => setIsIslandExpanded(false)} style={{ background: "transparent", border: "none", color: "#8892a4", display: "flex", alignItems: "center", cursor: "pointer" }}>
                  <XMarkIcon style={{ width: 20, height: 20 }} />
                </button>
              </div>
              
              <div style={{ display: "grid", gridTemplateColumns: "1fr 2fr", gap: 32 }}>
                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <div style={{ fontSize: 10, color: "#4a5568", marginBottom: 4, letterSpacing: 1 }}>PRESETS</div>
                  {["all", "15m", "1h", "4h", "24h", "custom"].map(range => (
                    <button 
                      key={range} 
                      style={styles.timeOption(timeRange === range)}
                      onClick={() => {
                        setTimeRange(range);
                        if (range !== "custom") setIsIslandExpanded(false);
                      }}
                    >
                      {range === "all" ? "Full History (Default)" : 
                       range === "custom" ? "Custom Window" : 
                       `Last ${range.toUpperCase()}`}
                    </button>
                  ))}
                </div>

                {timeRange === "custom" && (
                  <div style={{ background: "rgba(0,0,0,0.2)", padding: 20, borderRadius: 16, border: "1px solid rgba(255,255,255,0.05)" }}>
                    <div style={{ fontSize: 10, color: "#4a5568", marginBottom: 16, letterSpacing: 1 }}>PRECISE WINDOW SELECTION</div>
                    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
                      <div style={{ position: "relative" }}>
                        <div style={{ fontSize: 9, color: "#8892a4", marginBottom: 6 }}>START DATETIME</div>
                        <input 
                          type="datetime-local" 
                          style={{ ...styles.searchBox, width: "100%", background: "rgba(13,19,32,0.5)", paddingRight: 40 }}
                          value={customRange.start}
                          onChange={e => setCustomRange(p => ({ ...p, start: e.target.value }))}
                        />
                        {customRange.start && (
                          <button 
                            onClick={() => setCustomRange(p => ({ ...p, start: "" }))}
                            style={{ position: "absolute", bottom: 8, right: 10, background: "transparent", border: "none", color: "#8892a4", cursor: "pointer", display: "flex", alignItems: "center" }}
                          >
                            <XMarkIcon style={{ width: 14, height: 14 }} />
                          </button>
                        )}
                      </div>
                      <div style={{ position: "relative" }}>
                        <div style={{ fontSize: 9, color: "#8892a4", marginBottom: 6 }}>END DATETIME</div>
                        <input 
                          type="datetime-local" 
                          style={{ ...styles.searchBox, width: "100%", background: "rgba(13,19,32,0.5)", paddingRight: 40 }}
                          value={customRange.end}
                          onChange={e => setCustomRange(p => ({ ...p, end: e.target.value }))}
                        />
                        {customRange.end && (
                          <button 
                            onClick={() => setCustomRange(p => ({ ...p, end: "" }))}
                            style={{ position: "absolute", bottom: 8, right: 10, background: "transparent", border: "none", color: "#8892a4", cursor: "pointer", display: "flex", alignItems: "center" }}
                          >
                            <XMarkIcon style={{ width: 14, height: 14 }} />
                          </button>
                        )}
                      </div>
                      <button 
                        style={{ ...styles.pdfBtn, width: "100%", marginTop: 8 }}
                        onClick={() => setIsIslandExpanded(false)}
                      >
                        Apply Custom Window
                      </button>
                    </div>
                  </div>
                )}
                
                {timeRange !== "custom" && (
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "center", border: "1px dashed rgba(255,255,255,0.05)", borderRadius: 16 }}>
                    <div style={{ textAlign: "center", padding: 20 }}>
                      <ClockIcon style={{ width: 24, height: 24, margin: "0 auto 8px", opacity: 0.3 }} />
                      <div style={{ fontSize: 11, color: "#4a5568" }}>Select a preset or pick custom for granular analysis</div>
                    </div>
                  </div>
                )}
              </div>
              
              <div style={{ marginTop: 24, padding: "12px 16px", borderRadius: 8, background: "rgba(0,0,0,0.2)", border: "1px solid rgba(255,255,255,0.03)", display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <div style={{ width: 6, height: 6, borderRadius: "50%", background: "#0a84ff", boxShadow: "0 0 6px #0a84ff" }} />
                  <div style={{ fontSize: 10, color: "#8892a4", fontWeight: 600 }}>SYNC INTELLIGENCE</div>
                </div>
                <div style={{ fontSize: 10, color: "#fff", fontFamily: "IBM Plex Mono" }}>
                  LATEST EVENT: {timeSinceLastAlert !== null ? (timeSinceLastAlert < 60 ? `${timeSinceLastAlert}s ago` : `${Math.floor(timeSinceLastAlert/60)}m ago`) : "NO DATA"}
                </div>
              </div>
            </div>
          )}
        </div>

        <div style={{ paddingTop: 84 }}></div>

      {/* NOTIFICATIONS */}
      <div style={{ position: "fixed", bottom: 20, right: 20, zIndex: 300, display: "flex", flexDirection: "column", gap: 10 }}>
        {(notifications||[]).map(n => {
           const color = n.alert ? (SEV[n.alert.severity]?.color || "#ff2d55") : (n.type === "success" ? "#30d158" : "#0a84ff");
           return (
             <div key={n.id} style={styles.notif(n.alert?.severity)}>
               <div style={{ fontSize: 10, letterSpacing: 2, color, marginBottom: 4, fontWeight: 700, display: "flex", alignItems: "center", gap: 6 }}>
                 {n.alert ? <BellIcon style={{ width: 12, height: 12 }} /> : <BoltIcon style={{ width: 12, height: 12 }} />}
                 {n.alert ? `${n.alert.severity.toUpperCase()} ALERT DETECTED` : `${n.title?.toUpperCase() || "SYSTEM EVENT"}`}
               </div>
               <div style={{ fontSize: 12, color: "#e0e6f0", marginBottom: 2 }}>{n.alert ? n.alert.description : n.msg}</div>
               {n.alert && (
                 <div style={{ fontSize: 10, color: "#8892a4", fontFamily: "IBM Plex Mono" }}>{n.alert.agent_name} · {n.alert.src_ip}</div>
               )}
             </div>
           );
        })}
      </div>

      {/* MAIN CONTENT */}
      <div style={styles.main}>
        {/* ── DASHBOARD ── */}
        {activeTab === "dashboard" && (
          <>
            <div style={styles.grid4}>
              {SEVERITIES.map(sev => (
                <div key={sev} 
                  className="stat-card"
                  style={{ ...styles.statCard(sev), animation: newAlertFlash && sev === "critical" ? "flash 1s" : "none" }}
                  onClick={() => {
                    setFilterSev(sev);
                    setActiveTab("alerts");
                  }}
                >
                  <div style={{ position: "absolute", top: 0, right: 0, width: 60, height: 60, background: SEV[sev].color, opacity: 0.06, borderRadius: "0 12px 0 60px" }} />
                  <div style={styles.statNum(sev)}>{counts[sev]}</div>
                  <div style={styles.statLabel}>{SEV[sev].label} Severity</div>
                  <div style={{ fontSize: 11, color: "#4a5568", marginTop: 8, fontFamily: "IBM Plex Mono" }}>
                    {filteredAlerts.length > 0 ? ((counts[sev]/filteredAlerts.length)*100).toFixed(1) : "0"}% of total
                  </div>
                </div>
              ))}
            </div>

            <div style={styles.grid3}>
              <div style={styles.card}>
                <div style={styles.cardTitle}>
                  <ChartBarIcon style={{ width: 14, height: 14, color: "#ff2d55" }} />
                  Alert Timeline (24h)
                </div>
                <SparkBar data={hourlyData} color="#ff2d55" height={60} />
                <div style={{ display: "flex", justifyContent: "space-between", marginTop: 8, fontSize: 10, color: "#4a5568", fontFamily: "IBM Plex Mono" }}>
                  <span>24h ago</span><span>12h ago</span><span>now</span>
                </div>
              </div>

              <div style={styles.card}>
                <div style={styles.cardTitle}>
                  <ChartPieIcon style={{ width: 14, height: 14, color: "#ff6b35" }} />
                  Severity Distribution
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
                  <DonutChart data={donutData} />
                  <div style={{ flex: 1 }}>
                    {SEVERITIES.map(s => (
                      <div key={s} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 8 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                          <div style={{ width: 8, height: 8, borderRadius: "50%", background: SEV[s].color }} />
                          <span style={{ fontSize: 11, color: "#8892a4" }}>{s}</span>
                        </div>
                        <span style={{ fontSize: 11, color: SEV[s].color, fontFamily: "IBM Plex Mono", fontWeight: 700 }}>{counts[s]}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              <div style={styles.card}>
                <div style={styles.cardTitle}>
                  <SignalIcon style={{ width: 14, height: 14, color: "#30d158" }} />
                  Agent Status
                </div>
                {agentsList.length > 0 ? (
                      agentsList.map(ag => (
                        <div key={ag.id} style={{ display: "flex", justifyContent: "space-between", fontSize: 13, padding: "8px 0", borderBottom: "1px solid #1a2540" }}>
                          <span style={{ color: "#8892a4" }}>{ag.name}</span>
                          <span style={{ color: ag.status === "active" ? "#30d158" : "#8892a4" }}>
                            {ag.status.toUpperCase()}
                          </span>
                        </div>
                      ))
                    ) : (
                      <div style={{ color: "#4a5568", fontSize: 12, textAlign: "center", padding: 20 }}>No Active Agents Found</div>
                    )}
              </div>
            </div>

            <div style={styles.grid2}>
              <div style={styles.card}>
                <div style={styles.cardTitle}>
                  <PresentationChartLineIcon style={{ width: 14, height: 14, color: "#ffd60a" }} />
                  Top Triggered Rules
                </div>
                {topRules.map(([rule, count], i) => (
                  <div key={i} style={{ display: "flex", alignItems: "center", marginBottom: 12, gap: 10 }}>
                    <span style={{ fontSize: 10, color: "#4a5568", fontFamily: "IBM Plex Mono", width: 20 }}>{i+1}</span>
                    <div style={{ flex: 1 }}>
                      <div style={{ fontSize: 12, color: "#e0e6f0", marginBottom: 3 }}>{rule}</div>
                      <div style={{ height: 4, background: "#1a2540", borderRadius: 2 }}>
                        <div style={{ height: "100%", width: `${(count/topRules[0][1])*100}%`, background: "linear-gradient(90deg,#ff2d55,#ff6b35)", borderRadius: 2 }} />
                      </div>
                    </div>
                    <span style={{ fontSize: 12, color: "#ff6b35", fontFamily: "IBM Plex Mono", fontWeight: 700, width: 30, textAlign: "right" }}>{count}</span>
                  </div>
                ))}
              </div>

              <div style={styles.card}>
                <div style={styles.cardTitle}>
                  <BoltIcon style={{ width: 14, height: 14, color: "#ff2d55" }} />
                  Recent Critical & High Alerts
                </div>
                <div style={{ overflowY: "auto", maxHeight: 260 }}>
                  {filteredAlerts.filter(a => a.severity === "critical" || a.severity === "high").slice(0, 10).map(a => (
                    <div key={a.id} onClick={() => setSelectedAlert(a)} style={{ padding: "10px 0", borderBottom: "1px solid #0f1928", cursor: "pointer" }}>
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 4 }}>
                        <span style={styles.badge(a.severity)}>{a.severity.toUpperCase()}</span>
                        <div style={{ textAlign: "right" }}>
                          <div style={{ fontSize: 10, color: "#e0e6f0", fontFamily: "IBM Plex Mono" }}>{new Date(a.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</div>
                          <div style={{ fontSize: 9, color: "#0a84ff", fontWeight: 700, fontFamily: "IBM Plex Mono", marginTop: 2 }}>{formatAge(a.timestamp)}</div>
                        </div>
                      </div>
                      <div style={{ fontSize: 12, color: "#e0e6f0" }}>{a.description}</div>
                      <div style={{ fontSize: 10, color: "#8892a4", marginTop: 2 }}>{a.agent_name} · {a.src_ip}</div>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* MITRE Heatmap */}
            <div style={styles.card}>
              <div style={styles.cardTitle}>
                <ShieldExclamationIcon style={{ width: 14, height: 14, color: "#ff2d55" }} />
                MITRE ATT&CK Coverage
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                {["Initial Access","Execution","Persistence","Privilege Escalation","Defense Evasion","Credential Access","Discovery","Lateral Movement","Collection","Exfiltration","Impact"].map(tactic => {
                  const count = filteredAlerts.filter(a => a.mitre_tactic === tactic).length;
                  const intensity = Math.min(count / 15, 1);
                  return (
                    <div key={tactic} style={{
                      padding: "8px 14px", borderRadius: 6, fontSize: 11, fontWeight: 600,
                      background: `rgba(255,45,85,${0.05 + intensity * 0.35})`,
                      border: `1px solid rgba(255,45,85,${0.1 + intensity * 0.5})`,
                      color: `rgba(255,${150 - intensity*100},${150 - intensity*100},1)`,
                    }}>
                      {tactic} <span style={{ fontFamily: "IBM Plex Mono", fontSize: 10, opacity: 0.8 }}>({count})</span>
                    </div>
                  );
                })}
              </div>
            </div>
          </>
        )}

        {/* ── TICKETS TAB ── */}
        {activeTab === "tickets" && (
          <div style={styles.card}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 24 }}>
              <div>
                <div style={styles.cardTitle}>IncidentCommand — {tickets.length} Total Cases</div>
                <div style={{ fontSize: 12, color: "#4a5568", marginTop: 4 }}>Manage and track forensic investigations.</div>
              </div>
              <div style={{ display: "flex", gap: 12 }}>
                {[
                    { l: "Unresolved", c: (tickets||[]).filter(Boolean).filter(t=>['open','in_progress','escalated'].includes(t?.status)).length, color: "#ff2d55", filter: "unresolved" },
                    { l: "Resolved", c: (tickets||[]).filter(Boolean).filter(t=>(t?.status==='resolved' || t?.status==='closed')).length, color: "#30d158", filter: "resolved" }
                ].map(s => (
                    <div 
                      key={s.l} 
                      onClick={() => setTicketFilter(s.filter)}
                      style={{ 
                        background: ticketFilter === s.filter ? "rgba(255,255,255,0.08)" : "rgba(0,0,0,0.2)", 
                        padding: "8px 16px", borderRadius: 8, textAlign: "center", minWidth: 100, 
                        cursor: "pointer", border: ticketFilter === s.filter ? `1px solid ${s.color}66` : "1px solid transparent",
                        transition: "all 0.2s"
                      }}
                    >
                        <div style={{ fontSize: 9, color: "#8892a4", letterSpacing: 1 }}>{s.l.toUpperCase()}</div>
                        <div style={{ fontSize: 16, fontWeight: 800, color: s.color }}>{s.c}</div>
                    </div>
                ))}
                <button 
                  onClick={() => setShowManualTicket(true)}
                  style={{ ...styles.pdfBtn, background: "linear-gradient(135deg, #00d9ff, #0a84ff)", border: "none", alignSelf: "center", marginLeft: 8 }}
                >
                  + RAISE INCIDENT
                </button>
              </div>
            </div>

            <div style={styles.filterBar}>
               <input style={styles.searchBox} placeholder="Filter by Ticket ID, IP or Analyst..." />
            </div>

            <div style={{ overflowX: "auto" }}>
              <table style={styles.table}>
                <thead>
                  <tr>{["Ticket ID","Severity","Status","Source","Assigned To","Created At","Actions"].map(h=>(
                    <th key={h} style={styles.th}>{h}</th>
                  ))}</tr>
                </thead>
                <tbody>
                  {(tickets||[]).filter(Boolean).filter(t => {
                    if (ticketFilter === "unresolved") return ['open','in_progress','escalated'].includes(t.status);
                    if (ticketFilter === "resolved") return t.status === 'resolved' || t.status === 'closed';
                    return true;
                  }).map(t => (
                    <tr key={t.id || Math.random()} onClick={() => setActiveTicket(t)}>
                      <td style={{ ...styles.td, color: "#0a84ff", fontWeight: 700 }}>{t.id}</td>
                      <td style={styles.td}><span style={styles.badge(t.severity)}>{(t.severity||"medium").toUpperCase()}</span></td>
                      <td style={styles.td}>
                        <span style={{ fontSize: 10, padding: "2px 8px", borderRadius: 4, background: "rgba(255,255,255,0.05)", color: "#fff" }}>
                            {t.status.toUpperCase()}
                        </span>
                      </td>
                      <td style={styles.td}>{t.source}</td>
                      <td style={styles.td}>{t.assigned_to}</td>
                      <td style={styles.td}>{new Date(t.created_at).toLocaleString()}</td>
                      <td style={styles.td}>
                        <button style={{ ...styles.pdfBtn, padding: "4px 10px", fontSize: 9 }}>MANAGE</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* ── THREAT INTEL TAB (VIRUSTOTAL) ── */}
        {activeTab === "intel" && (
          <div style={styles.card}>
            <div style={{ marginBottom: 30 }}>
               <div style={{ fontSize: 24, fontWeight: 800, color: "#fff", marginBottom: 8, letterSpacing: -0.5 }}>Threat Intelligence</div>
               <div style={{ fontSize: 13, color: "#8892a4" }}>Global file reputation scan powered by VirusTotal.</div>
            </div>

            <div style={{ display: "flex", gap: 12, marginBottom: 30 }}>
               <input 
                  type="text" 
                  placeholder="Enter File Hash (MD5, SHA1, SHA256)..." 
                  style={{ ...styles.searchBox, flex: 1, height: 45, fontSize: 14 }}
                  value={vtSearch}
                  onChange={(e) => setVtSearch(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && handleVTSearch()}
               />
               <button 
                  onClick={handleVTSearch}
                  disabled={vtLoading}
                  style={{ ...styles.pdfBtn, height: 45, minWidth: 120, background: "linear-gradient(135deg, #0a84ff, #00d9ff)" }}
               >
                  {vtLoading ? "SCANNING..." : "SCAN HASH"}
               </button>
            </div>

            {vtResult && (
               <div style={{ 
                  background: "rgba(13,19,26,0.6)", 
                  borderRadius: 15, 
                  border: "1px solid rgba(255,255,255,0.05)",
                  padding: 30,
                  animation: "fadeIn 0.4s ease-out"
               }}>
                  {vtResult.error ? (
                     <div style={{ color: "#ff2d55", fontWeight: 700 }}>{vtResult.error}</div>
                  ) : vtResult.found === false ? (
                     <div style={{ color: "#ffd60a" }}>No results found for this hash in the VirusTotal database.</div>
                  ) : (
                     <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 40 }}>
                        <div>
                           <div style={{ fontSize: 10, color: "#666", fontWeight: 800, letterSpacing: 1, marginBottom: 15 }}>DETECTION SCORE</div>
                           <div style={{ display: "flex", alignItems: "baseline", gap: 10 }}>
                              <span style={{ fontSize: 64, fontWeight: 800, color: vtResult.malicious > 0 ? "#ff2d55" : "#34c759" }}>{vtResult.malicious}</span>
                              <span style={{ fontSize: 24, color: "#444", fontWeight: 700 }}>/ {vtResult.score.split('/')[1]} ENGINES</span>
                           </div>
                           <div style={{ height: 6, background: "#1a2540", borderRadius: 3, marginTop: 20, position: "relative", overflow: "hidden" }}>
                              <div style={{ 
                                 position: "absolute", 
                                 left: 0, top: 0, height: "100%", 
                                 width: `${(vtResult.malicious / (parseInt(vtResult.score.split('/')[1]) || 1)) * 100}%`,
                                 background: "#ff2d55",
                                 boxShadow: "0 0 10px #ff2d55"
                              }} />
                           </div>
                           
                           <div style={{ marginTop: 30, display: "grid", gridTemplateColumns: "1fr 1fr", gap: 20 }}>
                              <div style={{ background: "rgba(0,0,0,0.2)", padding: 15, borderRadius: 10 }}>
                                 <div style={{ fontSize: 9, color: "#666", marginBottom: 5 }}>TYPE</div>
                                 <div style={{ fontSize: 12, fontWeight: 700, color: "#fff" }}>{vtResult.type}</div>
                              </div>
                              <div style={{ background: "rgba(0,0,0,0.2)", padding: 15, borderRadius: 10 }}>
                                 <div style={{ fontSize: 9, color: "#666", marginBottom: 5 }}>REPUTATION</div>
                                 <div style={{ fontSize: 12, fontWeight: 700, color: vtResult.reputation < 0 ? "#ff2d55" : "#34c759" }}>{vtResult.reputation}</div>
                              </div>
                           </div>
                        </div>

                        <div>
                           <div style={{ fontSize: 10, color: "#666", fontWeight: 800, letterSpacing: 1, marginBottom: 15 }}>ENGINES SUMMARY</div>
                           <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                              {[
                                 { label: "Malicious", value: vtResult.malicious, color: "#ff2d55" },
                                 { label: "Suspicious", value: vtResult.suspicious, color: "#ff6b35" },
                                 { label: "Harmless", value: vtResult.harmless, color: "#34c759" },
                                 { label: "Undetected", value: vtResult.undetected, color: "#8892a4" }
                              ].map((s, i) => (
                                 <div key={i} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "8px 0", borderBottom: "1px solid rgba(255,255,255,0.03)" }}>
                                    <span style={{ fontSize: 12, color: "#8892a4" }}>{s.label}</span>
                                    <span style={{ fontSize: 14, fontWeight: 700, color: s.color }}>{s.value}</span>
                                 </div>
                              ))}
                           </div>
                        </div>
                     </div>
                  )}
               </div>
            )}
          </div>
        )}

        {activeTab === "alerts" && (
          <div style={styles.card}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 16 }}>
              <div style={styles.cardTitle}>Alert Feed — {filteredAlerts.length} Events</div>
              <button style={styles.pdfBtn} onClick={() => generatePDFReport(filteredAlerts, agentsList)}>Export PDF Report</button>
            </div>
            <div style={styles.filterBar}>
              {["all",...SEVERITIES].map(s => (
                <button key={s} style={styles.filterBtn(filterSev===s)} onClick={()=>setFilterSev(s)}>
                  {s === "all" ? "All" : SEV[s].icon+" "+s}
                </button>
              ))}
              <div style={{ width: 1, height: 20, background: "#1a2540" }} />
              {["all","open","investigating","resolved"].map(s => (
                <button key={s} style={styles.filterBtn(filterStatus===s)} onClick={()=>setFilterStatus(s)}>{s}</button>
              ))}
              <input style={styles.searchBox} placeholder="Search ID, Agent, IP or Description..." value={search} onChange={e => setSearch(e.target.value)} />
              
              <button 
                style={{ ...styles.pdfBtn, background: isRefreshing ? "#1a2540" : "rgba(10, 132, 255, 0.15)", color: "#0a84ff", border: "1px solid rgba(10, 132, 255, 0.3)", display: "flex", alignItems: "center", gap: 8 }}
                onClick={refreshData}
                disabled={isRefreshing}
              >
                <ArrowPathIcon style={{ width: 14, height: 14, animation: isRefreshing ? "spin 1s linear infinite" : "none" }} />
                {isRefreshing ? "Refreshing..." : "Refresh Feed"}
              </button>
            </div>
            <div style={{ overflowX: "auto" }}>
              <table style={styles.table}>
                <thead>
                  <tr>{["","Alert ID","Time","Age","Severity","Type","Rule ID","Description","Agent","Src IP","MITRE","Status"].map(h=>(
                    <th key={h} style={styles.th}>{h}</th>
                  ))}</tr>
                </thead>
                <tbody>
                  {(filteredAlerts||[]).filter(Boolean).slice(0,500).map(a => (
                    <tr key={a.id || Math.random()} onClick={() => setSelectedAlert(a)}>
                      <td style={styles.td} onClick={(e) => { e.stopPropagation(); toggleBookmark(a.id); }}>
                        <span style={{ cursor: "pointer", display: "flex", alignItems: "center" }}>
                          {bookmarks.includes(a.id) ? 
                            <StarSolidIcon style={{ width: 16, height: 16, color: "#ffd60a" }} /> : 
                            <StarOutlineIcon style={{ width: 16, height: 16, color: "#4a5568" }} />
                          }
                        </span>
                      </td>
                      <td style={styles.td}>{a.id}</td>
                      <td style={styles.td}>
                        <div style={{ fontSize: 11, color: "#e0e6f0" }}>{new Date(a.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}</div>
                        <div style={{ fontSize: 9, color: "#4a5568", marginTop: 2 }}>{new Date(a.timestamp).toLocaleDateString()}</div>
                      </td>
                      <td style={{ ...styles.td, color: "#0a84ff", fontWeight: 700, fontFamily: "IBM Plex Mono" }}>{formatAge(a.timestamp)}</td>
                      <td style={styles.td}><span style={styles.badge(a.severity)}>{SEV[a.severity||"low"]?.icon} {(a.severity||"low").toUpperCase()}</span></td>
                      <td style={styles.td}>
                        <span style={{ fontSize: 10, color: a.source === "Security Event" ? "#30d158" : "#0a84ff", opacity: 0.8 }}>
                          {a.source === "Security Event" ? "SECURITY" : "SYSTEM"}
                        </span>
                      </td>
                      <td style={styles.td}>{a.rule_id}</td>
                      <td style={{ ...styles.td, maxWidth: 200, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", color: "#b0bec5", fontFamily: "IBM Plex Sans" }}>{a.description}</td>
                      <td style={styles.td}>{a.agent_name}</td>
                      <td style={{ ...styles.td, color: "#7b96c0" }}>{a.src_ip}</td>
                      <td style={{ ...styles.td, fontSize: 10, color: "#8892a4" }}>{a.mitre_tactic}</td>
                      <td style={styles.td}>
                        <div style={{ display: "flex", gap: 8 }}>
                          <span style={{ fontSize: 10, padding: "2px 8px", borderRadius: 4, background: a.status==="open"?"rgba(255,45,85,0.1)":a.status==="investigating"?"rgba(255,214,10,0.1)":"rgba(48,209,88,0.1)", color: a.status==="open"?"#ff2d55":a.status==="investigating"?"#ffd60a":"#30d158" }}>
                            {a.status}
                          </span>
                          <button 
                            onClick={(e) => { e.stopPropagation(); createTicket(a); }}
                            style={{ background: "rgba(10,132,255,0.1)", border: "1px solid #0a84ff33", color: "#0a84ff", fontSize: 9, padding: "2px 6px", borderRadius: 4, cursor: "pointer" }}
                          >
                            TICKET
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
        {activeTab === "global" && (
          <div style={{ height: "calc(100vh - 100px)", width: "100%", position: "relative", overflow: "hidden", marginTop: -20, marginLeft: -24, marginRight: -24, width: "calc(100% + 48px)" }}>
            
            {/* 1. TOP SECTION: FLOATING GLASS OVERLAY */}
            <div style={{ 
               position: "absolute", top: 20, left: 24, right: 24,
               padding: "16px 24px", 
               background: "rgba(13,19,26,0.5)", 
               backdropFilter: "blur(20px)",
               border: "1px solid rgba(255,255,255,0.08)",
               borderRadius: 20,
               zIndex: 20,
               boxShadow: "0 10px 30px rgba(0,0,0,0.5)"
            }}>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 12 }}>
                <div style={{ fontSize: 16, fontWeight: 800, color: "#fff", letterSpacing: -0.5, display: "flex", alignItems: "center", gap: 10 }}>
                   <div style={{ width: 8, height: 8, borderRadius: "50%", background: "#ff2d55", boxShadow: "0 0 10px #ff2d55" }} />
                   Current Malicious Activity
                </div>
                <div style={{ display: "flex", background: "rgba(0,0,0,0.5)", padding: 2, borderRadius: 20, border: "1px solid rgba(255,255,255,0.1)" }}>
                  {["global", "local"].map(mode => (
                    <button key={mode} onClick={() => setCmdViewMode(mode)} style={{ padding: "6px 14px", borderRadius: 15, border: "none", fontSize: 9, fontWeight: 700, textTransform: "uppercase", cursor: "pointer", background: cmdViewMode === mode ? "#ff2d55" : "transparent", color: cmdViewMode === mode ? "#fff" : "#8892a4", transition: "0.2s" }}>{mode}</button>
                  ))}
                </div>
              </div>
              
              <div style={{ display: "flex", gap: 20, overflowX: "auto", paddingBottom: 4 }} className="custom-scroll">
                {(alerts||[]).slice(0, 10).map((a, i) => (
                  <div key={i} style={{ minWidth: 180, borderLeft: `3px solid ${SEV[a.severity]?.color || "#444"}`, padding: "4px 14px", background: "rgba(255,255,255,0.03)", borderRadius: "0 8px 8px 0" }}>
                     <div style={{ fontSize: 12, fontWeight: 800, color: "#fff", fontFamily: "IBM Plex Mono", marginBottom: 2 }}>{a.src_ip}</div>
                     <div style={{ fontSize: 9, color: "#8892a4", textTransform: "uppercase", letterSpacing: 1, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{a.description.split(" – ")[0]}</div>
                  </div>
                ))}
              </div>
            </div>

            {/* 2. CENTRAL SECTION: 3D INTELLIGENCE GLOBE (FULL VIEWPORT) */}
            <div style={{ position: "absolute", inset: 0, zIndex: 10, background: "#000" }}>
               <GlobalGlobe alerts={alerts} activeTab={activeTab} cmdViewMode={cmdViewMode} />
            </div>

            {/* 3. BOTTOM SECTION: FLOATING ANALYTICS GLASS */}
            <div style={{ 
               position: "absolute", bottom: 20, left: 24, right: 24,
               padding: "16px 30px", 
               background: "rgba(7,10,15,0.5)", 
               backdropFilter: "blur(20px)",
               border: "1px solid rgba(255,255,255,0.08)",
               borderRadius: 20,
               zIndex: 20,
               display: "flex", 
               alignItems: "center", 
               gap: 50,
               boxShadow: "0 -10px 30px rgba(0,0,0,0.5)"
            }}>
               <div style={{ borderRight: "1px solid rgba(255,255,255,0.1)", paddingRight: 40 }}>
                  <div style={{ fontSize: 10, color: "#8892a4", fontWeight: 700, letterSpacing: 2, marginBottom: 4, textTransform: "uppercase" }}>TOTAL ACTIVITY</div>
                  <div style={{ fontSize: 32, fontWeight: 800, color: "#fff", fontFamily: "IBM Plex Mono", lineHeight: 1 }}>{alerts.length.toLocaleString()}</div>
               </div>

               <div style={{ flex: 1, display: "flex", justifyContent: "space-between" }}>
                  {[
                    { label: "C&C INFECTED", value: Math.floor(alerts.length * 0.05), color: "#ff2d55" },
                    { label: "SPAM / DOS", value: Math.floor(alerts.length * 0.65), color: "#ff6b35" },
                    { label: "MALWARE SRC", value: Math.floor(alerts.length * 0.15), color: "#ffd60a" },
                    { label: "NET SCANNING", value: Math.floor(alerts.length * 0.15), color: "#0a84ff" }
                  ].map((s, i) => (
                    <div key={i} style={{ textAlign: "left" }}>
                       <div style={{ fontSize: 9, color: "#4a5568", fontWeight: 800, marginBottom: 4, letterSpacing: 1 }}>{s.label}</div>
                       <div style={{ fontSize: 20, fontWeight: 800, color: "#fff", fontFamily: "IBM Plex Mono" }}>{s.value}</div>
                       <div style={{ width: 30, height: 3, background: s.color, marginTop: 6, borderRadius: 2, boxShadow: `0 0 10px ${s.color}` }} />
                    </div>
                  ))}
               </div>
            </div>
          </div>
        )}

        {/* ── CUSTOM DASHBOARD TAB ── */}
        {activeTab === "custom" && (
          <div style={styles.card}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 24 }}>
              <div>
                <div style={{ fontSize: 24, fontWeight: 700, color: "#fff", marginBottom: 4 }}>Custom Workspace</div>
                <div style={{ fontSize: 13, color: "#8892a4" }}>Monitoring {bookmarks.length} manually selected security incidents.</div>
              </div>
              <button 
                style={{ ...styles.pdfBtn, opacity: bookmarks.length === 0 ? 0.5 : 1, display: "flex", alignItems: "center", gap: 8 }} 
                disabled={bookmarks.length === 0}
                onClick={() => generatePDFReport(alerts.filter(a => bookmarks.includes(a.id)), agentsList)}
              >
                <DocumentArrowDownIcon style={{ width: 14, height: 14 }} /> Export Selection PDF
              </button>
            </div>

            {bookmarks.length > 0 ? (
              <div style={{ overflowX: "auto" }}>
                <table style={styles.table}>
                  <thead>
                    <tr>{["","Alert ID","Time","Severity","Description","Agent","Status"].map(h=>(
                      <th key={h} style={styles.th}>{h}</th>
                    ))}</tr>
                  </thead>
                  <tbody>
                    {alerts.filter(a => bookmarks.includes(a.id)).map(a => (
                      <tr key={a.id} onClick={() => setSelectedAlert(a)}>
                        <td style={styles.td} onClick={(e) => { e.stopPropagation(); toggleBookmark(a.id); }}>
                          <span style={{ cursor: "pointer", display: "flex", alignItems: "center" }}>
                            <StarSolidIcon style={{ width: 16, height: 16, color: "#ffd60a" }} />
                          </span>
                        </td>
                        <td style={styles.td}>{a.id}</td>
                        <td style={styles.td}>{new Date(a.timestamp).toLocaleTimeString()}</td>
                        <td style={styles.td}><span style={styles.badge(a.severity)}>{SEV[a.severity].icon} {a.severity}</span></td>
                        <td style={{ ...styles.td, color: "#b0bec5", fontFamily: "IBM Plex Sans" }}>{a.description}</td>
                        <td style={styles.td}>{a.agent_name}</td>
                        <td style={styles.td}>
                          <span style={{ fontSize: 10, padding: "2px 8px", borderRadius: 4, background: "rgba(255,45,85,0.1)", color: "#ff2d55" }}>{a.status}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div style={{ textAlign: "center", padding: "60px 20px", background: "rgba(0,0,0,0.2)", borderRadius: 12, border: "1px dashed #1a2540" }}>
                <StarSolidIcon style={{ width: 40, height: 40, margin: "0 auto 16px", color: "#1a2540" }} />
                <div style={{ fontSize: 16, color: "#fff", fontWeight: 600, marginBottom: 8 }}>Your workspace is empty</div>
                <div style={{ fontSize: 13, color: "#8892a4" }}>Click the star icon next to any alert in the "Alerts" tab to add it here for monitoring or report generation.</div>
              </div>
            )}
          </div>
        )}

        {/* ── AGENTS TAB ── */}
        {activeTab === "agents" && (
          <div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(280px, 1fr))", gap: 24 }}>
              {agentsList.length > 0 ? (
                agentsList.map(ag => {
                  const agAlerts = alerts.filter(a => a.agent_id === ag.id);
                  return (
                    <div key={ag.id} style={{ ...styles.card, borderLeft: `4px solid ${ag.status === "active" ? "#30d158" : "#4a5568"}` }}>
                      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 16 }}>
                        <div>
                          <div style={{ fontSize: 16, fontWeight: 700, color: "#fff" }}>{ag.name}</div>
                          <div style={{ fontSize: 12, color: "#8892a4", fontFamily: "IBM Plex Mono" }}>ID: {ag.id} | {ag.ip}</div>
                        </div>
                        <div style={{ fontSize: 10, padding: "4px 8px", borderRadius: 4, background: ag.status === "active" ? "rgba(48,209,88,0.15)" : "#1a2540", color: ag.status === "active" ? "#30d158" : "#8892a4", height: "fit-content" }}>
                          {ag.status.toUpperCase()}
                        </div>
                      </div>
                      <div style={{ fontSize: 11, color: "#b0bec5", marginBottom: 12 }}>{ag.os}</div>
                      <div style={{ background: "#0a0e1a", borderRadius: 6, padding: 12 }}>
                        <div style={{ fontSize: 10, color: "#4a5568", textTransform: "uppercase", letterSpacing: 1, marginBottom: 8 }}>Recent Alerts ({agAlerts.length})</div>
                        {agAlerts.slice(0, 3).map(a => (
                          <div key={a.id} style={{ fontSize: 11, color: SEV[a.severity].color, marginBottom: 4 }}>
                            • {a.description}
                          </div>
                        ))}
                      </div>
                      <button style={{ ...styles.pdfBtn, width: "100%", marginTop: 12, fontSize: 10, display: "flex", alignItems: "center", justifyContent: "center", gap: 6 }}
                        onClick={() => generatePDFReport(agAlerts, [ag])}>
                        <DocumentArrowDownIcon style={{ width: 12, height: 12 }} /> Agent Report
                      </button>
                    </div>
                  );
                })
              ) : (
                <div style={{ gridColumn: "1/-1", textAlign: "center", padding: 60, background: "#111827", borderRadius: 12, border: "1px solid #1e2d45" }}>
                  <SignalIcon style={{ width: 48, height: 48, margin: "0 auto 16px", color: "#1e2d45" }} />
                  <div style={{ fontSize: 18, color: "#fff", fontWeight: 700, marginBottom: 8 }}>No Real Agents Connected</div>
                  <div style={{ fontSize: 14, color: "#8892a4" }}>
                    Waiting for data from Wazuh API at 10.70.65.155...
                    {connError && <div style={{ color: "#ff2d55", marginTop: 12, fontWeight: 600 }}>Error: {connError}</div>}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {/* ── REPORTS TAB ── */}
        {activeTab === "reports" && (
          <div>
            <div style={{ ...styles.card, marginBottom: 24 }}>
              <div style={styles.cardTitle}>
                <ClipboardDocumentListIcon style={{ width: 18, height: 18, color: "#ff2d55", marginRight: 8 }} />
                Automated Report Generation
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(3,1fr)", gap: 16 }}>
                {[
                  { title: "Full Security Report", desc: "All alerts, agents, MITRE analysis, executive summary", icon: <ShieldCheckIcon style={{width: 32, height: 32}} />, filter: filteredAlerts },
                  { title: "Critical Alerts Only", desc: "Focus on critical and high severity incidents only", icon: <BoltIcon style={{width: 32, height: 32, color: "#ff2d55"}} />, filter: filteredAlerts.filter(a=>a.severity==="critical"||a.severity==="high") },
                  { title: "Threat Intelligence", desc: "Source IPs, attack patterns, MITRE coverage", icon: <CpuChipIcon style={{width: 32, height: 32, color: "#00d9ff"}} />, filter: filteredAlerts },
                ].map((r, i) => (
                  <div key={i} style={{ background: "#080d1a", border: "1px solid #1a2540", borderRadius: 10, padding: 20 }}>
                    <div style={{ fontSize: 32, marginBottom: 12 }}>{r.icon}</div>
                    <div style={{ fontSize: 14, fontWeight: 700, color: "#fff", marginBottom: 8 }}>{r.title}</div>
                    <div style={{ fontSize: 12, color: "#8892a4", marginBottom: 16, lineHeight: 1.6 }}>{r.desc}</div>
                    <div style={{ fontSize: 11, color: "#4a5568", fontFamily: "IBM Plex Mono", marginBottom: 16 }}>{r.filter.length} events included</div>
                    <button style={{ ...styles.pdfBtn, width: "100%", display: "flex", alignItems: "center", justifyContent: "center", gap: 8 }} onClick={() => generatePDFReport(r.filter, agentsList)}>
                      Generate PDF <DocumentArrowDownIcon style={{ width: 14, height: 14 }} />
                    </button>
                  </div>
                ))}
              </div>
            </div>

            <div style={{ ...styles.card, marginBottom: 24 }}>
              <div style={styles.cardTitle}>
                <CalendarDaysIcon style={{ width: 18, height: 18, color: "#00d9ff", marginRight: 8 }} />
                Structured SIEM Reports (Backend Generated)
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(2,1fr)", gap: 16 }}>
                {[
                  { title: "Weekly SIEM Report", desc: "Comprehensive analysis of security events over the last 7 days including trends and recommendations.", icon: <ChartBarIcon style={{width: 48, height: 48}} />, url: `${API_BASE}/api/reports/weekly` },
                  { title: "Monthly SIEM Report", desc: "Executive level monthly summary with incident distribution, daily trends, and strategic recommendations.", icon: <PresentationChartLineIcon style={{width: 48, height: 48}} />, url: `${API_BASE}/api/reports/monthly` },
                ].map((r, i) => (
                  <div key={i} style={{ background: "#080d1a", border: "1px solid #1a2540", borderRadius: 10, padding: 24, display: "flex", gap: 20, alignItems: "center" }}>
                    <div style={{ fontSize: 48 }}>{r.icon}</div>
                    <div style={{ flex: 1 }}>
                      <div style={{ fontSize: 16, fontWeight: 700, color: "#fff", marginBottom: 8 }}>{r.title}</div>
                      <div style={{ fontSize: 12, color: "#8892a4", marginBottom: 16, lineHeight: 1.6 }}>{r.desc}</div>
                      <button style={{ ...styles.pdfBtn, width: "fit-content", padding: "10px 24px", display: "flex", alignItems: "center", gap: 8 }} 
                        onClick={() => window.open(r.url, "_blank")}>
                        Download PDF <DocumentArrowDownIcon style={{ width: 14, height: 14 }} />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div style={styles.card}>
              <div style={styles.cardTitle}>
                <ChartBarIcon style={{ width: 18, height: 18, color: "#30d158", marginRight: 8 }} />
                Report Statistics
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(4,1fr)", gap: 16 }}>
                {[
                  { label: "Total Alerts", value: filteredAlerts.length, color: "#7b96c0" },
                  { label: "Open Cases", value: filteredAlerts.filter(a=>a.status==="open").length, color: "#ff2d55" },
                  { label: "Resolved", value: filteredAlerts.filter(a=>a.status==="resolved").length, color: "#30d158" },
                  { label: "Active Agents", value: agentsList.filter(a=>a.status==="active").length, color: "#ffd60a" },
                ].map((s, i) => (
                  <div key={i} style={{ background: "#080d1a", borderRadius: 8, padding: "16px 20px", border: "1px solid #1a2540" }}>
                    <div style={{ fontSize: 32, fontWeight: 700, color: s.color, fontFamily: "IBM Plex Mono" }}>{s.value}</div>
                    <div style={{ fontSize: 10, letterSpacing: 2, color: "#8892a4", textTransform: "uppercase", marginTop: 4 }}>{s.label}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* ── ML ANOMALY TAB ── */}
        {activeTab === "ml" && (
          <div>
            {/* ML Status Banner */}
            <div style={{ ...styles.card, marginBottom: 20, display: "flex", alignItems: "center", justifyContent: "space-between", padding: "14px 20px" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                <div style={{ width: 10, height: 10, borderRadius: "50%", background: mlModelLoaded ? "#30d158" : "#ff2d55", boxShadow: mlModelLoaded ? "0 0 8px #30d158" : "0 0 8px #ff2d55" }} />
                <span style={{ fontSize: 12, color: mlModelLoaded ? "#30d158" : "#ff2d55", fontWeight: 700, letterSpacing: 1 }}>
                  ML ENGINE: {mlModelLoaded ? "ONLINE" : "OFFLINE"}
                </span>
                <span style={{ fontSize: 11, color: "#4a5568", fontFamily: "IBM Plex Mono" }}>Isolation Forest + SHAP Explainability</span>
              </div>
              <button
                style={{ ...styles.pdfBtn, fontSize: 10, padding: "5px 14px", opacity: mlLoading ? 0.5 : 1 }}
                onClick={fetchMlData}
                disabled={mlLoading}
              >
                {mlLoading ? "Loading..." : "Refresh"}
              </button>
            </div>

            {/* ML Stats Cards */}
            <div style={styles.grid4}>
              {[
                { label: "Anomalies Detected", value: mlStats.total_anomalies, color: "#ff2d55" },
                { label: "Critical Rule Strikes", value: mlStats.critical_strikes, color: "#ff6b35" },
                { label: "Unique Malicious IPs", value: mlStats.unique_ips, color: "#ffd60a" },
                { label: "Model Status", value: mlModelLoaded ? "Active" : "Offline", color: mlModelLoaded ? "#30d158" : "#ff2d55" },
              ].map((s, i) => (
                <div key={i} style={{ ...styles.card, position: "relative", overflow: "hidden" }}>
                  <div style={{ position: "absolute", top: 0, right: 0, width: 50, height: 50, background: s.color, opacity: 0.06, borderRadius: "0 12px 0 50px" }} />
                  <div style={{ fontSize: 36, fontWeight: 700, color: s.color, fontFamily: "'IBM Plex Mono',monospace", lineHeight: 1, marginTop: 12 }}>{s.value}</div>
                  <div style={{ fontSize: 10, letterSpacing: 3, color: "#8892a4", textTransform: "uppercase", marginTop: 8 }}>{s.label}</div>
                </div>
              ))}
            </div>

            <div style={{ ...styles.grid2, marginTop: 24 }}>
              {/* Rule Level Breakdown Chart */}
              <div style={styles.card}>
                <div style={styles.cardTitle}>Anomalies by Rule Level</div>
                {Object.keys(mlStats.rule_level_breakdown).length > 0 ? (
                  <div>
                    {Object.entries(mlStats.rule_level_breakdown)
                      .sort((a, b) => parseInt(b[0]) - parseInt(a[0]))
                      .map(([level, count]) => {
                        const maxCount = Math.max(...Object.values(mlStats.rule_level_breakdown), 1);
                        const intensity = parseInt(level) > 10 ? 1 : parseInt(level) > 6 ? 0.6 : 0.3;
                        return (
                          <div key={level} style={{ display: "flex", alignItems: "center", marginBottom: 10, gap: 10 }}>
                            <span style={{ fontSize: 11, color: "#8892a4", fontFamily: "IBM Plex Mono", width: 55 }}>Level {level}</span>
                            <div style={{ flex: 1, height: 22, background: "#1a2540", borderRadius: 4, overflow: "hidden" }}>
                              <div style={{
                                height: "100%",
                                width: `${(count / maxCount) * 100}%`,
                                background: `rgba(255,${Math.round(150 - intensity * 105)},${Math.round(85 - intensity * 50)},${0.6 + intensity * 0.4})`,
                                borderRadius: 4,
                                transition: "width 0.5s ease",
                                display: "flex", alignItems: "center", justifyContent: "flex-end", paddingRight: 8,
                              }}>
                                <span style={{ fontSize: 10, color: "#fff", fontFamily: "IBM Plex Mono", fontWeight: 700 }}>{count}</span>
                              </div>
                            </div>
                          </div>
                        );
                      })}
                  </div>
                ) : (
                  <div style={{ fontSize: 12, color: "#4a5568", fontStyle: "italic", padding: 20, textAlign: "center" }}>No anomaly data yet. Listening for security events...</div>
                )}
              </div>

              {/* How it Works */}
              <div style={styles.card}>
                <div style={styles.cardTitle}>How ML Detection Works</div>
                {[
                  { step: "1", title: "Feature Extraction", desc: "Wazuh alerts are parsed for temporal patterns, rule levels, source IPs, and user behavior." },
                  { step: "2", title: "Isolation Forest", desc: "An unsupervised model trained on normal alert baselines isolates statistically anomalous patterns." },
                  { step: "3", title: "SHAP Explainability", desc: "Each anomaly is explained with feature contributions so analysts know WHY it was flagged." },
                  { step: "4", title: "Automated Triage", desc: "Results are scored, ranked, and displayed in real-time for SOC analyst review." },
                ].map(item => (
                  <div key={item.step} style={{ display: "flex", gap: 12, marginBottom: 16, alignItems: "flex-start" }}>
                    <div style={{
                      width: 28, height: 28, borderRadius: "50%", display: "flex", alignItems: "center", justifyContent: "center",
                      background: "linear-gradient(135deg,#ff2d55,#ff6b35)", fontSize: 12, fontWeight: 700, color: "#fff", flexShrink: 0
                    }}>{item.step}</div>
                    <div>
                      <div style={{ fontSize: 13, fontWeight: 700, color: "#e0e6f0", marginBottom: 2 }}>{item.title}</div>
                      <div style={{ fontSize: 11, color: "#8892a4", lineHeight: 1.6 }}>{item.desc}</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Live Anomaly Feed Table */}
            <div style={{ ...styles.card, marginTop: 24 }}>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 16 }}>
                <div style={styles.cardTitle}>
                  <BellAlertIcon style={{ width: 18, height: 18, color: "#ff2d55", marginRight: 8 }} />
                  Live ML Incident Feed — {mlAnomalies.length} Anomalies
                </div>
              </div>
              {mlAnomalies.length > 0 ? (
                <div style={{ overflowX: "auto" }}>
                  <table style={styles.table}>
                    <thead>
                      <tr>
                        {["#", "Timestamp", "Rule Level", "Description", "Source IP", "User", "Anomaly Score", "ML Explanation"].map(h => (
                          <th key={h} style={styles.th}>{h}</th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {mlAnomalies.slice(0, 50).map((a, i) => (
                        <tr key={i}>
                          <td style={styles.td}>{i + 1}</td>
                          <td style={styles.td}>{a.timestamp}</td>
                          <td style={styles.td}>
                            <span style={{
                              display: "inline-block", padding: "2px 8px", borderRadius: 4, fontSize: 10, fontWeight: 700, letterSpacing: 1,
                              background: a.rule_level > 10 ? "rgba(255,45,85,0.15)" : a.rule_level > 6 ? "rgba(255,107,53,0.15)" : "rgba(255,214,10,0.15)",
                              color: a.rule_level > 10 ? "#ff2d55" : a.rule_level > 6 ? "#ff6b35" : "#ffd60a",
                            }}>{a.rule_level}</span>
                          </td>
                          <td style={{ ...styles.td, maxWidth: 200, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", color: "#b0bec5", fontFamily: "IBM Plex Sans" }}>{a.rule_description}</td>
                          <td style={{ ...styles.td, color: "#7b96c0" }}>{a.src_ip}</td>
                          <td style={styles.td}>{a.user}</td>
                          <td style={styles.td}>
                            <span style={{
                              fontFamily: "IBM Plex Mono", fontWeight: 700, fontSize: 12,
                              color: a.anomaly_score < -0.3 ? "#ff2d55" : a.anomaly_score < 0 ? "#ff6b35" : "#ffd60a",
                            }}>{a.anomaly_score}</span>
                          </td>
                          <td style={{ ...styles.td, fontSize: 10, color: "#8892a4", maxWidth: 280, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{a.explanation}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div style={{ textAlign: "center", padding: 40 }}>
                  <div style={{ fontSize: 14, color: "#8892a4", marginBottom: 8 }}>Analysis Pending</div>
                  <div style={{ fontSize: 12, color: "#4a5568", lineHeight: 1.6 }}>
                    No anomalies identified in recent traffic.<br/>
                    Configure your Wazuh Manager to send alerts to <span style={{ fontFamily: "IBM Plex Mono", color: "#7b96c0" }}>http://&lt;backend-ip&gt;:5000/ml/analyze</span>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>

    {/* ALERT DETAIL MODAL */}
      {selectedAlert && (
        <div style={styles.modal} onClick={() => setSelectedAlert(null)}>
          <div style={styles.modalBox} onClick={e => e.stopPropagation()}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 20 }}>
              <div>
                <span style={styles.badge(selectedAlert?.severity || "low")}>{SEV[selectedAlert?.severity || "low"]?.icon} {(selectedAlert?.severity || "low").toUpperCase()}</span>
                <div style={{ fontSize: 18, fontWeight: 700, color: "#fff", marginTop: 8 }}>{selectedAlert?.description || "No Description"}</div>
              </div>
              <button onClick={() => setSelectedAlert(null)} style={{ background: "transparent", border: "none", color: "#8892a4", cursor: "pointer", display: "flex", alignItems: "center" }}>
                <XMarkIcon style={{ width: 24, height: 24 }} />
              </button>
            </div>
            {[
              ["Alert ID", selectedAlert.id],
              ["Timestamp", new Date(selectedAlert.timestamp).toLocaleString()],
              ["Rule ID", selectedAlert.rule_id],
              ["Agent", `${selectedAlert.agent_name} (${selectedAlert.agent_ip})`],
              ["Source IP", selectedAlert.src_ip],
              ["MITRE Tactic", selectedAlert.mitre_tactic],
              ["Occurrences", selectedAlert.count],
              ["Status", selectedAlert.status],
            ].map(([k, v]) => (
              <div key={k} style={{ display: "flex", justifyContent: "space-between", padding: "10px 0", borderBottom: "1px solid #1a2540" }}>
                <span style={{ fontSize: 11, color: "#8892a4", letterSpacing: 1 }}>{k.toUpperCase()}</span>
                <span style={{ fontSize: 12, color: "#e0e6f0", fontFamily: "IBM Plex Mono" }}>{v}</span>
              </div>
            ))}
            <div style={{ display: "flex", gap: 10, marginTop: 24, borderTop: "1px solid #1a2540", paddingTop: 20 }}>
              <button 
                style={{ ...styles.pdfBtn, flex: 1, background: bookmarks.includes(selectedAlert.id) ? "rgba(255,214,10,0.2)" : "rgba(255,255,255,0.05)", border: `1px solid ${bookmarks.includes(selectedAlert.id) ? "#ffd60a33" : "rgba(255,255,255,0.1)"}`, color: bookmarks.includes(selectedAlert.id) ? "#ffd60a" : "#fff", display: "flex", alignItems: "center", justifyContent: "center", gap: 6 }} 
                onClick={() => toggleBookmark(selectedAlert.id)}
              >
                {bookmarks.includes(selectedAlert.id) ? 
                  <><StarFilledIcon style={{ width: 14, height: 14, color: "#ffd60a" }} /> Saved to Custom</> : 
                  <><StarOutlineIcon style={{ width: 14, height: 14 }} /> Add to Custom</>
                }
              </button>
              <button 
                style={{ flex: 1, padding: "8px 16px", borderRadius: 8, background: "rgba(10,132,255,0.15)", color: "#0a84ff", border: "1px solid rgba(10,132,255,0.3)", cursor: "pointer", fontSize: 11, fontWeight: 700, display: "flex", alignItems: "center", justifyContent: "center", gap: 6 }} 
                onClick={() => { createTicket(selectedAlert); setSelectedAlert(null); }}
              >
                <TicketIcon style={{ width: 14, height: 14 }} />
                Raise a Ticket
              </button>
              <button 
                style={{ flex: 1, padding: "8px 16px", borderRadius: 8, background: "rgba(255,255,255,0.02)", border: "1px solid #1a2540", color: "#8892a4", cursor: "pointer", fontSize: 11 }} 
                onClick={() => setSelectedAlert(null)}
              >
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}

      {/* CONFIG MODAL */}
      {showConfig && (
        <div style={styles.modal} onClick={() => setShowConfig(false)}>
          <div style={styles.modalBox} onClick={e => e.stopPropagation()}>
            <div style={{ fontSize: 16, fontWeight: 700, color: "#fff", marginBottom: 20 }}>Wazuh Connection Configuration</div>
            {[
              ["API Host", "host", "https://wazuh.local:55000"],
              ["Username", "user", "wazuh-admin"],
              ["Password", "pass", "••••••••"],
            ].map(([label, key, placeholder]) => (
              <div key={key} style={{ marginBottom: 16 }}>
                <div style={{ fontSize: 10, letterSpacing: 2, color: "#8892a4", marginBottom: 6 }}>{label.toUpperCase()}</div>
                <input style={{ ...styles.searchBox, width: "100%", padding: "10px 14px" }}
                  type={key === "pass" ? "password" : "text"}
                  placeholder={placeholder}
                  value={wazuhConfig[key] || ""}
                  onChange={e => setWazuhConfig(prev => ({ ...prev, [key]: e.target.value }))}
                />
              </div>
            ))}
            <div style={{ background: "rgba(48,209,88,0.08)", border: "1px solid rgba(48,209,88,0.2)", borderRadius: 8, padding: 12, marginBottom: 16 }}>
              <div style={{ fontSize: 11, color: "#30d158", display: "flex", alignItems: "center", gap: 6 }}>
                <InformationCircleIcon style={{ width: 14, height: 14 }} /> Demo Mode Active
              </div>
              <div style={{ fontSize: 11, color: "#8892a4", marginTop: 4, lineHeight: 1.6 }}>
                Currently using simulated data. Connect to a real Wazuh API instance to receive live security alerts. Alerts auto-refresh every 4 seconds in demo mode.
              </div>
            </div>
            <div style={{ display: "flex", gap: 10 }}>
              <button style={{ ...styles.pdfBtn, flex: 1 }} onClick={() => { setWazuhConfig(p=>({...p,connected:true})); setShowConfig(false); }}>
                Connect to Wazuh
              </button>
              <button style={{ flex: 1, padding: "6px 16px", borderRadius: 6, border: "1px solid #1a2540", background: "transparent", color: "#8892a4", cursor: "pointer", fontSize: 11 }} onClick={() => setShowConfig(false)}>
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}
      {/* DEBUG MODAL */}
      {showDebug && (
        <div style={styles.modal} onClick={() => setShowDebug(false)}>
          <div style={{ ...styles.modalBox, maxWidth: 800 }} onClick={e => e.stopPropagation()}>
            <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 20 }}>
              <div style={{ fontSize: 18, fontWeight: 700, color: "#fff" }}>System Diagnostics Engine</div>
              <button onClick={() => setShowDebug(false)} style={{ background: "transparent", border: "none", color: "#8892a4", cursor: "pointer", display: "flex", alignItems: "center" }}>
                <XMarkIcon style={{ width: 20, height: 20 }} />
              </button>
            </div>
            
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 20, marginBottom: 24 }}>
              <div style={{ background: "rgba(0,0,0,0.2)", padding: 16, borderRadius: 12 }}>
                <div style={{ fontSize: 10, color: "#8892a4", letterSpacing: 2, marginBottom: 8 }}>BACKEND STATUS</div>
                <div style={{ fontSize: 24, fontWeight: 700, color: debugData?.status === "online" ? "#30d158" : "#ff453a" }}>{debugData?.status?.toUpperCase() || "LOADING..." }</div>
              </div>
              <div style={{ background: "rgba(0,0,0,0.2)", padding: 16, borderRadius: 12 }}>
                <div style={{ fontSize: 10, color: "#8892a4", letterSpacing: 2, marginBottom: 8 }}>ALERTS SOURCE RATIO</div>
                <div style={{ fontSize: 18, fontWeight: 700, color: "#fff" }}>
                   <span style={{ color: "#0a84ff" }}>{debugData?.manager_logs_count || 0}</span> SYS / <span style={{ color: "#30d158" }}>{debugData?.webhook_alerts_count || 0}</span> SEC
                </div>
              </div>
            </div>

            <div style={{ fontSize: 10, color: "#8892a4", letterSpacing: 2, marginBottom: 12 }}>RECENT RAW WEBHOOKS (LAST 10)</div>
            <div style={{ background: "#050810", padding: 16, borderRadius: 12, maxHeight: 300, overflowY: "auto", border: "1px solid #1a2540" }}>
              {debugData?.last_raw_webhooks?.length > 0 ? (
                debugData.last_raw_webhooks.map((line, idx) => (
                  <div key={idx} style={{ fontSize: 11, fontFamily: "IBM Plex Mono", color: "#30d158", marginBottom: 4, borderBottom: "1px solid #0d1320", paddingBottom: 4 }}>
                    {line}
                  </div>
                ))
              ) : (
                <div style={{ color: "#4a5568", fontSize: 12, textAlign: "center", padding: 20 }}>
                  No incoming webhook calls detected yet.<br/>
                  <div style={{ marginTop: 10, color: "#8892a4" }}>
                    <b>Important:</b> To see <u>Agent Alerts</u> (Registry/Process changes), your Wazuh Manager must be configured to forward them.<br/>
                    Edit <code>/var/ossec/etc/ossec.conf</code> and ensure <code>&lt;level&gt;</code> is <b>3</b> in your integration block.
                  </div>
                </div>
              )}
            </div>

            <button style={{ ...styles.pdfBtn, width: "100%", marginTop: 24 }} onClick={() => setShowDebug(false)}>Close Diagnostics</button>
          </div>
        </div>
      )}

      {/* TICKET DETAIL MODAL */}
      {activeTicket && (
        <div style={styles.modal} onClick={() => setActiveTicket(null)}>
          <div style={{ ...styles.modalBox, maxWidth: 900, minHeight: 600, display: "flex", flexDirection: "column" }} onClick={e => e.stopPropagation()}>
             <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 24 }}>
                <div>
                   <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                        <span style={{ fontSize: 18, fontWeight: 800, color: "#fff" }}>{activeTicket.id || "N/A"}</span>
                        <span style={styles.badge(activeTicket.severity || "medium")}>{(activeTicket.severity || "medium").toUpperCase()}</span>
                        <span style={{ fontSize: 10, background: "rgba(255,255,255,0.05)", padding: "2px 8px", borderRadius: 4, color: "#8892a4" }}>{(activeTicket.status || "open").toUpperCase()}</span>
                   </div>
                   <div style={{ fontSize: 12, color: "#4a5568", marginTop: 4 }}>Created by System · Assigned to {activeTicket.assigned_to || "Unassigned"}</div>
                </div>
                <button onClick={() => setActiveTicket(null)} style={{ background: "transparent", border: "none", color: "#8892a4", cursor: "pointer", display: "flex", alignItems: "center" }}>
                  <XMarkIcon style={{ width: 20, height: 20 }} />
                </button>
             </div>

             <div style={{ display: "grid", gridTemplateColumns: "1.5fr 1fr", gap: 32, flex: 1, overflow: "hidden" }}>
                {/* Left side: Investigation Details */}
                <div style={{ overflowY: "auto", paddingRight: 10 }}>
                    <div style={{ marginBottom: 24 }}>
                        <div style={{ fontSize: 10, color: "#0a84ff", letterSpacing: 2, marginBottom: 12, fontWeight: 700 }}>INVESTIGATION CONTEXT</div>
                        <div style={{ background: "rgba(0,0,0,0.2)", padding: 16, borderRadius: 12, border: "1px solid #1a2540" }}>
                            <div style={{ fontSize: 14, color: "#fff", marginBottom: 8, fontWeight: 600 }}>{activeTicket.description}</div>
                            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
                                <div>
                                    <div style={{ fontSize: 9, color: "#4a5568" }}>SOURCE IP</div>
                                    <div style={{ fontSize: 12, color: "#e0e6f0", fontFamily: "IBM Plex Mono" }}>{activeTicket.source_ip}</div>
                                </div>
                                <div>
                                    <div style={{ fontSize: 9, color: "#4a5568" }}>MITRE TACTIC</div>
                                    <div style={{ fontSize: 12, color: "#e0e6f0", fontFamily: "IBM Plex Mono" }}>{activeTicket.details?.mitre_tactic || "N/A"}</div>
                                </div>
                            </div>
                        </div>
                    </div>

                    <div style={{ marginBottom: 24 }}>
                        <div style={{ fontSize: 10, color: "#0a84ff", letterSpacing: 2, marginBottom: 12, fontWeight: 700 }}>COLLABORATION HUB</div>
                        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                            {activeTicket.comments?.length > 0 ? activeTicket.comments.map((c, i) => (
                                <div key={i} style={{ background: "rgba(255,255,255,0.02)", padding: 12, borderRadius: 8, borderLeft: "2px solid #0a84ff" }}>
                                    <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
                                        <span style={{ fontSize: 11, fontWeight: 700, color: "#0a84ff" }}>{c.user}</span>
                                        <span style={{ fontSize: 9, color: "#4a5568" }}>{new Date(c.ts).toLocaleString()}</span>
                                    </div>
                                    <div style={{ fontSize: 12, color: "#e0e6f0", lineHeight: 1.5 }}>{c.text}</div>
                                </div>
                            )) : (
                                <div style={{ textAlign: "center", padding: 20, color: "#4a5568", fontSize: 11 }}>No comments yet. Start the investigation.</div>
                            )}
                            <div style={{ marginTop: 8, display: "flex", gap: 8 }}>
                                <input id="comment-input" style={{ ...styles.searchBox, flex: 1 }} placeholder="Enter forensic notes or next steps..." onKeyDown={(e) => {
                                    if(e.key === 'Enter') {
                                        const val = e.target.value;
                                        if(!val) return;
                                        fetch(`${API_BASE}/api/tickets/comment`, {
                                            method: "POST",
                                            headers: {"Content-Type":"application/json"},
                                            body: JSON.stringify({id: activeTicket.id, comment: val, user: "Brijesh Upadhyay"})
                                        }).then(() => { e.target.value = ''; fetchTickets(); setActiveTicket(p => ({...p, comments: [...(p.comments||[]), {ts: new Date().toISOString(), user: "Brijesh Upadhyay", text: val}]})) });
                                    }
                                }} />
                                <button style={styles.pdfBtn} onClick={() => {
                                     const el = document.getElementById("comment-input");
                                     const val = el.value;
                                     if(!val) return;
                                     fetch(`${API_BASE}/api/tickets/comment`, {
                                            method: "POST",
                                            headers: {"Content-Type":"application/json"},
                                            body: JSON.stringify({id: activeTicket.id, comment: val, user: "Brijesh Upadhyay"})
                                        }).then(() => { el.value = ''; fetchTickets(); setActiveTicket(p => ({...p, comments: [...(p.comments||[]), {ts: new Date().toISOString(), user: "Brijesh Upadhyay", text: val}]})) });
                                }}>POST</button>
                            </div>
                        </div>
                    </div>
                </div>

                {/* Right side: Timeline and Lifecycle */}
                <div style={{ background: "rgba(13,19,32,0.4)", borderRadius: 12, padding: 16, border: "1px solid #1a2540", display: "flex", flexDirection: "column" }}>
                    <div style={{ fontSize: 10, color: "#0a84ff", letterSpacing: 2, marginBottom: 16, fontWeight: 700 }}>LIFECYCLE MANAGEMENT</div>
                    <div style={{ display: "flex", flexDirection: "column", gap: 12, marginBottom: 32 }}>
                        <div>
                            <div style={{ fontSize: 9, color: "#4a5568", marginBottom: 6 }}>UPDATE STATUS</div>
                            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                                {["open", "in_progress", "escalated", "resolved"].map(s => (
                                    <button 
                                        key={s} 
                                        onClick={() => updateTicket(activeTicket.id, {status: s})}
                                        style={{ fontSize: 9, padding: "4px 8px", borderRadius: 4, cursor: "pointer", 
                                                border: activeTicket.status === s ? "1px solid #ff2d55" : "1px solid #1a2540",
                                                background: activeTicket.status === s ? "rgba(255,45,85,0.1)" : "transparent",
                                                color: activeTicket.status === s ? "#ff2d55" : "#8892a4" }}
                                    >{s.toUpperCase()}</button>
                                ))}
                            </div>
                        </div>
                        <div>
                            <div style={{ fontSize: 9, color: "#4a5568", marginBottom: 6 }}>RE-ASSIGN ANALYST</div>
                            <select 
                                style={{ ...styles.searchBox, width: "100%", fontSize: 11 }}
                                value={activeTicket.assigned_to}
                                onChange={(e) => updateTicket(activeTicket.id, {assigned_to: e.target.value})}
                            >
                                <option value="Brijesh Upadhyay">Brijesh Upadhyay</option>
                                <option value="Sarah Chen">Sarah Chen</option>
                                <option value="Marcus Thorne">Marcus Thorne</option>
                            </select>
                        </div>
                    </div>

                    <div style={{ flex: 1, overflowY: "auto" }}>
                        <div style={{ fontSize: 10, color: "#0a84ff", letterSpacing: 2, marginBottom: 16, fontWeight: 700 }}>ACTIVITY LOG</div>
                        <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
                            {activeTicket.timeline?.map((ev, i) => (
                                <div key={i} style={{ position: "relative", paddingLeft: 16, borderLeft: "1px solid #1a2540" }}>
                                    <div style={{ position: "absolute", left: -4, top: 4, width: 8, height: 8, borderRadius: "50%", background: "#0a84ff" }} />
                                    <div style={{ fontSize: 11, color: "#fff", fontWeight: 600 }}>{ev.action}</div>
                                    <div style={{ fontSize: 9, color: "#4a5568" }}>{new Date(ev.ts).toLocaleString()} · {ev.user}</div>
                                </div>
                            ))}
                        </div>
                    </div>
                </div>
             </div>
          </div>
        </div>
      )}

      {/* RAISE MANUAL INCIDENT MODAL */}
      {showManualTicket && (
        <div style={styles.modal} onClick={() => setShowManualTicket(false)}>
          <div style={{ ...styles.modalBox, maxWidth: 500 }} onClick={e => e.stopPropagation()}>
            <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 20 }}>
              <div style={{ fontSize: 18, fontWeight: 700, color: "#fff" }}>Raise Manual Incident</div>
              <button onClick={() => setShowManualTicket(false)} style={{ background: "transparent", border: "none", color: "#8892a4", fontSize: 20, cursor: "pointer", display: "flex", alignItems: "center" }}>
                <XMarkIcon style={{ width: 24, height: 24 }} />
              </button>
            </div>
            
            <form onSubmit={async (e) => {
                e.preventDefault();
                const formData = new FormData(e.target);
                const payload = {
                    type: "Manual Entry",
                    description: formData.get("desc"),
                    severity: formData.get("sev"),
                    assigned_to: formData.get("assign"),
                    user: "Brijesh Upadhyay"
                };
                try {
                    const res = await fetch(`${API_BASE}/api/tickets/create`, {
                        method: "POST",
                        headers: {"Content-Type":"application/json"},
                        body: JSON.stringify(payload)
                    });
                    if (res.ok) {
                        setShowManualTicket(false);
                        fetchTickets();
                        setNotifications([{ id: Date.now(), title: "Manual Ticket", msg: "Incident raised successfully.", type: "success" }, ...notifications].slice(0, 5));
                    }
                } catch (err) { console.error(err); }
            }}>
                <div style={{ marginBottom: 16 }}>
                    <div style={{ fontSize: 10, color: "#8892a4", letterSpacing: 1, marginBottom: 8 }}>INCIDENT DESCRIPTION</div>
                    <textarea name="desc" required style={{ ...styles.searchBox, width: "100%", height: 100, padding: 12 }} placeholder="Detail the observed anomaly or incident..." />
                </div>
                
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, marginBottom: 24 }}>
                    <div>
                        <div style={{ fontSize: 10, color: "#8892a4", letterSpacing: 1, marginBottom: 8 }}>SEVERITY</div>
                        <select name="sev" style={{ ...styles.searchBox, width: "100%", fontSize: 12 }}>
                            <option value="low">LOW</option>
                            <option value="medium">MEDIUM</option>
                            <option value="high">HIGH</option>
                            <option value="critical">CRITICAL</option>
                        </select>
                    </div>
                    <div>
                        <div style={{ fontSize: 10, color: "#8892a4", letterSpacing: 1, marginBottom: 8 }}>ASSIGN ANALYST</div>
                        <select name="assign" style={{ ...styles.searchBox, width: "100%", fontSize: 12 }}>
                            <option value="Brijesh Upadhyay">Brijesh Upadhyay</option>
                            <option value="Sarah Chen">Sarah Chen</option>
                            <option value="Marcus Thorne">Marcus Thorne</option>
                        </select>
                    </div>
                </div>

                <div style={{ display: "flex", gap: 10 }}>
                    <button type="submit" style={{ ...styles.pdfBtn, flex: 1, background: "linear-gradient(135deg, #00d9ff, #0a84ff)", border: "none" }}>DRAFT INCIDENT</button>
                    <button type="button" onClick={() => setShowManualTicket(false)} style={{ flex: 1, padding: "8px 16px", borderRadius: 8, background: "transparent", border: "1px solid #1a2540", color: "#8892a4", cursor: "pointer", fontSize: 11 }}>Cancel</button>
                </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
