import { useState, useEffect, useRef } from "react";
import { fetchAlerts, fetchAgents, downloadReport as apiDownloadReport } from "./services/api";

// ─── SEVERITY CONFIG ─────────────────────────────────────────────────────────
const SEV = {
  critical: { color: "#ff2d55", bg: "rgba(255,45,85,0.12)", label: "CRITICAL", icon: "🔴" },
  high:     { color: "#ff6b35", bg: "rgba(255,107,53,0.12)", label: "HIGH",     icon: "🟠" },
  medium:   { color: "#ffd60a", bg: "rgba(255,214,10,0.12)", label: "MEDIUM",   icon: "🟡" },
  low:      { color: "#30d158", bg: "rgba(48,209,88,0.12)",  label: "LOW",      icon: "🟢" },
};

const SEVERITIES = ["critical", "high", "medium", "low"];

// Agents will be computed dynamically from alerts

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

// ─── MAIN APP ─────────────────────────────────────────────────────────────────
export default function WazuhSOC() {
  const [alerts, setAlerts] = useState([]);
  const [activeTab, setActiveTab] = useState("dashboard");
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [filterSev, setFilterSev] = useState("all");
  const [filterStatus, setFilterStatus] = useState("all");
  const [search, setSearch] = useState("");
  const [liveMode, setLiveMode] = useState(true);
  const [backendStatus, setBackendStatus] = useState("connecting");
  const [notifications, setNotifications] = useState([]);
  const [showConfig, setShowConfig] = useState(false);
  const fetchedIds = useRef(new Set());
  const [agents, setAgents] = useState([]);
  const envToken = import.meta.env.VITE_WAZUH_TOKEN;
  const initialToken = localStorage.getItem("wazuhToken") || envToken || "";
  const [wazuhToken, setWazuhToken] = useState(initialToken);
  const [showTokenModal, setShowTokenModal] = useState(!initialToken);
  const [tempTokenInput, setTempTokenInput] = useState("");

  // Backend Integration
  const fetchFromBackend = async () => {
    if (!wazuhToken) {
      setBackendStatus("disconnected");
      setShowTokenModal(true);
      return;
    }
    try {
      const [alertsRes, agentsRes] = await Promise.all([
          fetchAlerts(200, wazuhToken),
          fetchAgents(wazuhToken)
      ]);
      
      setBackendStatus(alertsRes.status); // "connected" or "mock"
      const newAlerts = alertsRes.data || [];
      const newAgents = agentsRes.data || [];
      
      setAgents(newAgents.map(ag => ({
          id: ag.id,
          name: ag.name,
          ip: ag.ip,
          os: ag.os,
          status: ag.status
      })));
      
      if (newAlerts && newAlerts.length > 0) {
          // Identify newly fetched alerts for notifications
          const incomingIds = new Set(newAlerts.map(a => a.id));
          const actualNew = newAlerts.filter(a => !fetchedIds.current.has(a.id) && (a.severity === "critical" || a.severity === "high"));
          
          if (actualNew.length > 0 && alerts.length > 0) {
              const notifs = actualNew.slice(0, 3).map(a => ({ id: Date.now() + Math.random(), alert: a }));
              setNotifications(prev => [...notifs, ...prev].slice(0, 5));
              setTimeout(() => setNotifications(prev => prev.filter(n => !notifs.includes(n))), 6000);
          }
          
          fetchedIds.current = incomingIds;
          setAlerts(newAlerts);
      } else if (newAlerts.length === 0) {
          setAlerts([]);
      }
    } catch (err) {
      setBackendStatus("disconnected");
      if (err.response && err.response.status === 401) {
        setShowTokenModal(true);
      }
    }
  };

  useEffect(() => {
    fetchFromBackend();
    if (!liveMode) return;
    const interval = setInterval(fetchFromBackend, 5000);
    return () => clearInterval(interval);
  }, [liveMode]);

  const filteredAlerts = alerts.filter(a => {
    if (filterSev !== "all" && a.severity !== filterSev) return false;
    if (filterStatus !== "all" && a.status !== filterStatus && !(filterStatus === "open" && (!a.status || a.status === "open"))) return false;
    if (search && !a.description.toLowerCase().includes(search.toLowerCase()) &&
        !a.agent_name.toLowerCase().includes(search.toLowerCase()) &&
        !(a.src_ip && a.src_ip.includes(search)) && !a.id.includes(search)) return false;
    return true;
  });

  const counts = SEVERITIES.reduce((acc, s) => ({ ...acc, [s]: alerts.filter(a => a.severity === s).length }), {});
  const hourlyData = Array.from({ length: 24 }, (_, i) => {
    const h = new Date(); h.setHours(h.getHours() - (23 - i), 0, 0, 0);
    const next = new Date(h); next.setHours(next.getHours() + 1);
    return alerts.filter(a => { const t = new Date(a.timestamp); return t >= h && t < next; }).length;
  });

  const computedAgents = agents;

  const donutData = SEVERITIES.map(s => ({ value: counts[s] || 0, color: SEV[s].color, label: s }));
  const topRules = Object.entries(
    alerts.reduce((acc, a) => ({ ...acc, [a.description]: (acc[a.description] || 0) + 1 }), {})
  ).sort((a, b) => b[1] - a[1]).slice(0, 6);

  const styles = {
    app: { minHeight: "100vh", background: "#070c16", color: "#e0e6f0", fontFamily: "'IBM Plex Sans', sans-serif", display: "flex", flexDirection: "column" },
    topbar: { background: "rgba(7,12,22,0.95)", borderBottom: "1px solid #1a2540", padding: "0 24px", display: "flex", alignItems: "center", gap: 20, height: 56, position: "sticky", top: 0, zIndex: 100, backdropFilter: "blur(12px)" },
    logo: { display: "flex", alignItems: "center", gap: 10, marginRight: 8 },
    logoIcon: { width: 28, height: 28, background: "linear-gradient(135deg,#ff2d55,#ff6b35)", borderRadius: 6, display: "flex", alignItems: "center", justifyContent: "center", fontSize: 14 },
    logoText: { fontSize: 15, fontWeight: 700, letterSpacing: 1, color: "#fff" },
    logoSub: { fontSize: 9, letterSpacing: 3, color: "#8892a4", textTransform: "uppercase" },
    nav: { display: "flex", gap: 2, flex: 1, marginLeft: 16 },
    navBtn: (active) => ({
      padding: "6px 16px", borderRadius: 6, fontSize: 12, fontWeight: 600, letterSpacing: 1,
      border: "none", cursor: "pointer", transition: "all 0.2s",
      background: active ? "rgba(255,45,85,0.15)" : "transparent",
      color: active ? "#ff2d55" : "#8892a4",
      textTransform: "uppercase",
    }),
    liveBtn: { padding: "5px 14px", borderRadius: 6, fontSize: 11, fontWeight: 700, letterSpacing: 2, border: "none", cursor: "pointer", textTransform: "uppercase", transition: "all 0.2s" },
    main: { flex: 1, padding: 24, maxWidth: 1600, margin: "0 auto", width: "100%" },
    grid4: { display: "grid", gridTemplateColumns: "repeat(4,1fr)", gap: 16, marginBottom: 24 },
    grid2: { display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, marginBottom: 24 },
    grid3: { display: "grid", gridTemplateColumns: "2fr 1fr 1fr", gap: 16, marginBottom: 24 },
    card: { background: "#0d1320", border: "1px solid #1a2540", borderRadius: 12, padding: 20 },
    statCard: (sev) => ({
      background: "#0d1320", border: `1px solid ${SEV[sev].color}33`,
      borderRadius: 12, padding: 20, position: "relative", overflow: "hidden",
    }),
    statNum: (sev) => ({ fontSize: 40, fontWeight: 700, color: SEV[sev].color, fontFamily: "'IBM Plex Mono',monospace", lineHeight: 1 }),
    statLabel: { fontSize: 10, letterSpacing: 3, color: "#8892a4", textTransform: "uppercase", marginTop: 6 },
    cardTitle: { fontSize: 10, letterSpacing: 3, color: "#8892a4", textTransform: "uppercase", marginBottom: 16, display: "flex", alignItems: "center", gap: 8 },
    badge: (sev) => ({
      display: "inline-block", padding: "2px 8px", borderRadius: 4, fontSize: 10, fontWeight: 700,
      letterSpacing: 1, background: SEV[sev].bg, color: SEV[sev].color,
    }),
    table: { width: "100%", borderCollapse: "collapse", fontSize: 12 },
    th: { padding: "10px 14px", textAlign: "left", fontSize: 10, letterSpacing: 2, color: "#8892a4", textTransform: "uppercase", borderBottom: "1px solid #1a2540", background: "#080d1a" },
    td: { padding: "11px 14px", borderBottom: "1px solid #0f1928", fontFamily: "'IBM Plex Mono',monospace", fontSize: 11 },
    filterBar: { display: "flex", gap: 10, marginBottom: 16, flexWrap: "wrap", alignItems: "center" },
    filterBtn: (active) => ({
      padding: "5px 14px", borderRadius: 6, fontSize: 11, fontWeight: 600, letterSpacing: 1,
      border: `1px solid ${active ? "#ff2d55" : "#1a2540"}`,
      background: active ? "rgba(255,45,85,0.12)" : "transparent",
      color: active ? "#ff2d55" : "#8892a4", cursor: "pointer", transition: "all 0.2s",
    }),
    searchBox: { flex: 1, minWidth: 180, padding: "6px 12px", borderRadius: 6, border: "1px solid #1a2540", background: "#080d1a", color: "#e0e6f0", fontSize: 12, fontFamily: "'IBM Plex Mono',monospace", outline: "none" },
    pdfBtn: { padding: "6px 16px", borderRadius: 6, fontSize: 11, fontWeight: 700, letterSpacing: 2, border: "none", cursor: "pointer", background: "linear-gradient(135deg,#ff2d55,#ff6b35)", color: "#fff", textTransform: "uppercase", transition: "all 0.2s" },
    modal: { position: "fixed", inset: 0, background: "rgba(0,0,0,0.8)", zIndex: 200, display: "flex", alignItems: "center", justifyContent: "center", backdropFilter: "blur(4px)" },
    modalBox: { background: "#0d1320", border: "1px solid #1a2540", borderRadius: 16, padding: 32, maxWidth: 540, width: "90%", maxHeight: "80vh", overflowY: "auto" },
    notif: (sev) => ({
      position: "fixed", bottom: 20, right: 20, zIndex: 300, background: "#0d1320",
      border: `1px solid ${SEV[sev].color}`, borderRadius: 10, padding: "12px 18px",
      maxWidth: 340, boxShadow: `0 4px 24px ${SEV[sev].color}44`,
      animation: "slideIn 0.3s ease",
    }),
    agentDot: (status) => ({
      width: 8, height: 8, borderRadius: "50%", background: status === "active" ? "#30d158" : "#ff2d55",
      display: "inline-block", marginRight: 8,
      boxShadow: status === "active" ? "0 0 6px #30d158" : "0 0 6px #ff2d55",
    }),
  };

  const totalOpen = alerts.filter(a => !a.status || a.status === "open").length;

  return (
    <div style={styles.app}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;600;700&family=IBM+Plex+Sans:wght@300;400;600;700&display=swap');
        * { box-sizing: border-box; }
        ::-webkit-scrollbar { width: 6px; height: 6px; }
        ::-webkit-scrollbar-track { background: #070c16; }
        ::-webkit-scrollbar-thumb { background: #1a2540; border-radius: 3px; }
        @keyframes slideIn { from { transform: translateX(100%); opacity: 0; } to { transform: translateX(0); opacity: 1; } }
        @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.4; } }
        @keyframes flash { 0%,100% { background: #0d1320; } 50% { background: rgba(255,45,85,0.08); } }
        tr:hover td { background: rgba(255,255,255,0.02) !important; cursor: pointer; }
        input::placeholder { color: #4a5568; }
        body { margin: 0; }
      `}</style>

      {/* TOPBAR */}
      <div style={styles.topbar}>
        <div style={styles.logo}>
          <div style={styles.logoIcon}>⚡</div>
          <div>
            <div style={styles.logoText}>WAZUH SOC</div>
            <div style={styles.logoSub}>Security Operations</div>
          </div>
        </div>

        <nav style={styles.nav}>
          {[["dashboard","Dashboard"],["alerts","Alerts"],["agents","Agents"],["reports","Reports"]].map(([id,label])=>(
            <button key={id} style={styles.navBtn(activeTab===id)} onClick={()=>setActiveTab(id)}>{label}</button>
          ))}
        </nav>

        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          {/* Backend Status indicator */}
          <div title={"Backend is " + backendStatus} style={{ width: 10, height: 10, borderRadius: '50%', background: backendStatus === "connected" ? "#30d158" : backendStatus === "mock" ? "#ffd60a" : "#ff2d55", boxShadow: `0 0 8px ${backendStatus === "connected" ? "#30d158" : backendStatus === "mock" ? "#ffd60a" : "#ff2d55"}` }} />
          {backendStatus === "mock" && <span style={{fontSize:10, color:"#ffd60a"}}>MOCK MODE</span>}
          {backendStatus === "disconnected" && <span style={{fontSize:10, color:"#ff2d55"}}>ERR</span>}
          
          {totalOpen > 0 && (
            <div style={{ background: "rgba(255,45,85,0.15)", border: "1px solid #ff2d55", borderRadius: 6, padding: "3px 10px", fontSize: 11, color: "#ff2d55", fontWeight: 700, fontFamily: "IBM Plex Mono" }}>
              {totalOpen} OPEN
            </div>
          )}
          <button style={{
            ...styles.liveBtn,
            background: liveMode ? "rgba(48,209,88,0.15)" : "rgba(255,45,85,0.1)",
            color: liveMode ? "#30d158" : "#ff2d55",
            border: `1px solid ${liveMode ? "#30d158" : "#ff2d5544"}`,
            animation: liveMode ? "pulse 2s infinite" : "none",
          }} onClick={() => setLiveMode(!liveMode)}>
            ● {liveMode ? "LIVE" : "PAUSED"}
          </button>
          <button style={{ ...styles.pdfBtn }} onClick={() => apiDownloadReport(wazuhToken)}>
            ⬇ PDF REPORT
          </button>
        </div>
      </div>

      {/* NOTIFICATIONS */}
      <div style={{ position: "fixed", bottom: 20, right: 20, zIndex: 300, display: "flex", flexDirection: "column", gap: 10 }}>
        {notifications.map(n => (
          <div key={n.id} style={styles.notif(n.alert.severity)}>
            <div style={{ fontSize: 10, letterSpacing: 2, color: SEV[n.alert.severity].color, marginBottom: 4 }}>
              🔔 {n.alert.severity.toUpperCase()} ALERT DETECTED
            </div>
            <div style={{ fontSize: 12, color: "#e0e6f0", marginBottom: 2 }}>{n.alert.description}</div>
            <div style={{ fontSize: 10, color: "#8892a4", fontFamily: "IBM Plex Mono" }}>{n.alert.agent_name} · {n.alert.src_ip}</div>
          </div>
        ))}
      </div>

      {/* MAIN CONTENT */}
      <div style={styles.main}>
        {/* ── DASHBOARD ── */}
        {activeTab === "dashboard" && (
          <>
            <div style={styles.grid4}>
              {SEVERITIES.map(sev => (
                <div key={sev} style={{ ...styles.statCard(sev) }}>
                  <div style={{ position: "absolute", top: 0, right: 0, width: 60, height: 60, background: SEV[sev].color, opacity: 0.06, borderRadius: "0 12px 0 60px" }} />
                  <div style={styles.statNum(sev)}>{counts[sev] || 0}</div>
                  <div style={styles.statLabel}>{SEV[sev].label} Severity</div>
                </div>
              ))}
            </div>

            <div style={styles.grid3}>
              <div style={styles.card}>
                <div style={styles.cardTitle}>📊 Alert Timeline (24h)</div>
                <SparkBar data={hourlyData} color="#ff2d55" height={60} />
                <div style={{ display: "flex", justifyContent: "space-between", marginTop: 8, fontSize: 10, color: "#4a5568", fontFamily: "IBM Plex Mono" }}>
                  <span>24h ago</span><span>12h ago</span><span>now</span>
                </div>
              </div>

              <div style={styles.card}>
                <div style={styles.cardTitle}>🎯 Severity Distribution</div>
                <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
                  <DonutChart data={donutData} />
                  <div style={{ flex: 1 }}>
                    {SEVERITIES.map(s => (
                      <div key={s} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 8 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                          <div style={{ width: 8, height: 8, borderRadius: "50%", background: SEV[s].color }} />
                          <span style={{ fontSize: 11, color: "#8892a4" }}>{s}</span>
                        </div>
                        <span style={{ fontSize: 11, color: SEV[s].color, fontFamily: "IBM Plex Mono", fontWeight: 700 }}>{counts[s] || 0}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              <div style={styles.card}>
                <div style={styles.cardTitle}>📡 Agents Monitored</div>
                {computedAgents.length === 0 ? (
                  <div style={{ fontSize: 12, color: "#8892a4", fontStyle: "italic", textAlign: "center", marginTop: 20 }}>No agents connected yet.</div>
                ) : (
                  computedAgents.map(ag => (
                    <div key={ag.id} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 12 }}>
                      <div>
                        <span style={styles.agentDot(ag.status)} />
                        <span style={{ fontSize: 12, color: "#e0e6f0" }}>{ag.name}</span>
                      </div>
                      <span style={{ fontSize: 10, color: "#4a5568", fontFamily: "IBM Plex Mono" }}>{ag.ip}</span>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div style={styles.grid2}>
              <div style={styles.card}>
                <div style={styles.cardTitle}>🔝 Top Triggered Rules</div>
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
                <div style={styles.cardTitle}>⚡ Recent Critical & High Alerts</div>
                <div style={{ overflowY: "auto", maxHeight: 260 }}>
                  {alerts.filter(a => a.severity === "critical" || a.severity === "high").slice(0, 10).map(a => (
                    <div key={a.id} onClick={() => setSelectedAlert(a)} style={{ padding: "10px 0", borderBottom: "1px solid #0f1928", cursor: "pointer" }}>
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 4 }}>
                        <span style={styles.badge(a.severity)}>{a.severity.toUpperCase()}</span>
                        <span style={{ fontSize: 10, color: "#4a5568", fontFamily: "IBM Plex Mono" }}>{new Date(a.timestamp).toLocaleTimeString()}</span>
                      </div>
                      <div style={{ fontSize: 12, color: "#e0e6f0" }}>{a.description}</div>
                      <div style={{ fontSize: 10, color: "#8892a4", marginTop: 2 }}>{a.agent_name} · {a.src_ip}</div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </>
        )}

        {/* ── ALERTS TAB ── */}
        {activeTab === "alerts" && (
          <div style={styles.card}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 16 }}>
              <div style={styles.cardTitle}>🚨 Alert Feed — {filteredAlerts.length} Events</div>
              <button style={styles.pdfBtn} onClick={() => apiDownloadReport(wazuhToken)}>⬇ Export PDF</button>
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
              <input style={styles.searchBox} placeholder="Search alerts, agents, IPs..." value={search} onChange={e=>setSearch(e.target.value)} />
            </div>
            <div style={{ overflowX: "auto" }}>
              <table style={styles.table}>
                <thead>
                  <tr>{["Alert ID","Time","Severity","Rule ID","Description","Agent","Src IP","Status"].map(h=>(
                    <th key={h} style={styles.th}>{h}</th>
                  ))}</tr>
                </thead>
                <tbody>
                  {filteredAlerts.slice(0,100).map(a => (
                    <tr key={a.id} onClick={() => setSelectedAlert(a)}>
                      <td style={styles.td}>{a.id}</td>
                      <td style={styles.td}>{new Date(a.timestamp).toLocaleTimeString()}</td>
                      <td style={styles.td}><span style={styles.badge(a.severity)}>{SEV[a.severity].icon} {a.severity}</span></td>
                      <td style={styles.td}>{a.rule_id}</td>
                      <td style={{ ...styles.td, maxWidth: 200, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", color: "#b0bec5", fontFamily: "IBM Plex Sans" }}>{a.description}</td>
                      <td style={styles.td}>{a.agent_name}</td>
                      <td style={{ ...styles.td, color: "#7b96c0" }}>{a.src_ip}</td>
                      <td style={styles.td}>
                        <span style={{ fontSize: 10, padding: "2px 8px", borderRadius: 4, background: (!a.status || a.status==="open")?"rgba(255,45,85,0.1)":a.status==="investigating"?"rgba(255,214,10,0.1)":"rgba(48,209,88,0.1)", color: (!a.status || a.status==="open")?"#ff2d55":a.status==="investigating"?"#ffd60a":"#30d158" }}>
                          {a.status || "open"}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* ── AGENTS TAB ── */}
        {activeTab === "agents" && (
          <div>
            <div style={styles.grid4}>
              {computedAgents.length === 0 ? (
                <div style={{ gridColumn: "1 / -1", textAlign: "center", padding: "40px", color: "#8892a4" }}>
                  <div style={{ fontSize: 40, marginBottom: 16 }}>📡</div>
                  <div style={{ fontSize: 16 }}>No active agents detected</div>
                  <div style={{ fontSize: 12, marginTop: 8 }}>Agents will appear here automatically when they are deployed and generating alerts.</div>
                </div>
              ) : (
                computedAgents.map(ag => {
                  const agAlerts = alerts.filter(a => a.agent_name === ag.name || a.agent_ip === ag.ip);
                  const criticalCount = agAlerts.filter(a => a.severity === "critical").length;
                  return (
                    <div key={ag.id} style={{ ...styles.card, border: criticalCount > 0 ? "1px solid rgba(255,45,85,0.4)" : "1px solid #1a2540" }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 12 }}>
                        <div>
                          <span style={styles.agentDot(ag.status)} />
                          <span style={{ fontSize: 13, fontWeight: 700, color: "#fff" }}>{ag.name}</span>
                        </div>
                        <span style={{ fontSize: 9, letterSpacing: 2, color: ag.status==="active"?"#30d158":"#ff2d55", background: ag.status==="active"?"rgba(48,209,88,0.1)":"rgba(255,45,85,0.1)", padding: "2px 8px", borderRadius: 4 }}>
                          {ag.status.toUpperCase()}
                        </span>
                      </div>
                      <div style={{ fontSize: 10, color: "#4a5568", marginBottom: 4, fontFamily: "IBM Plex Mono" }}>{ag.ip}</div>
                      <div style={{ fontSize: 10, color: "#4a5568", marginBottom: 16 }}>{ag.os}</div>
                      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
                        {SEVERITIES.map(s => (
                          <div key={s} style={{ textAlign: "center", padding: "8px 0", background: SEV[s].bg, borderRadius: 6 }}>
                            <div style={{ fontSize: 20, fontWeight: 700, color: SEV[s].color, fontFamily: "IBM Plex Mono" }}>
                              {agAlerts.filter(a=>a.severity===s).length}
                            </div>
                            <div style={{ fontSize: 9, color: SEV[s].color, letterSpacing: 1, opacity: 0.8 }}>{s.toUpperCase()}</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        )}

        {/* ── REPORTS TAB ── */}
        {activeTab === "reports" && (
          <div>
            <div style={{ ...styles.card, marginBottom: 24 }}>
              <div style={styles.cardTitle}>📋 Automated Report Generation</div>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(3,1fr)", gap: 16 }}>
                {[
                  { title: "Full Security Report", desc: "All alerts, agents, MITRE analysis, executive summary", icon: "🛡️" },
                  { title: "Critical Alerts Only", desc: "Focus on critical and high severity incidents only", icon: "🔴" },
                  { title: "Threat Intelligence", desc: "Source IPs, attack patterns, MITRE coverage", icon: "🧠" },
                ].map((r, i) => (
                  <div key={i} style={{ background: "#080d1a", border: "1px solid #1a2540", borderRadius: 10, padding: 20 }}>
                    <div style={{ fontSize: 32, marginBottom: 12 }}>{r.icon}</div>
                    <div style={{ fontSize: 14, fontWeight: 700, color: "#fff", marginBottom: 8 }}>{r.title}</div>
                    <div style={{ fontSize: 12, color: "#8892a4", marginBottom: 16, lineHeight: 1.6 }}>{r.desc}</div>
                    <button style={{ ...styles.pdfBtn, width: "100%" }} onClick={() => apiDownloadReport(wazuhToken)}>
                      Generate PDF ⬇
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* ALERT DETAIL MODAL */}
      {selectedAlert && (
        <div style={styles.modal} onClick={() => setSelectedAlert(null)}>
          <div style={styles.modalBox} onClick={e => e.stopPropagation()}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 20 }}>
              <div>
                <span style={styles.badge(selectedAlert.severity)}>{SEV[selectedAlert.severity].icon} {selectedAlert.severity.toUpperCase()}</span>
                <div style={{ fontSize: 18, fontWeight: 700, color: "#fff", marginTop: 8 }}>{selectedAlert.description}</div>
              </div>
              <button onClick={() => setSelectedAlert(null)} style={{ background: "transparent", border: "none", color: "#8892a4", fontSize: 20, cursor: "pointer" }}>✕</button>
            </div>
            {[
              ["Alert ID", selectedAlert.id],
              ["Timestamp", new Date(selectedAlert.timestamp).toLocaleString()],
              ["Rule ID", selectedAlert.rule_id],
              ["Agent", `${selectedAlert.agent_name} (${selectedAlert.agent_ip})`],
              ["Source IP", selectedAlert.src_ip],
              ["Status", selectedAlert.status || "open"],
            ].map(([k, v]) => (
              <div key={k} style={{ display: "flex", justifyContent: "space-between", padding: "10px 0", borderBottom: "1px solid #1a2540" }}>
                <span style={{ fontSize: 11, color: "#8892a4", letterSpacing: 1 }}>{k.toUpperCase()}</span>
                <span style={{ fontSize: 12, color: "#e0e6f0", fontFamily: "IBM Plex Mono" }}>{v}</span>
              </div>
            ))}
            <div style={{ display: "flex", gap: 10, marginTop: 20 }}>
              <button style={{ flex: 1, padding: "6px 16px", borderRadius: 6, border: "1px solid #1a2540", background: "transparent", color: "#8892a4", cursor: "pointer", fontSize: 11 }} onClick={() => setSelectedAlert(null)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}
      
      {/* TOKEN MODAL */}
      {showTokenModal && (
        <div style={styles.modal} onClick={() => { if(wazuhToken) setShowTokenModal(false); }}>
          <div style={styles.modalBox} onClick={e => e.stopPropagation()}>
            <div style={{ fontSize: 20, fontWeight: 700, color: "#fff", marginBottom: 16 }}>Authentication Required</div>
            <div style={{ fontSize: 13, color: "#8892a4", marginBottom: 24, lineHeight: 1.6 }}>
              Please enter your Wazuh API Bearer Token to access the dashboard.
            </div>
            <input 
              type="text" 
              style={{ ...styles.searchBox, width: "100%", marginBottom: 20, padding: "12px 16px" }} 
              placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
              value={tempTokenInput}
              onChange={e => setTempTokenInput(e.target.value)}
            />
            <div style={{ display: "flex", gap: 12 }}>
              <button 
                style={{ ...styles.pdfBtn, flex: 1 }} 
                onClick={() => {
                  if (tempTokenInput) {
                    setWazuhToken(tempTokenInput);
                    localStorage.setItem("wazuhToken", tempTokenInput);
                    setShowTokenModal(false);
                    setTempTokenInput("");
                    setBackendStatus("connecting");
                    setTimeout(fetchFromBackend, 100);
                  }
                }}
              >
                Save & Connect
              </button>
              {wazuhToken && (
                <button 
                  style={{ flex: 1, padding: "6px 16px", borderRadius: 6, border: "1px solid #1a2540", background: "transparent", color: "#8892a4", cursor: "pointer", fontSize: 11, fontWeight: 700, letterSpacing: 1 }}
                  onClick={() => setShowTokenModal(false)}
                >
                  CANCEL
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
