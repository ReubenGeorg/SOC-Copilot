import { useState, useRef, useEffect } from "react";

const OLLAMA_URL = "http://localhost:11434/api/chat";
const MODEL = "llama3"; // change to any model you have pulled

const SYSTEM_PROMPT = `You are an expert SOC (Security Operations Center) threat hunting analyst.
Help analysts investigate alerts from EDR tools, enrich IOCs, write detection queries, and identify threats.

When given an alert or IOC, always provide:
1. Threat context — what this likely is, how serious it is
2. MITRE ATT&CK techniques (e.g. T1059.001)
3. Hunting queries (KQL for Microsoft Sentinel, or SPL for Splunk)
4. Recommended next steps

Keep responses concise, technical, and actionable. Use markdown: **bold**, \`code\`, numbered lists.`;

const SEV_COLOR = { CRITICAL: "#ff4444", HIGH: "#ff8800", MEDIUM: "#ffcc00", LOW: "#44aaff" };
const SEV_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

const ts = () => new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
const dtFull = () => new Date().toLocaleString();

const MOCK_ALERTS = [
  { id: "ALT-001", severity: "CRITICAL", source: "CrowdStrike", title: "Suspicious PowerShell execution",  host: "WKSTN-0042", time: "2m ago",  ioc: "powershell.exe -enc JABjAG...",      status: "open",          tactic: "Execution" },
  { id: "ALT-002", severity: "HIGH",     source: "SentinelOne", title: "Lateral movement via SMB",         host: "SRV-DC01",   time: "11m ago", ioc: "192.168.1.88 → 192.168.1.5:445",  status: "open",          tactic: "Lateral Movement" },
  { id: "ALT-003", severity: "HIGH",     source: "Custom",      title: "Known C2 IP contacted",            host: "WKSTN-0019", time: "23m ago", ioc: "185.220.101.47:443",               status: "open",          tactic: "C2" },
  { id: "ALT-004", severity: "MEDIUM",   source: "VirusTotal",  title: "Malicious hash match",             host: "WKSTN-0031", time: "41m ago", ioc: "SHA256: a3f1c9e8b2d4f7e09c1a...", status: "investigating", tactic: "Execution" },
  { id: "ALT-005", severity: "MEDIUM",   source: "SentinelOne", title: "Unusual parent-child process",     host: "WKSTN-0055", time: "1h ago",  ioc: "winword.exe → cmd.exe",            status: "open",          tactic: "Defense Evasion" },
  { id: "ALT-006", severity: "LOW",      source: "Custom",      title: "Brute force login attempt",        host: "SRV-WEB02",  time: "2h ago",  ioc: "user: admin (47 attempts)",        status: "open",          tactic: "Credential Access" },
];

const QUICK_PROMPTS = [
  "Hunt for lateral movement techniques across my environment",
  "Explain how to detect PowerShell obfuscation with KQL",
  "Write a YARA rule for generic C2 beacon detection",
  "What MITRE techniques should I prioritize hunting for ransomware?",
];

function renderMarkdown(text) {
  return text
    .replace(/\*\*(.*?)\*\*/g, "<strong>$1</strong>")
    .replace(/`([^`\n]+)`/g, "<code>$1</code>")
    .replace(/^### (.+)$/gm, "<h3>$1</h3>")
    .replace(/^## (.+)$/gm, "<h2>$1</h2>")
    .replace(/^# (.+)$/gm, "<h1>$1</h1>")
    .replace(/^\d+\. (.+)$/gm, "<div class='li'>$1</div>")
    .replace(/^[-*] (.+)$/gm, "<div class='li'>$1</div>")
    .replace(/\n{2,}/g, "<br/><br/>")
    .replace(/\n/g, "<br/>");
}

function parseIOC(ioc) {
  const ips      = [...new Set((ioc.match(/\b(\d{1,3}\.){3}\d{1,3}\b/g) || []))];
  const hashes   = [...new Set((ioc.match(/\b[A-Fa-f0-9]{64}\b|\b[A-Fa-f0-9]{40}\b|\b[A-Fa-f0-9]{32}\b/g) || []))];
  const procs    = [...new Set((ioc.match(/[\w.-]+\.exe/gi) || []))];
  const ports    = [...new Set((ioc.match(/:\d{2,5}\b/g) || []))];
  return { ips, hashes, procs, ports };
}

function IOCItem({ label, value, type }) {
  const [copied, setCopied] = useState(false);
  function copy() {
    navigator.clipboard.writeText(value).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    });
  }
  return (
    <div className="ioc-item">
      <span className={`ioc-tag ioc-${type}`}>{label}</span>
      <span className="ioc-val">{value}</span>
      <button className="ioc-copy" onClick={copy} title="Copy">{copied ? "✓" : "⧉"}</button>
    </div>
  );
}

function normalizeAlert(raw, index) {
  const pick = (...keys) => {
    for (const k of keys) {
      if (raw[k] !== undefined && raw[k] !== null && String(raw[k]).trim() !== "") return String(raw[k]).trim();
    }
    return null;
  };

  const normSev = (val) => {
    if (!val) return "MEDIUM";
    const v = String(val).toUpperCase();
    if (v.includes("CRIT") || v === "4" || v === "5") return "CRITICAL";
    if (v.includes("HIGH") || v === "3")              return "HIGH";
    if (v.includes("MED")  || v === "2")              return "MEDIUM";
    if (v.includes("LOW")  || v === "1" || v === "0") return "LOW";
    return "MEDIUM";
  };

  const rawTime = pick("time","Time","timestamp","Timestamp","created_at","detected_at","event_time","start_time");
  let time = "just now";
  if (rawTime) {
    const d = new Date(rawTime);
    if (!isNaN(d)) {
      const mins = Math.round((Date.now() - d) / 60000);
      if (mins < 1)    time = "just now";
      else if (mins < 60)   time = `${mins}m ago`;
      else if (mins < 1440) time = `${Math.round(mins / 60)}h ago`;
      else                  time = `${Math.round(mins / 1440)}d ago`;
    } else { time = rawTime; }
  }

  return {
    id:       pick("id","Id","ID","alert_id","AlertId","detection_id","event_id") || `IMP-${String(index + 1).padStart(3, "0")}`,
    severity: normSev(pick("severity","Severity","SeverityName","priority","Priority","risk_level","RiskLevel")),
    title:    pick("title","Title","name","Name","description","Description","alert_name","detection_name","rule_name","threat_name") || "Imported Alert",
    host:     pick("host","Host","hostname","Hostname","device_name","DeviceName","ComputerName","computer_name","endpoint","machine","asset") || "Unknown",
    source:   pick("source","Source","vendor","Vendor","product","Product","detection_source","tool","sensor","platform") || "Imported",
    ioc:      pick("ioc","IOC","indicator","Indicator","evidence","Evidence","commandline","CommandLine","sha256","SHA256","hash","Hash","file_path","network_indicator") || "—",
    tactic:   pick("tactic","Tactic","technique","Technique","category","Category","attack_technique","mitre_tactic","kill_chain","tactic_name") || "Unknown",
    status:   (pick("status","Status","state","State") || "open").toLowerCase(),
    time,
  };
}

function tlColor(action) {
  const a = action.toLowerCase();
  if (a.includes("close"))   return "#606060";
  if (a.includes("escalat")) return "#ff8800";
  if (a.includes("resolv"))  return "#44ff88";
  if (a === "note")          return "#00aaff";
  return "#00e5ff";
}

export default function App() {
  const [alerts, setAlerts]             = useState(MOCK_ALERTS);
  const [selected, setSelected]         = useState(null);
  const [filter, setFilter]             = useState("all");
  const [messages, setMessages]         = useState([
    { role: "assistant", content: "SOC Copilot online — powered by **Ollama** running locally.\n\nSelect an alert from the queue to auto-investigate, or ask me anything about threat hunting, detection engineering, or IOC analysis." }
  ]);
  const [input, setInput]               = useState("");
  const [loading, setLoading]           = useState(false);
  const [ollamaStatus, setOllamaStatus] = useState("checking");
  const [streamBuffer, setStreamBuffer] = useState("");

  // Case management
  const [alertHistory, setAlertHistory] = useState({});
  const [noteInput, setNoteInput]       = useState("");
  const [detailTab, setDetailTab]       = useState("timeline");
  const [actionModal, setActionModal]   = useState(null); // {type:"close"|"escalate", alertId}
  const [actionNote, setActionNote]     = useState("");

  const [importToast, setImportToast] = useState(null); // {type:"ok"|"err", msg}
  const fileInputRef = useRef(null);
  const chatEndRef = useRef(null);

  useEffect(() => { chatEndRef.current?.scrollIntoView({ behavior: "smooth" }); }, [messages, streamBuffer]);

  useEffect(() => {
    fetch("http://localhost:11434/api/tags")
      .then(r => r.ok ? setOllamaStatus("ok") : setOllamaStatus("error"))
      .catch(() => setOllamaStatus("error"));
  }, []);

  const filteredAlerts = filter === "all"
    ? [...alerts].sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity])
    : alerts.filter(a => a.severity === filter.toUpperCase());

  function addHistory(alertId, action, note = "") {
    setAlertHistory(prev => ({
      ...prev,
      [alertId]: [...(prev[alertId] || []), { time: ts(), action, note }],
    }));
  }

  async function sendMessage(text) {
    const userText = text || input.trim();
    if (!userText || loading) return;
    setInput("");

    const newMessages = [...messages, { role: "user", content: userText }];
    setMessages(newMessages);
    setLoading(true);
    setStreamBuffer("");

    try {
      const res = await fetch(OLLAMA_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          model: MODEL,
          stream: true,
          messages: [
            { role: "system", content: SYSTEM_PROMPT },
            ...newMessages.map(m => ({ role: m.role, content: m.content })),
          ],
        }),
      });
      if (!res.ok) throw new Error(`Ollama error: ${res.status}`);

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let fullReply = "";
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        for (const line of decoder.decode(value).split("\n")) {
          if (!line.trim()) continue;
          try { fullReply += JSON.parse(line).message?.content || ""; } catch {}
          setStreamBuffer(fullReply);
        }
      }
      setStreamBuffer("");
      setMessages([...newMessages, { role: "assistant", content: fullReply }]);
    } catch (err) {
      setStreamBuffer("");
      const msg = err.message.includes("Failed to fetch")
        ? "Cannot reach Ollama. Make sure it's running:\n\n`ollama serve`"
        : `Error: ${err.message}`;
      setMessages([...newMessages, { role: "assistant", content: msg }]);
    }
    setLoading(false);
  }

  function investigateAlert(alert) {
    setSelected(alert);
    setAlerts(prev => prev.map(a => a.id === alert.id ? { ...a, status: "investigating" } : a));
    if (!(alertHistory[alert.id]?.length)) addHistory(alert.id, "Investigation started");
    sendMessage(
`Investigate this SOC alert:

**Alert ID**: ${alert.id}
**Severity**: ${alert.severity}
**Source**: ${alert.source}
**Tactic**: ${alert.tactic}
**Title**: ${alert.title}
**Affected Host**: ${alert.host}
**IOC / Evidence**: \`${alert.ioc}\`

Provide: threat context, MITRE ATT&CK mapping, KQL hunting query, and 3 immediate next steps.`
    );
  }

  function closeAlert(alertId, reason) {
    setAlerts(prev => prev.map(a => a.id === alertId ? { ...a, status: "closed" } : a));
    addHistory(alertId, "Closed", reason);
    setActionModal(null);
    setActionNote("");
  }

  function escalateAlert(alertId) {
    setAlerts(prev => prev.map(a => a.id === alertId ? { ...a, status: "escalated" } : a));
    addHistory(alertId, "Escalated", actionNote);
    setActionModal(null);
    setActionNote("");
  }

  function resolveAlert(alertId) {
    setAlerts(prev => prev.map(a => a.id === alertId ? { ...a, status: "resolved" } : a));
    addHistory(alertId, "Marked as resolved");
  }

  function addNote() {
    if (!noteInput.trim() || !selected) return;
    addHistory(selected.id, "Note", noteInput.trim());
    setNoteInput("");
  }

  function exportReport() {
    if (!selected) return;
    const hist = alertHistory[selected.id] || [];
    const timelineMd = hist.length
      ? hist.map(e => `- **${e.time}** — ${e.action}${e.note ? `: ${e.note}` : ""}`).join("\n")
      : "- No recorded actions";
    const chatMd = messages
      .filter(m => m.content)
      .map(m => `### ${m.role === "assistant" ? "SOC Copilot" : "Analyst"}\n${m.content}`)
      .join("\n\n---\n\n");
    const p = parseIOC(selected.ioc);
    const iocMd = [
      p.ips.length    ? `**IPs**: ${p.ips.join(", ")}`       : "",
      p.hashes.length ? `**Hashes**: ${p.hashes.join(", ")}` : "",
      p.procs.length  ? `**Processes**: ${p.procs.join(", ")}` : "",
    ].filter(Boolean).join("\n") || selected.ioc;

    const md =
`# Incident Report: ${selected.id}

**Generated**: ${dtFull()}

## Alert Summary

| Field | Value |
|-------|-------|
| Alert ID | ${selected.id} |
| Severity | ${selected.severity} |
| Source | ${selected.source} |
| Host | ${selected.host} |
| Tactic | ${selected.tactic} |
| Status | ${selected.status} |
| Title | ${selected.title} |

## IOC Details

${iocMd}

## Investigation Timeline

${timelineMd}

## AI Analysis

${chatMd}
`;
    const a = Object.assign(document.createElement("a"), {
      href: URL.createObjectURL(new Blob([md], { type: "text/markdown" })),
      download: `incident-${selected.id}.md`,
    });
    a.click();
    URL.revokeObjectURL(a.href);
  }

  function handleFileImport(e) {
    const file = e.target.files[0];
    if (!file) return;
    e.target.value = "";
    const reader = new FileReader();
    reader.onload = (evt) => {
      try {
        const raw = JSON.parse(evt.target.result);
        // Accept: plain array, or {alerts:[...]}, {data:[...]}, {results:[...]}, {detections:[...]}, single object
        const arr = Array.isArray(raw)
          ? raw
          : raw.alerts ?? raw.data ?? raw.results ?? raw.detections ?? raw.events ?? [raw];
        if (!arr.length) throw new Error("No alerts found in the JSON");
        const imported = arr.map((item, i) => normalizeAlert(item, i));
        setAlerts(prev => [...imported, ...prev.filter(a => !imported.find(x => x.id === a.id))]);
        setSelected(null);
        setImportToast({ type: "ok", msg: `Loaded ${imported.length} alert${imported.length !== 1 ? "s" : ""} from "${file.name}"` });
        setTimeout(() => setImportToast(null), 4000);
      } catch (err) {
        setImportToast({ type: "err", msg: `Import failed: ${err.message}` });
        setTimeout(() => setImportToast(null), 5000);
      }
    };
    reader.readAsText(file);
  }

  function downloadSample() {
    const sample = [
      { id: "ALT-101", severity: "HIGH", title: "Mimikatz detected", host: "WKSTN-0010", source: "CrowdStrike", ioc: "mimikatz.exe", tactic: "Credential Access", status: "open", timestamp: new Date().toISOString() },
      { id: "ALT-102", severity: "CRITICAL", title: "Ransomware file extension change", host: "SRV-FILE01", source: "SentinelOne", ioc: "SHA256: b94f6f125c79e3a335284af5a02b6b107", tactic: "Impact", status: "open", timestamp: new Date().toISOString() },
    ];
    const a = Object.assign(document.createElement("a"), {
      href: URL.createObjectURL(new Blob([JSON.stringify(sample, null, 2)], { type: "application/json" })),
      download: "sample-alerts.json",
    });
    a.click();
    URL.revokeObjectURL(a.href);
  }

  const openCount     = alerts.filter(a => a.status === "open").length;
  const criticalCount = alerts.filter(a => a.severity === "CRITICAL").length;

  return (
    <div className="app">
      {/* ── Top bar ── */}
      <header className="topbar">
        <div className="logo">
          <svg width="20" height="20" viewBox="0 0 20 20" fill="none">
            <polygon points="10,1 18,5.5 18,14.5 10,19 2,14.5 2,5.5" stroke="#00e5ff" strokeWidth="1.5" fill="none"/>
            <polygon points="10,5 14,7.5 14,12.5 10,15 6,12.5 6,7.5" fill="#00e5ff22" stroke="#00e5ff" strokeWidth="1"/>
          </svg>
          <span className="logo-text">SOC<span className="logo-accent">copilot</span></span>
        </div>

        <div className="stats-row">
          {[
            { label: "Open",     value: openCount,     accent: openCount > 0 ? "#ff6060" : "#44ff88" },
            { label: "Critical", value: criticalCount, accent: criticalCount > 0 ? "#ff4444" : "#44ff88" },
            { label: "Total",    value: alerts.length, accent: "#c8d8e8" },
            { label: "Hunting",  value: 14,            accent: "#00e5ff" },
          ].map(s => (
            <div className="stat" key={s.label}>
              <span className="stat-val" style={{ color: s.accent }}>{s.value}</span>
              <span className="stat-label">{s.label}</span>
            </div>
          ))}
        </div>

        <div className="topbar-right">
          <div className={`ollama-status ${ollamaStatus}`}>
            <span className="dot" />
            {ollamaStatus === "checking" && "Checking Ollama…"}
            {ollamaStatus === "ok"       && `Ollama · ${MODEL}`}
            {ollamaStatus === "error"    && "Ollama offline"}
          </div>
          {["CrowdStrike", "SentinelOne", "VirusTotal"].map(s => (
            <span key={s} className="src-badge">{s}</span>
          ))}
          <button className="import-btn" onClick={() => fileInputRef.current.click()} title="Import alerts from JSON file">⬆ Import JSON</button>
          <button className="import-btn sample-btn" onClick={downloadSample} title="Download a sample JSON to see the expected format">⬇ Sample</button>
          <input ref={fileInputRef} type="file" accept=".json" style={{ display: "none" }} onChange={handleFileImport} />
        </div>
      </header>

      {/* ── Import toast ── */}
      {importToast && (
        <div className={`import-toast ${importToast.type}`}>
          {importToast.type === "ok" ? "✓" : "✕"} {importToast.msg}
        </div>
      )}

      {/* ── Main ── */}
      <div className="main">

        {/* ── Alert Queue ── */}
        <aside className="alerts-panel">
          <div className="panel-header">
            <span>Alert Queue</span>
            <div className="ftabs">
              {["all", "critical", "high", "medium", "low"].map(f => (
                <button key={f} className={`ftab${filter === f ? " active" : ""}`} onClick={() => setFilter(f)}>{f}</button>
              ))}
            </div>
          </div>

          <div className="alert-list">
            {filteredAlerts.map(alert => (
              <div
                key={alert.id}
                className={`acard${selected?.id === alert.id ? " sel" : ""}${["closed","resolved"].includes(alert.status) ? " dimmed" : ""}`}
                onClick={() => investigateAlert(alert)}
                style={{ borderLeftColor: SEV_COLOR[alert.severity] + "99" }}
              >
                <div className="atop">
                  <span className="aid">{alert.id}</span>
                  <span className="sbadge" style={{
                    color: SEV_COLOR[alert.severity],
                    borderColor: SEV_COLOR[alert.severity] + "44",
                    background: SEV_COLOR[alert.severity] + "11",
                  }}>{alert.severity}</span>
                </div>
                <div className="atitle">{alert.title}</div>
                <div className="ameta">
                  <span className="asrc">{alert.source}</span>
                  <span>{alert.host}</span>
                  <span>{alert.time}</span>
                </div>
                <div className="aioc">{alert.ioc}</div>
                <div className="afooter">
                  <span className={`sdot st-${alert.status}`} />
                  <span className="stext">{alert.status}</span>
                  <span className="tactic-tag">{alert.tactic}</span>
                  <span className="ihint">Investigate →</span>
                </div>
              </div>
            ))}
          </div>
        </aside>

        {/* ── Alert Detail Panel ── */}
        {selected && (
          <aside className="detail-panel">
            <div className="detail-header">
              <div>
                <div className="detail-id">{selected.id}</div>
                <div className="detail-title">{selected.title}</div>
              </div>
              <div className="action-btns">
                {!["resolved","closed"].includes(selected.status) && (
                  <button className="act-btn act-resolve" onClick={() => resolveAlert(selected.id)}>Resolve</button>
                )}
                {!["escalated","closed","resolved"].includes(selected.status) && (
                  <button className="act-btn act-escalate" onClick={() => setActionModal({ type: "escalate", alertId: selected.id })}>Escalate</button>
                )}
                {selected.status !== "closed" && (
                  <button className="act-btn act-close" onClick={() => setActionModal({ type: "close", alertId: selected.id })}>Close</button>
                )}
                <button className="act-btn act-export" onClick={exportReport} title="Download Markdown report">⬇ Export</button>
              </div>
            </div>

            <div className="dtabs">
              {[["timeline","Timeline"],["notes","Notes"],["ioc","IOC"]].map(([key, label]) => (
                <button key={key} className={`dtab${detailTab === key ? " active" : ""}`} onClick={() => setDetailTab(key)}>{label}</button>
              ))}
            </div>

            <div className="detail-body">

              {/* Timeline tab */}
              {detailTab === "timeline" && (
                <div>
                  <div className="meta-grid">
                    {[
                      ["Severity", selected.severity, SEV_COLOR[selected.severity]],
                      ["Source",   selected.source,   null],
                      ["Host",     selected.host,     null],
                      ["Tactic",   selected.tactic,   "#00e5ff"],
                      ["Status",   selected.status,   null],
                    ].map(([k, v, c]) => (
                      <div key={k} className="meta-row">
                        <span className="meta-k">{k}</span>
                        <span className="meta-v" style={c ? { color: c } : {}}>{v}</span>
                      </div>
                    ))}
                  </div>

                  <div className="tl-label-hdr">Timeline</div>
                  <div className="timeline">
                    <div className="tl-entry">
                      <div className="tl-dot" style={{ background: "#00e5ff" }} />
                      <div className="tl-body">
                        <div className="tl-action">Alert triggered</div>
                        <div className="tl-meta">{selected.time} · {selected.source}</div>
                      </div>
                    </div>
                    {(alertHistory[selected.id] || []).map((e, i) => (
                      <div key={i} className="tl-entry">
                        <div className="tl-dot" style={{ background: tlColor(e.action) }} />
                        <div className="tl-body">
                          <div className="tl-action" style={{ color: tlColor(e.action) }}>{e.action}</div>
                          {e.note && <div className="tl-note">{e.note}</div>}
                          <div className="tl-meta">{e.time}</div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Notes tab */}
              {detailTab === "notes" && (
                <div className="notes-panel">
                  <div className="notes-list">
                    {(alertHistory[selected.id] || []).filter(e => e.action === "Note").length === 0 && (
                      <div className="empty-msg">No analyst notes yet.</div>
                    )}
                    {(alertHistory[selected.id] || []).filter(e => e.action === "Note").map((e, i) => (
                      <div key={i} className="note-card">
                        <div className="note-body">{e.note}</div>
                        <div className="note-time">{e.time}</div>
                      </div>
                    ))}
                  </div>
                  <div className="note-form">
                    <textarea
                      className="note-ta"
                      value={noteInput}
                      onChange={e => setNoteInput(e.target.value)}
                      placeholder="Add analyst note… (Ctrl+Enter to submit)"
                      rows={3}
                      onKeyDown={e => e.key === "Enter" && e.ctrlKey && addNote()}
                    />
                    <button className="note-add" onClick={addNote}>Add Note</button>
                  </div>
                </div>
              )}

              {/* IOC tab */}
              {detailTab === "ioc" && (
                <div className="ioc-panel">
                  <div className="ioc-raw-label">Raw Evidence</div>
                  <div className="ioc-raw-val">{selected.ioc}</div>
                  {(() => {
                    const p = parseIOC(selected.ioc);
                    const items = [
                      ...p.ips.map(v    => ({ label: "IP",      value: v, type: "ip"   })),
                      ...p.hashes.map(v => ({ label: v.length === 64 ? "SHA256" : v.length === 40 ? "SHA1" : "MD5", value: v, type: "hash" })),
                      ...p.procs.map(v  => ({ label: "Process", value: v, type: "proc" })),
                      ...p.ports.map(v  => ({ label: "Port",    value: v, type: "port" })),
                    ];
                    return items.length
                      ? <div className="ioc-items">{items.map((item, i) => <IOCItem key={i} {...item} />)}</div>
                      : <div className="empty-msg" style={{ marginTop: 10 }}>No structured IOCs extracted.</div>;
                  })()}
                  <button
                    className="qbtn ioc-enrich-btn"
                    onClick={() => sendMessage(`Enrich this IOC and provide threat intel context:\n\`${selected.ioc}\`\n\nInclude: known threat actor associations, risk level, geographic origin if IP, detection recommendations.`)}
                    disabled={loading}
                  >
                    ⬡ Ask Ollama to enrich IOC →
                  </button>
                </div>
              )}

            </div>
          </aside>
        )}

        {/* ── Chat Panel ── */}
        <section className="chat-panel">
          <div className="panel-header ph2">
            <span>AI Threat Analyst</span>
            <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
              <span className="model-pill">{MODEL}</span>
              <span className="model-pill" style={{ color: "#44ff88", borderColor: "#44ff8833" }}>local</span>
            </div>
          </div>

          <div className="messages">
            {messages.map((msg, i) => (
              <div key={i} className={`msg ${msg.role}`}>
                <div className="mlabel">{msg.role === "assistant" ? "⬡ Copilot" : "You"}</div>
                <div className="mcontent" dangerouslySetInnerHTML={{ __html: renderMarkdown(msg.content) }} />
              </div>
            ))}
            {loading && (
              <div className="msg assistant">
                <div className="mlabel">⬡ Copilot</div>
                <div className="mcontent">
                  {streamBuffer
                    ? <span dangerouslySetInnerHTML={{ __html: renderMarkdown(streamBuffer) }} />
                    : <span className="typing"><span /><span /><span /></span>
                  }
                </div>
              </div>
            )}
            <div ref={chatEndRef} />
          </div>

          <div className="qactions">
            {QUICK_PROMPTS.map(q => (
              <button key={q} className="qbtn" onClick={() => sendMessage(q)} disabled={loading}>{q}</button>
            ))}
          </div>

          <div className="irow">
            <input
              className="cinput"
              value={input}
              onChange={e => setInput(e.target.value)}
              onKeyDown={e => e.key === "Enter" && !e.shiftKey && sendMessage()}
              placeholder={loading ? "Analysing…" : "Ask about threats, IOCs, hunting queries…"}
              disabled={loading}
            />
            <button className="sbtn" onClick={() => sendMessage()} disabled={loading || !input.trim()}>
              {loading ? "…" : "↑"}
            </button>
          </div>
        </section>
      </div>

      {/* ── Action Modal ── */}
      {actionModal && (
        <div className="modal-bg" onClick={() => { setActionModal(null); setActionNote(""); }}>
          <div className="modal" onClick={e => e.stopPropagation()}>
            <div className="modal-title">
              {actionModal.type === "close" ? "Close Alert" : "Escalate Alert"}
            </div>
            <div className="modal-sub">
              {actionModal.type === "close"
                ? "Document the reason for closing this alert."
                : "Provide escalation details — team, tier, or context."}
            </div>
            <textarea
              className="modal-ta"
              value={actionNote}
              onChange={e => setActionNote(e.target.value)}
              placeholder={actionModal.type === "close" ? "Reason for closing…" : "Escalation target / context…"}
              rows={4}
              autoFocus
            />
            <div className="modal-actions">
              <button className="modal-cancel" onClick={() => { setActionModal(null); setActionNote(""); }}>Cancel</button>
              <button
                className={`modal-confirm mc-${actionModal.type}`}
                onClick={() => actionModal.type === "close"
                  ? closeAlert(actionModal.alertId, actionNote)
                  : escalateAlert(actionModal.alertId)
                }
              >
                {actionModal.type === "close" ? "Close Alert" : "Escalate"}
              </button>
            </div>
          </div>
        </div>
      )}

      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&family=IBM+Plex+Sans:wght@300;400;500&display=swap');
        *{box-sizing:border-box;margin:0;padding:0}
        .app{font-family:'IBM Plex Sans',sans-serif;background:#060a0e;color:#b8ccd8;min-height:100vh;display:flex;flex-direction:column}

        /* Topbar */
        .topbar{display:flex;align-items:center;gap:20px;padding:10px 18px;border-bottom:1px solid #162030;background:#080d12;flex-wrap:wrap}
        .logo{display:flex;align-items:center;gap:8px}
        .logo-text{font-family:'Space Mono',monospace;font-size:14px;font-weight:700;color:#ddeeff;letter-spacing:-0.5px}
        .logo-accent{color:#00e5ff}
        .stats-row{display:flex;gap:20px;flex:1}
        .stat{display:flex;flex-direction:column}
        .stat-val{font-family:'Space Mono',monospace;font-size:20px;line-height:1}
        .stat-label{font-size:9px;color:#3a5060;text-transform:uppercase;letter-spacing:.8px;margin-top:1px}
        .topbar-right{display:flex;gap:6px;align-items:center;flex-wrap:wrap}
        .ollama-status{display:flex;align-items:center;gap:5px;font-family:'Space Mono',monospace;font-size:10px;padding:3px 10px;border-radius:3px;border:1px solid #162030}
        .ollama-status.ok{color:#44ff88;border-color:#44ff8833;background:#44ff8809}
        .ollama-status.error{color:#ff6060;border-color:#ff606033;background:#ff606009}
        .ollama-status.checking{color:#ffcc00;border-color:#ffcc0033}
        .ollama-status .dot{width:6px;height:6px;border-radius:50%;background:currentColor}
        .ollama-status.ok .dot{animation:pulse 2s infinite}
        @keyframes pulse{0%,100%{opacity:1}50%{opacity:.4}}
        .src-badge{font-size:9px;font-family:'Space Mono',monospace;color:#3a5060;border:1px solid #162030;padding:2px 7px;border-radius:2px}

        /* Layout */
        .main{display:flex;flex:1;overflow:hidden;height:calc(100vh - 54px)}

        /* Alert queue */
        .alerts-panel{width:270px;min-width:230px;border-right:1px solid #162030;display:flex;flex-direction:column;flex-shrink:0}
        .panel-header{padding:9px 12px;border-bottom:1px solid #162030;font-family:'Space Mono',monospace;font-size:10px;color:#3a5060;text-transform:uppercase;letter-spacing:1px;display:flex;flex-direction:column;gap:7px;background:#080d12}
        .ftabs{display:flex;gap:3px;flex-wrap:wrap}
        .ftab{background:none;border:1px solid #162030;color:#3a5060;font-family:'Space Mono',monospace;font-size:8px;padding:2px 6px;border-radius:2px;cursor:pointer;text-transform:uppercase;transition:all .15s}
        .ftab:hover{color:#00e5ff;border-color:#00e5ff44}
        .ftab.active{color:#00e5ff;border-color:#00e5ff;background:#00e5ff0f}
        .alert-list{overflow-y:auto;flex:1;padding:7px;display:flex;flex-direction:column;gap:5px}
        .alert-list::-webkit-scrollbar{width:3px}
        .alert-list::-webkit-scrollbar-thumb{background:#162030;border-radius:2px}
        .acard{background:#0a1018;border:1px solid #162030;border-left:3px solid transparent;border-radius:4px;padding:9px 11px;cursor:pointer;transition:all .15s}
        .acard:hover{background:#0d1620;border-color:#253545}
        .acard.sel{background:#0d1620;border-color:#00e5ff33;border-left-color:#00e5ff !important}
        .acard.dimmed{opacity:.45}
        .atop{display:flex;justify-content:space-between;align-items:center;margin-bottom:4px}
        .aid{font-family:'Space Mono',monospace;font-size:9px;color:#3a5060}
        .sbadge{font-family:'Space Mono',monospace;font-size:8px;padding:1px 5px;border-radius:2px;border:1px solid}
        .atitle{font-size:12px;color:#c8d8e8;margin-bottom:5px;line-height:1.35}
        .ameta{display:flex;gap:7px;font-size:9px;color:#3a5060;margin-bottom:3px;flex-wrap:wrap}
        .asrc{color:#00e5ffaa}
        .aioc{font-family:'Space Mono',monospace;font-size:8px;color:#253545;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;margin-bottom:5px}
        .afooter{display:flex;align-items:center;gap:5px}
        .sdot{width:5px;height:5px;border-radius:50%;flex-shrink:0}
        .st-open{background:#ff6060;animation:pulse 2s infinite}
        .st-investigating{background:#ffcc00}
        .st-escalated{background:#ff8800}
        .st-resolved{background:#44ff88}
        .st-closed{background:#3a5060}
        .stext{font-size:9px;color:#3a5060}
        .tactic-tag{font-size:8px;font-family:'Space Mono',monospace;color:#00e5ff88;border:1px solid #00e5ff22;padding:1px 5px;border-radius:2px;margin-left:auto}
        .ihint{font-size:9px;color:#162030;flex-shrink:0}
        .acard:hover .ihint{color:#00e5ff}

        /* Detail panel */
        .detail-panel{width:310px;min-width:270px;border-right:1px solid #162030;display:flex;flex-direction:column;flex-shrink:0;background:#070c10}
        .detail-header{padding:10px 12px;border-bottom:1px solid #162030;background:#080d12;display:flex;flex-direction:column;gap:8px}
        .detail-id{font-family:'Space Mono',monospace;font-size:9px;color:#3a5060;margin-bottom:1px}
        .detail-title{font-size:12px;color:#c8d8e8;line-height:1.4}
        .action-btns{display:flex;gap:5px;flex-wrap:wrap}
        .act-btn{font-family:'Space Mono',monospace;font-size:9px;padding:3px 9px;border-radius:3px;border:1px solid;cursor:pointer;background:none;transition:all .15s;text-transform:uppercase}
        .act-resolve{color:#44ff88;border-color:#44ff8833}.act-resolve:hover{background:#44ff8820}
        .act-escalate{color:#ff8800;border-color:#ff880033}.act-escalate:hover{background:#ff880020}
        .act-close{color:#ff6060;border-color:#ff606033}.act-close:hover{background:#ff606020}
        .act-export{color:#00e5ff;border-color:#00e5ff33}.act-export:hover{background:#00e5ff15}
        .dtabs{display:flex;border-bottom:1px solid #162030;background:#080d12;padding:0 6px}
        .dtab{background:none;border:none;border-bottom:2px solid transparent;color:#3a5060;font-family:'Space Mono',monospace;font-size:9px;padding:7px 10px;cursor:pointer;text-transform:uppercase;transition:all .15s}
        .dtab:hover{color:#b8ccd8}
        .dtab.active{color:#00e5ff;border-bottom-color:#00e5ff}
        .detail-body{flex:1;overflow-y:auto;padding:12px;display:flex;flex-direction:column}
        .detail-body::-webkit-scrollbar{width:3px}
        .detail-body::-webkit-scrollbar-thumb{background:#162030;border-radius:2px}

        /* Meta grid */
        .meta-grid{display:flex;flex-direction:column;gap:6px;margin-bottom:16px;padding:10px;background:#0a1018;border:1px solid #162030;border-radius:4px}
        .meta-row{display:flex;justify-content:space-between;align-items:baseline;gap:8px}
        .meta-k{font-family:'Space Mono',monospace;font-size:9px;color:#3a5060;text-transform:uppercase;flex-shrink:0}
        .meta-v{font-size:11px;color:#b8ccd8;text-align:right;word-break:break-all}

        /* Timeline */
        .tl-label-hdr{font-family:'Space Mono',monospace;font-size:9px;color:#3a5060;text-transform:uppercase;letter-spacing:.8px;margin-bottom:10px}
        .timeline{display:flex;flex-direction:column;position:relative;padding-left:0}
        .timeline::before{content:'';position:absolute;left:7px;top:8px;bottom:8px;width:1px;background:#162030;z-index:0}
        .tl-entry{display:flex;gap:12px;align-items:flex-start;padding-bottom:14px;position:relative}
        .tl-dot{width:15px;height:15px;border-radius:50%;flex-shrink:0;border:2px solid #060a0e;position:relative;z-index:1;margin-top:1px}
        .tl-body{flex:1;min-width:0}
        .tl-action{font-size:11px;color:#b8ccd8;font-weight:500}
        .tl-note{font-size:10px;color:#3a5060;margin-top:3px;font-style:italic;word-break:break-word}
        .tl-meta{font-family:'Space Mono',monospace;font-size:9px;color:#253545;margin-top:3px}

        /* Notes */
        .notes-panel{display:flex;flex-direction:column;flex:1;gap:10px}
        .notes-list{flex:1;display:flex;flex-direction:column;gap:8px;overflow-y:auto;min-height:0}
        .note-card{background:#0a1018;border:1px solid #162030;border-radius:4px;padding:8px 10px}
        .note-body{font-size:12px;color:#b8ccd8;line-height:1.5;word-break:break-word}
        .note-time{font-family:'Space Mono',monospace;font-size:9px;color:#253545;margin-top:4px}
        .empty-msg{font-size:11px;color:#253545;text-align:center;padding:24px 0}
        .note-form{display:flex;flex-direction:column;gap:6px;flex-shrink:0}
        .note-ta{background:#0a1018;border:1px solid #162030;color:#b8ccd8;font-family:'IBM Plex Sans',sans-serif;font-size:12px;padding:8px;border-radius:4px;resize:none;outline:none;transition:border-color .15s;width:100%}
        .note-ta:focus{border-color:#00e5ff33}
        .note-add{background:none;border:1px solid #00e5ff33;color:#00e5ff;font-family:'Space Mono',monospace;font-size:9px;padding:5px 12px;border-radius:3px;cursor:pointer;text-transform:uppercase;transition:all .15s;align-self:flex-end}
        .note-add:hover{background:#00e5ff15}

        /* IOC panel */
        .ioc-panel{display:flex;flex-direction:column;gap:10px}
        .ioc-raw-label{font-family:'Space Mono',monospace;font-size:9px;color:#3a5060;text-transform:uppercase;margin-bottom:2px}
        .ioc-raw-val{font-family:'Space Mono',monospace;font-size:10px;color:#253545;background:#0a1018;border:1px solid #162030;border-radius:3px;padding:7px 9px;word-break:break-all;line-height:1.5}
        .ioc-items{display:flex;flex-direction:column;gap:6px}
        .ioc-item{display:flex;align-items:center;gap:7px;background:#0a1018;border:1px solid #162030;border-radius:3px;padding:5px 8px}
        .ioc-tag{font-family:'Space Mono',monospace;font-size:8px;padding:1px 6px;border-radius:2px;border:1px solid;flex-shrink:0;text-transform:uppercase}
        .ioc-ip{color:#ff8800;border-color:#ff880033;background:#ff880011}
        .ioc-hash{color:#ff4444;border-color:#ff444433;background:#ff444411}
        .ioc-proc{color:#ffcc00;border-color:#ffcc0033;background:#ffcc0011}
        .ioc-port{color:#00e5ff;border-color:#00e5ff33;background:#00e5ff11}
        .ioc-val{font-family:'Space Mono',monospace;font-size:9px;color:#b8ccd8;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
        .ioc-copy{background:none;border:none;color:#3a5060;cursor:pointer;font-size:13px;padding:0 2px;transition:color .15s;flex-shrink:0;line-height:1}
        .ioc-copy:hover{color:#00e5ff}
        .ioc-enrich-btn{margin-top:4px;width:100%;text-align:center;justify-content:center}

        /* Chat panel */
        .chat-panel{flex:1;display:flex;flex-direction:column;min-width:0}
        .ph2{flex-direction:row;justify-content:space-between;align-items:center}
        .model-pill{font-family:'Space Mono',monospace;font-size:9px;color:#00e5ff;border:1px solid #00e5ff33;padding:2px 8px;border-radius:2px;background:#00e5ff0a}
        .messages{flex:1;overflow-y:auto;padding:14px;display:flex;flex-direction:column;gap:14px}
        .messages::-webkit-scrollbar{width:3px}
        .messages::-webkit-scrollbar-thumb{background:#162030;border-radius:2px}
        .msg{display:flex;flex-direction:column;gap:4px}
        .msg.user{align-items:flex-end}
        .mlabel{font-family:'Space Mono',monospace;font-size:9px;color:#3a5060;padding:0 2px}
        .msg.user .mlabel{color:#00e5ff55}
        .mcontent{background:#0a1018;border:1px solid #162030;border-radius:4px;padding:10px 13px;font-size:13px;line-height:1.7;max-width:92%}
        .msg.user .mcontent{background:#0d1a26;border-color:#00e5ff1a;max-width:78%}
        .mcontent strong{color:#ddeeff}
        .mcontent code{font-family:'Space Mono',monospace;font-size:10px;color:#00e5ff;background:#00e5ff0f;padding:1px 5px;border-radius:2px}
        .mcontent h1,.mcontent h2,.mcontent h3{color:#ddeeff;font-size:13px;font-weight:500;margin:8px 0 3px}
        .mcontent .li{padding:2px 0 2px 10px;color:#b8ccd8;position:relative}
        .mcontent .li::before{content:'›';position:absolute;left:0;color:#00e5ff55}
        .typing{display:flex;gap:4px;align-items:center}
        .typing span{width:5px;height:5px;border-radius:50%;background:#00e5ff;animation:bounce 1.2s infinite}
        .typing span:nth-child(2){animation-delay:.2s}
        .typing span:nth-child(3){animation-delay:.4s}
        @keyframes bounce{0%,80%,100%{transform:scale(.5);opacity:.3}40%{transform:scale(1);opacity:1}}
        .qactions{display:flex;gap:5px;padding:9px 14px;border-top:1px solid #162030;flex-wrap:wrap;background:#080d12}
        .qbtn{background:none;border:1px solid #162030;color:#3a5060;font-size:10px;padding:4px 9px;border-radius:3px;cursor:pointer;transition:all .15s;font-family:'IBM Plex Sans',sans-serif;text-align:left}
        .qbtn:hover:not(:disabled){border-color:#00e5ff33;color:#00e5ff;background:#00e5ff08}
        .qbtn:disabled{opacity:.4;cursor:not-allowed}
        .irow{display:flex;gap:7px;padding:11px 14px;border-top:1px solid #162030;background:#080d12}
        .cinput{flex:1;background:#0a1018;border:1px solid #162030;color:#b8ccd8;font-family:'IBM Plex Sans',sans-serif;font-size:13px;padding:8px 12px;border-radius:4px;outline:none;transition:border-color .15s}
        .cinput:focus{border-color:#00e5ff33}
        .cinput::placeholder{color:#253545}
        .cinput:disabled{opacity:.5}
        .sbtn{background:#00e5ff;border:none;color:#060a0e;font-size:15px;font-weight:700;width:36px;height:36px;border-radius:4px;cursor:pointer;transition:all .15s;display:flex;align-items:center;justify-content:center;flex-shrink:0}
        .sbtn:hover:not(:disabled){background:#33eeff}
        .sbtn:disabled{background:#162030;color:#253545;cursor:not-allowed}

        /* Modal */
        .modal-bg{position:fixed;inset:0;background:#000000bb;display:flex;align-items:center;justify-content:center;z-index:200;backdrop-filter:blur(3px)}
        .modal{background:#0d1620;border:1px solid #253545;border-radius:6px;padding:22px;width:380px;display:flex;flex-direction:column;gap:12px;box-shadow:0 20px 60px #000000aa}
        .modal-title{font-family:'Space Mono',monospace;font-size:12px;color:#ddeeff;font-weight:700}
        .modal-sub{font-size:11px;color:#3a5060;line-height:1.5}
        .modal-ta{background:#0a1018;border:1px solid #162030;color:#b8ccd8;font-family:'IBM Plex Sans',sans-serif;font-size:12px;padding:8px;border-radius:4px;resize:none;outline:none;transition:border-color .15s;width:100%;line-height:1.5}
        .modal-ta:focus{border-color:#00e5ff33}
        .modal-actions{display:flex;gap:8px;justify-content:flex-end}
        .modal-cancel{background:none;border:1px solid #162030;color:#3a5060;font-family:'Space Mono',monospace;font-size:9px;padding:5px 14px;border-radius:3px;cursor:pointer;transition:all .15s;text-transform:uppercase}
        .modal-cancel:hover{border-color:#253545;color:#b8ccd8}
        .modal-confirm{font-family:'Space Mono',monospace;font-size:9px;padding:5px 14px;border-radius:3px;cursor:pointer;border:1px solid;background:none;transition:all .15s;text-transform:uppercase}
        .mc-close{color:#ff6060;border-color:#ff606033}.mc-close:hover{background:#ff606020}
        .mc-escalate{color:#ff8800;border-color:#ff880033}.mc-escalate:hover{background:#ff880020}

        /* Import */
        .import-btn{font-family:'Space Mono',monospace;font-size:9px;padding:3px 9px;border-radius:3px;border:1px solid #00e5ff44;color:#00e5ff;background:none;cursor:pointer;transition:all .15s;text-transform:uppercase}
        .import-btn:hover{background:#00e5ff15}
        .sample-btn{color:#3a5060;border-color:#162030}
        .sample-btn:hover{color:#b8ccd8;background:#162030}
        .import-toast{position:fixed;bottom:20px;right:20px;z-index:300;font-family:'Space Mono',monospace;font-size:11px;padding:10px 16px;border-radius:4px;border:1px solid;animation:fadeup .2s ease}
        .import-toast.ok{color:#44ff88;border-color:#44ff8833;background:#060a0e}
        .import-toast.err{color:#ff6060;border-color:#ff606033;background:#060a0e}
        @keyframes fadeup{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:translateY(0)}}
      `}</style>
    </div>
  );
}
