/**
 * dsh-jwt-audit — Browser UI (Apple HIG JWT Audit Workbench, zero external deps).
 */
window.__ModuleLoader__.load({
  id: "dsh-jwt-audit",
  factory: (require) => {
    const React = require("react");
    const { useState, useEffect, useCallback } = React;
    const h = React.createElement;

    const PANEL_ID = "dsh-jwt-audit-panel";
    const SIDE_ID = "dsh-jwt-audit-side";
    const API_BASE = "/dsh-jwt-audit/api";
    const STYLE_ID = "dsh-jwt-audit-style";

    const I18N = {
      "en": {
        "filesScanned": "Files",
        "critical": "Critical",
        "liveAlerts": "Live Alerts",
        "scanning": "Auditing...",
        "title": "JWT Audit",
        "subtitle": "Unverified decode · alg none · Missing algorithms · Hardcoded Secret · No exp · localStorage",
        "auditTab": "JWT Flaws",
        "guardTab": "Hardened Helper Gen",
        "hits": "JWT Flaws",
        "scanBtn": "Audit JWT Usage",
        "genBtn": "Generate Hardened Helpers",
        "noScan": "Click Audit JWT Usage to find unverified decodes, algorithm confusion, hardcoded secrets and never-expiring tokens.",
        "cleanMsg": "No JWT verification, algorithm, secret, or expiry flaws detected."
      },
      "zh": {
        "filesScanned": "已扫文件",
        "critical": "高危",
        "liveAlerts": "写入告警",
        "scanning": "正在审计...",
        "title": "JWT Audit 令牌误用审计",
        "subtitle": "未验签 decode · alg none · 缺 algorithms · 硬编码密钥 · 无 exp · localStorage",
        "auditTab": "令牌缺陷",
        "guardTab": "加固函数生成",
        "hits": "令牌缺陷",
        "scanBtn": "审计 JWT 用法",
        "genBtn": "生成加固签发/校验",
        "noScan": "点击「审计 JWT 用法」，找出可被伪造、永不过期或密钥写死的令牌逻辑。",
        "cleanMsg": "未发现 JWT 验签、算法、密钥或过期缺陷，令牌稳稳当当！"
      }
    };

    const CSS = `
.jw-root { --jw-bg:#f5f5f7; --jw-surface:#ffffff; --jw-glass:rgba(255,255,255,0.78); --jw-fill:rgba(118,118,128,0.12); --jw-border:rgba(60,60,67,0.12); --jw-text:#1d1d1f; --jw-text-2:rgba(29,29,31,0.68); --jw-blue:#0071e3; --jw-green:#248a3d; --jw-red:#d70015; --jw-red-tint:rgba(255,59,48,0.14); --jw-font:-apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","PingFang SC",sans-serif; --jw-mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace; font-family:var(--jw-font); color:var(--jw-text); background:var(--jw-bg); height:100%; display:flex; flex-direction:column; overflow:hidden; -webkit-font-smoothing:antialiased; }
html.dark .jw-root,[data-theme="dark"] .jw-root,[data-color-mode="dark"] .jw-root { --jw-bg:#000000; --jw-surface:#1c1c1e; --jw-glass:rgba(28,28,30,0.78); --jw-fill:rgba(118,118,128,0.24); --jw-border:rgba(255,255,255,0.12); --jw-text:#f5f5f7; --jw-text-2:rgba(245,245,247,0.70); --jw-blue:#0a84ff; --jw-green:#30d158; --jw-red:#ff453a; --jw-red-tint:rgba(255,69,58,0.18); }
@media (prefers-color-scheme:dark) { .jw-root { --jw-bg:#000000; --jw-surface:#1c1c1e; --jw-glass:rgba(28,28,30,0.78); --jw-fill:rgba(118,118,128,0.24); --jw-border:rgba(255,255,255,0.12); --jw-text:#f5f5f7; --jw-text-2:rgba(245,245,247,0.70); --jw-blue:#0a84ff; --jw-green:#30d158; --jw-red:#ff453a; --jw-red-tint:rgba(255,69,58,0.18); } }
.jw-num { font-variant-numeric:tabular-nums; }
.jw-bar { display:flex; align-items:center; justify-content:space-between; gap:10px; padding:12px 16px; background:var(--jw-glass); backdrop-filter:blur(20px) saturate(180%); border-bottom:1px solid var(--jw-border); flex-wrap:wrap; }
.jw-seg { display:inline-flex; padding:2px; gap:2px; background:var(--jw-fill); border-radius:10px; }
.jw-seg button { border:0; background:transparent; color:var(--jw-text-2); font-size:12px; font-weight:500; padding:4px 10px; border-radius:8px; cursor:pointer; }
.jw-seg button[aria-selected="true"] { background:var(--jw-surface); color:var(--jw-text); box-shadow:0 1px 3px rgba(0,0,0,0.12); }
.jw-btn { border:0; border-radius:9999px; font-size:12px; font-weight:500; padding:6px 13px; cursor:pointer; background:var(--jw-fill); color:var(--jw-text); }
.jw-btn-primary { background:var(--jw-blue); color:#fff; }
.jw-body { flex:1; overflow-y:auto; padding:14px 16px; display:flex; flex-direction:column; gap:12px; }
.jw-bento { display:grid; grid-template-columns:repeat(auto-fit,minmax(135px,1fr)); gap:10px; }
.jw-card { background:var(--jw-surface); border:1px solid var(--jw-border); border-radius:14px; padding:13px 15px; }
.jw-kpi-label { font-size:11px; color:var(--jw-text-2); font-weight:500; }
.jw-kpi-val { font-size:21px; font-weight:600; letter-spacing:-0.025em; margin-top:3px; }
.jw-pill { display:inline-flex; align-items:center; gap:6px; padding:3px 9px; border-radius:9999px; font-size:11px; font-weight:600; border:1px solid var(--jw-border); background:var(--jw-fill); cursor:pointer; }
.jw-badge { display:inline-flex; align-items:center; padding:2px 8px; border-radius:9999px; font-size:11px; font-weight:600; }
.jw-area { width:100%; min-height:110px; box-sizing:border-box; background:var(--jw-fill); border:1px solid transparent; border-radius:10px; padding:9px 11px; color:var(--jw-text); font-family:var(--jw-mono); font-size:12px; outline:none; resize:vertical; }
`;

    function ensureStyle() { if (typeof document !== "undefined" && !document.getElementById(STYLE_ID)) { const el = document.createElement("style"); el.id = STYLE_ID; el.textContent = CSS; document.head.appendChild(el); } }
    function GlyphIcon({ size = 18 }) {
      return h("svg", { width: size, height: size, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 1.75, strokeLinecap: "round", strokeLinejoin: "round" },
        h("path", { d: "M11.5 12L10.9 14L9.3 15.4L7.2 15.4L5.4 14L4.5 12L5.4 10L7.2 8.6L9.3 8.6L10.9 10L11.5 12M11.5 12L20 12M16.5 12L16.5 15M19.5 12L19.5 15" })
      );
    }
    async function apiFetch(route, opts = {}) { const res = await fetch(`${API_BASE}${route}`, { headers: { "Content-Type": "application/json", ...(opts.headers || {}) }, ...opts }); return res.json(); }
    class ErrorBoundary extends React.Component {
      constructor(props) { super(props); this.state = { error: null }; }
      static getDerivedStateFromError(error) { return { error }; }
      render() { return this.state.error ? h("div", { className: "jw-root", style: { padding: 16 } }, String(this.state.error.message || this.state.error)) : this.props.children; }
    }

    function MainPanel({ defaultLang = "zh" }) {
      const [lang, setLang] = useState(defaultLang);
      const t = I18N[lang] || I18N.en;
      const [tab, setTab] = useState("audit");
      const [state, setState] = useState(null);
      const [scan, setScan] = useState(null);
      const [ifaceIn, setIfaceIn] = useState("alg=RS256 issuer=https://auth.example.com audience=api ttl=15m");
      const [gRes, setGRes] = useState(null);
      const [busy, setBusy] = useState(false);

      useEffect(() => { ensureStyle(); }, []);
      const refresh = useCallback(async () => { try { const r = await apiFetch("/state"); if (r?.ok) { setState(r); if (r.lastScan) setScan(r.lastScan); } } catch {} }, []);
      useEffect(() => { refresh(); }, [refresh]);

      async function runScan() { setBusy(true); try { const r = await apiFetch("/scan", { method: "POST", body: JSON.stringify({}) }); if (r?.ok) setScan(r); } finally { setBusy(false); } }
      async function genGuard() { setBusy(true); try { setGRes(await apiFetch("/generate", { method: "POST", body: JSON.stringify({ input: ifaceIn }) })); } finally { setBusy(false); } }

      return h("div", { className: "jw-root" },
        h("div", { className: "jw-bar" },
          h("div", { style: { display: "flex", alignItems: "center", gap: 10 } }, h(GlyphIcon, { size: 19 }),
            h("div", null, h("div", { style: { fontSize: 14, fontWeight: 600, letterSpacing: "-0.02em" } }, t.title), h("div", { style: { fontSize: 11, color: "var(--jw-text-2)" } }, t.subtitle))
          ),
          h("div", { style: { display: "flex", alignItems: "center", gap: 8 } },
            h("div", { className: "jw-seg" },
              h("button", { "aria-selected": tab === "audit", onClick: () => setTab("audit") }, t.auditTab),
              h("button", { "aria-selected": tab === "guard", onClick: () => setTab("guard") }, t.guardTab)
            ),
            h("button", { className: "jw-btn", onClick: () => setLang(lang === "zh" ? "en" : "zh") }, lang === "zh" ? "EN" : "中文"),
            h("button", { className: "jw-btn jw-btn-primary", disabled: busy, onClick: runScan }, busy ? t.scanning : t.scanBtn)
          )
        ),
        h("div", { className: "jw-body" },
          h("div", { className: "jw-bento jw-num" },
            h("div", { className: "jw-card" }, h("div", { className: "jw-kpi-label" }, t.filesScanned), h("div", { className: "jw-kpi-val" }, scan?.filesScanned ?? 0)),
            h("div", { className: "jw-card" }, h("div", { className: "jw-kpi-label" }, t.hits), h("div", { className: "jw-kpi-val", style: { color: (scan?.totalFindings || 0) > 0 ? "var(--jw-red)" : "var(--jw-green)" } }, scan?.totalFindings ?? 0)),
            h("div", { className: "jw-card" }, h("div", { className: "jw-kpi-label" }, t.critical), h("div", { className: "jw-kpi-val", style: { color: (scan?.criticalCount || 0) > 0 ? "var(--jw-red)" : "var(--jw-text)" } }, scan?.criticalCount ?? 0)),
            h("div", { className: "jw-card" }, h("div", { className: "jw-kpi-label" }, t.liveAlerts), h("div", { className: "jw-kpi-val" }, state?.liveAlerts?.length ?? 0))
          ),
          tab === "audit" && (!scan ? h("div", { className: "jw-card", style: { color: "var(--jw-text-2)", fontSize: 13 } }, t.noScan)
            : scan.totalFindings === 0 ? h("div", { className: "jw-card", style: { color: "var(--jw-green)", fontSize: 13, fontWeight: 500 } }, t.cleanMsg)
            : h("div", { style: { display: "flex", flexDirection: "column", gap: 8 } },
                ...scan.findings.slice(0, 60).map((f, idx) => h("div", { key: idx, className: "jw-card" },
                  h("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center" } },
                    h("span", { style: { fontFamily: "var(--jw-mono)", fontWeight: 600, fontSize: 12.5 } }, `${f.file}:${f.line}:${f.column}`),
                    h("span", { className: "jw-badge", style: { background: "var(--jw-red-tint)", color: "var(--jw-red)" } }, `${f.severity} · ${f.ruleId}`)
                  ),
                  h("div", { style: { fontSize: 12, color: "var(--jw-text-2)", marginTop: 4 } }, f.message),
                  h("div", { style: { fontSize: 11.5, color: "var(--jw-green)", marginTop: 4 } }, f.fixHint)
                )))),
          tab === "guard" && h("div", { className: "jw-card", style: { display: "flex", flexDirection: "column", gap: 10 } },
            h("textarea", { className: "jw-area", value: ifaceIn, onChange: (e) => setIfaceIn(e.target.value) }),
            h("div", null, h("button", { className: "jw-btn jw-btn-primary", disabled: busy, onClick: genGuard }, t.genBtn)),
            gRes && h("pre", { style: { fontFamily: "var(--jw-mono)", fontSize: 11.5, background: "var(--jw-fill)", padding: "8px 10px", borderRadius: 10, margin: 0, overflowX: "auto" } }, gRes.code || JSON.stringify(gRes, null, 2))
          )
        )
      );
    }

    function HeaderPill({ onClick }) {
      const [scan, setScan] = useState(null);
      useEffect(() => { ensureStyle(); let a = true; const l = async () => { try { const r = await apiFetch("/state"); if (a && r?.ok) setScan(r.lastScan); } catch {} }; l(); const t = setInterval(l, 15000); return () => { a = false; clearInterval(t); }; }, []);
      const c = scan?.totalFindings ?? 0;
      return h("button", { className: "jw-pill jw-num", onClick, title: "Open JWT Audit" },
        h("span", { style: { width: 7, height: 7, borderRadius: "50%", background: !scan ? "#8e8e93" : c > 0 ? "#ff3b30" : "#34c759", display: "inline-block" } }),
        h("span", null, scan ? `JWT · ${c} flaws` : "JWT · Ready")
      );
    }

    function apply(ctx) {
      const lang = String(ctx?.locale?.current || (typeof navigator !== "undefined" ? navigator.language : "zh")).toLowerCase().startsWith("zh") ? "zh" : "en";
      const wrap = () => () => h(ErrorBoundary, null, h(MainPanel, { defaultLang: lang }));
      try {
        ctx.slots?.inject?.("main", function* () { yield ctx.slots.register({ name: "main", key: PANEL_ID }, wrap()); });
        ctx.slots?.inject?.("sidebar.panellist", () => ctx.slots.register({ name: "sidebar.panellist", id: PANEL_ID, order: 78, label: () => "JWT Audit" }, () => h(GlyphIcon, { size: 18 })));
      } catch {}
      try {
        ctx.effect?.(() => ctx.sidebarRightTabs?.register?.({
          id: SIDE_ID, kind: SIDE_ID, priority: "extension", title: () => "JWT Audit",
          guide: [{ id: "jwguide", order: 68, title: () => "JWT Audit", description: () => "JWT Misuse Auditor" }],
        }), "dsh-jwt-audit: side tab");
        ctx.slots?.inject?.("sidebar.right.pane.tab", () => ctx.slots.register({ name: "sidebar.right.pane.tab", key: SIDE_ID }, wrap()));
        ctx.slots?.inject?.("conversation.session.header.utilities", () => ctx.slots.register({ name: "conversation.session.header.utilities", id: "dsh-jwt-audit-hdr", order: 50 }, () =>
          h(HeaderPill, { onClick: () => ctx.sidebarRight?.open?.({ kind: SIDE_ID }) || ctx.layout?.openPanel?.(PANEL_ID) })
        ));
      } catch {}
    }

    return { apply, inject: ["slots", "locale", "sidebarRightTabs", "sidebarRight", "layout"] };
  },
});
