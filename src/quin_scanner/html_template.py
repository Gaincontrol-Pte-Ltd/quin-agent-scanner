"""Self-contained HTML report template for Quin Scanner.

The single placeholder ``{{REPORT_DATA_JSON}}`` is replaced at render time
with the JSON-serialised ``ScanReport.to_dict()`` output.
"""

HTML_TEMPLATE: str = """\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Quin Scanner Report</title>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --color-bg:#fafafa;
  --color-surface:#ffffff;
  --color-border:#e5e5e5;
  --color-text:#171717;
  --color-muted:#737373;
  --color-high:#ef4444;
  --color-medium:#f59e0b;
  --color-low:#22c55e;
  --color-accent:#6366f1;
  --color-brand:#e25e47;
  --color-brand-soft:#fbece4;
  --color-cream:#fdf6ec;
  --color-cream-deep:#f5e6d3;
  --font-sans:system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
  --font-mono:ui-monospace,SFMono-Regular,'SF Mono',Menlo,Consolas,monospace;
  --radius-sm:4px;
  --radius-md:8px;
  --radius-lg:12px;
  --shadow-sm:0 1px 2px 0 rgba(0,0,0,.05);
  --shadow-md:0 4px 6px -1px rgba(0,0,0,.07),0 2px 4px -2px rgba(0,0,0,.05);
  --transition:150ms ease;
}
html{font-size:15px;-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}
body{font-family:var(--font-sans);background:var(--color-bg);color:var(--color-text);line-height:1.6}
.container{max-width:1120px;margin:0 auto;padding:0 24px}

/* ---------- Header ---------- */
.header{position:relative;background:radial-gradient(circle at 88% 120%,rgba(226,94,71,.22) 0%,transparent 55%),linear-gradient(135deg,#1a1d24 0%,#22262f 55%,#2a2118 100%);border-bottom:1px solid #0e1014;padding:30px 0 28px;overflow:hidden}
.header::before{content:"";position:absolute;inset:0;background:radial-gradient(circle at 8% 20%,rgba(245,230,211,.08) 0%,transparent 50%);pointer-events:none}
.header::after{content:"";position:absolute;left:0;right:0;bottom:0;height:2px;background:linear-gradient(90deg,transparent 0%,var(--color-brand) 30%,var(--color-cream-deep) 70%,transparent 100%);opacity:.75}
.header-inner{position:relative;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:20px}
.brand{display:flex;align-items:center;gap:18px;min-width:0}
.brand-logo{height:42px;width:auto;display:block;flex-shrink:0;filter:drop-shadow(0 1px 2px rgba(0,0,0,.25))}
.brand-divider{width:1px;height:36px;background:linear-gradient(180deg,transparent,rgba(245,230,211,.35),transparent);flex-shrink:0}
.brand-text{display:flex;flex-direction:column;gap:3px;min-width:0}
.brand-wordmark{font-size:1.32rem;font-weight:700;letter-spacing:-.025em;color:var(--color-cream);line-height:1.1}
.brand-wordmark .brand-accent{color:var(--color-brand);font-weight:700}
.brand-tagline{font-size:.7rem;font-weight:600;color:rgba(245,230,211,.65);letter-spacing:.12em;text-transform:uppercase}
.header-meta{font-size:.8rem;color:rgba(245,230,211,.7);text-align:right;word-break:break-all;display:flex;flex-direction:column;gap:4px;align-items:flex-end}
.header-meta__repo{font-weight:600;color:var(--color-cream)}
.header-meta__repo a{color:var(--color-cream);text-decoration:none;border-bottom:1px dotted var(--color-brand)}
.header-meta__repo a:hover{color:var(--color-brand);border-bottom-color:var(--color-brand)}
.header-meta__time{font-size:.7rem;color:rgba(245,230,211,.55);font-family:var(--font-mono);letter-spacing:.02em}

/* ---------- Hero Cards ---------- */
.hero{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin-top:28px}
.hero-card{background:var(--color-surface);border:1px solid var(--color-border);border-radius:var(--radius-lg);padding:20px 24px;border-left:4px solid var(--color-border);transition:box-shadow var(--transition)}
.hero-card:hover{box-shadow:var(--shadow-md)}
.hero-card--green{border-left-color:var(--color-low)}
.hero-card--yellow{border-left-color:var(--color-medium)}
.hero-card--red{border-left-color:var(--color-high)}
.hero-card--accent{border-left-color:var(--color-accent)}
.hero-card__title{font-size:1.35rem;font-weight:700;letter-spacing:-.02em;margin-bottom:2px}
.hero-card__sub{font-size:.8rem;color:var(--color-muted);font-weight:500}

/* ---------- Capability Pills ---------- */
.pills{display:flex;flex-wrap:wrap;gap:6px;margin-top:20px}
.pill{display:inline-block;padding:3px 10px;border-radius:9999px;font-size:.75rem;font-weight:500;background:#f3f4f6;color:#374151;border:1px solid #e5e7eb;white-space:nowrap}
.pill--red{background:#fef2f2;color:#991b1b;border-color:#fecaca}
.pill--blue{background:#eff6ff;color:#1e40af;border-color:#bfdbfe}
.pill--indigo{background:#eef2ff;color:#3730a3;border-color:#c7d2fe}
.pill--emerald{background:#ecfdf5;color:#065f46;border-color:#a7f3d0}
.pill--amber{background:#fffbeb;color:#92400e;border-color:#fde68a}
.pill--orange{background:#fff7ed;color:#9a3412;border-color:#fed7aa}
.pill--gray{background:#f9fafb;color:#4b5563;border-color:#e5e7eb}
.skill-card{border:1px solid #e5e7eb;border-radius:10px;margin:0 0 10px;background:#fff}
.skill-card>summary{cursor:pointer;list-style:none;padding:12px 14px;display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.skill-card>summary::-webkit-details-marker{display:none}
.skill-card__name{font-weight:600}
.skill-card__meta{color:#6b7280;font-size:.8rem}
.skill-card__body{padding:0 14px 12px;border-top:1px solid #f3f4f6}
.skill-card__finding{padding:8px 0;border-bottom:1px solid #f3f4f6;font-size:.85rem}
.skill-card__finding:last-child{border-bottom:none}
.skill-card__evidence{font-family:ui-monospace,monospace;font-size:.78rem;color:#374151;background:#f9fafb;padding:4px 6px;border-radius:4px;display:block;margin-top:4px;white-space:pre-wrap;word-break:break-word}
.risk-signal{display:block;padding:6px 10px;border-radius:var(--radius-sm);font-size:.78rem;font-weight:500;line-height:1.5;background:#fef2f2;color:#991b1b;border:1px solid #fecaca;word-wrap:break-word;overflow-wrap:break-word}
.risk-signal--critical{background:#7f1d1d;color:#fff5f5;border-color:#7f1d1d}
.risk-signal--high{background:#fef2f2;color:#991b1b;border-color:#fecaca}
.risk-signal--medium{background:#fffbeb;color:#92400e;border-color:#fde68a}
.risk-signal--low{background:#f9fafb;color:#4b5563;border-color:#e5e7eb}
.risk-signal--info{background:#eff6ff;color:#1e40af;border-color:#bfdbfe}
.risk-signal__sev{display:inline-block;padding:1px 6px;margin-right:6px;border-radius:3px;font-size:.65rem;font-weight:700;letter-spacing:.04em;text-transform:uppercase;background:rgba(0,0,0,.12);color:inherit;vertical-align:1px}
.risk-detail__label{font-size:.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.04em;color:var(--color-muted);margin-bottom:.25rem}
.risk-detail__scanner{font-size:.65rem;opacity:.6;font-style:italic}
.doc-link{color:inherit;text-decoration:underline;text-decoration-style:dotted;text-underline-offset:2px}
.doc-link:hover{color:var(--color-accent);text-decoration-style:solid}
.doc-link--icon{display:inline-block;margin-left:6px;font-size:.78rem;text-decoration:none;opacity:.7}
.doc-link--icon:hover{opacity:1;text-decoration:none}
.reg-chips{display:inline-flex;flex-wrap:wrap;gap:.25rem;margin-left:.35rem;vertical-align:middle}
.reg-chip{font-size:.65rem;line-height:1.4;padding:0 .35rem;border:1px solid var(--color-border);border-radius:.6rem;color:inherit;text-decoration:none;white-space:normal;overflow-wrap:anywhere;max-width:100%;opacity:.85}
.reg-chip:hover{opacity:1;text-decoration:underline}

/* ---------- Summary ---------- */
.summary{margin-top:16px;padding:16px 20px;background:var(--color-surface);border:1px solid var(--color-border);border-radius:var(--radius-md);font-size:.9rem;line-height:1.7;color:#404040}
.summary--empty{color:var(--color-muted);font-style:italic}

/* ---------- Tab Bar ---------- */
.tab-bar{display:flex;gap:0;border-bottom:1px solid var(--color-border);margin-top:32px;overflow-x:auto;-webkit-overflow-scrolling:touch}
.tab-btn{padding:10px 18px;font-size:.82rem;font-weight:500;color:var(--color-muted);background:none;border:none;border-bottom:2px solid transparent;cursor:pointer;white-space:nowrap;transition:color var(--transition),border-color var(--transition)}
.tab-btn:hover{color:var(--color-text)}
.tab-btn--active{color:var(--color-accent);border-bottom-color:var(--color-accent);font-weight:600}

/* ---------- Tab Panels ---------- */
.panel{display:none;margin-top:20px;margin-bottom:48px}
.panel--active{display:block}

/* ---------- Tables ---------- */
.tbl-wrap{overflow-x:auto;border:1px solid var(--color-border);border-radius:var(--radius-md);background:var(--color-surface)}
table{width:100%;border-collapse:collapse;font-size:.82rem}
thead{background:#f9fafb}
th{padding:10px 14px;text-align:left;font-weight:600;color:var(--color-muted);font-size:.75rem;text-transform:uppercase;letter-spacing:.04em;border-bottom:1px solid var(--color-border);cursor:pointer;user-select:none;white-space:nowrap}
th:hover{color:var(--color-text)}
th .sort-arrow{margin-left:4px;font-size:.65rem;opacity:.5}
th .sort-arrow--active{opacity:1;color:var(--color-accent)}
td{padding:9px 14px;border-bottom:1px solid #f3f4f6;vertical-align:top;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
tr:last-child td{border-bottom:none}
tr:hover td{background:#fafbfc}
.cell-mono{font-family:var(--font-mono);font-size:.78rem}
.confidence-pill{display:inline-block;padding:2px 8px;border-radius:9999px;font-size:.72rem;font-weight:600}
.confidence-pill--high{background:#dcfce7;color:#166534}
.confidence-pill--med{background:#fef9c3;color:#854d0e}
.confidence-pill--low{background:#fee2e2;color:#991b1b}

/* ---------- Pagination ---------- */
.pagination{display:flex;align-items:center;justify-content:space-between;padding:12px 14px;border-top:1px solid var(--color-border);font-size:.8rem;color:var(--color-muted)}
.pagination button{padding:5px 14px;font-size:.78rem;border:1px solid var(--color-border);border-radius:var(--radius-sm);background:var(--color-surface);color:var(--color-text);cursor:pointer;transition:all var(--transition)}
.pagination button:hover:not(:disabled){background:#f3f4f6;border-color:#d4d4d4}
.pagination button:disabled{opacity:.4;cursor:not-allowed}
.pagination-btns{display:flex;gap:6px}

/* ---------- Agent Cards ---------- */
.agent-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(480px,1fr));gap:16px}
.agent-card{background:var(--color-surface);border:1px solid var(--color-border);border-radius:var(--radius-md);padding:20px;transition:box-shadow var(--transition)}
.agent-card:hover{box-shadow:var(--shadow-md)}
.agent-card__header{display:flex;align-items:center;gap:8px;margin-bottom:8px}
.agent-card__name{font-weight:700;font-size:1rem}
.agent-card__hint{font-weight:400;font-size:.78rem;color:var(--color-muted)}
.agent-card__goal{font-size:.85rem;color:#525252;margin-bottom:12px;line-height:1.6}
.agent-card__section{margin-bottom:8px}
.agent-card__label{font-size:.72rem;font-weight:600;text-transform:uppercase;letter-spacing:.04em;color:var(--color-muted);margin-bottom:4px}
.agent-card__footer{margin-top:12px;padding-top:10px;border-top:1px solid #f3f4f6;font-size:.75rem;color:var(--color-muted);font-family:var(--font-mono);word-break:break-all;overflow-wrap:break-word}
.agent-card__meta{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:8px}
.agent-flag{background:#fef3c7;color:#92400e}
.scope-filter{display:flex;gap:6px;margin-bottom:12px;flex-wrap:wrap}
.scope-filter button{border:1px solid var(--color-border);background:var(--color-surface);border-radius:var(--radius-md);padding:4px 10px;cursor:pointer;font-size:.8rem}
.scope-filter button[aria-pressed="true"]{font-weight:700;border-color:#525252}
.inst-wrap{overflow-x:auto;margin-top:8px}
.inst-table{border-collapse:collapse;font-size:.78rem;width:100%}
.inst-table th,.inst-table td{border-bottom:1px solid #f3f4f6;padding:4px 6px;text-align:left;white-space:nowrap}
.inst-table .inst-diff{background:#fef3c7}
.agent-card{min-width:0}
.agents-more{margin-top:12px;border:1px solid var(--color-border);background:var(--color-surface);border-radius:var(--radius-md);padding:4px 10px;cursor:pointer;font-size:.8rem}
.agents-inferred{margin-top:20px}
.mono{font-family:var(--font-mono)}

/* ---------- Section Headers ---------- */
.section-title{font-size:1rem;font-weight:700;margin-bottom:12px;letter-spacing:-.01em}
.vuln-card{border:1px solid var(--color-border);border-left:4px solid var(--color-muted);border-radius:var(--radius-md);padding:12px 14px;margin-bottom:10px;background:var(--color-surface)}
.vuln-card--critical{border-left-color:#b91c1c;background:#fef2f2}
.vuln-card--high{border-left-color:#dc2626;background:#fef2f2}
.vuln-card--medium{border-left-color:#d97706;background:#fffbeb}
.vuln-card--low{border-left-color:#65a30d;background:#f7fee7}
.vuln-card__head{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:4px}
.vuln-card__id{font-family:var(--font-mono);font-weight:700;font-size:.85rem}
.vuln-card__sev{font-size:.7rem;font-weight:700;text-transform:uppercase;letter-spacing:.04em;padding:2px 7px;border-radius:4px;background:#e5e7eb;color:#111827}
.vuln-card__sev--critical{background:#b91c1c;color:#fff}
.vuln-card__sev--high{background:#dc2626;color:#fff}
.vuln-card__sev--medium{background:#d97706;color:#fff}
.vuln-card__sev--low{background:#65a30d;color:#fff}
.vuln-card__score{font-size:.75rem;color:var(--color-muted);font-family:var(--font-mono)}
.vuln-card__summary{font-size:.85rem;color:#374151;line-height:1.5;margin-top:4px;word-break:break-word}
.vuln-card__meta{font-size:.72rem;color:var(--color-muted);margin-top:6px}
.vuln-card__meta a{color:var(--color-muted);text-decoration:underline}
.section-gap{margin-top:28px}
.scan-options{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-top:10px;font-size:.75rem;color:var(--color-muted)}
.scan-options__flag{font-family:var(--font-mono,ui-monospace,SFMono-Regular,Menlo,monospace);font-size:.72rem;padding:2px 9px;border-radius:9999px;background:#eef2ff;color:#3730a3;border:1px solid #c7d2fe;white-space:nowrap}
.zino-promo{margin:1.4rem 0;padding:16px 20px;background:var(--color-surface);border:1px solid var(--color-border);border-left:4px solid var(--color-accent);border-radius:var(--radius-md)}
.zino-promo__eyebrow{font-size:.68rem;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--color-accent)}
.zino-promo__title{font-size:1rem;font-weight:700;margin:3px 0 6px}
.zino-promo__text{font-size:.85rem;line-height:1.6;color:#404040;margin-bottom:8px}
.zino-promo code{font-family:var(--font-mono);background:#f3f4f6;padding:1px 6px;border-radius:4px;font-size:.8rem}
.zino-more{display:inline-block;margin-top:8px;padding:0;border:0;background:none;color:var(--color-accent);font-size:.78rem;font-weight:600;cursor:pointer;font-family:inherit}
.zino-more:hover,.zino-more:focus{text-decoration:underline;outline:none}
.zino-modal{position:fixed;inset:0;z-index:1000;display:flex;align-items:center;justify-content:center;padding:16px;background:rgba(17,24,39,.55)}
.zino-modal[hidden]{display:none}
.zino-modal__box{position:relative;width:560px;max-width:100%;max-height:calc(100vh - 32px);overflow-y:auto;background:var(--color-surface);border:1px solid var(--color-border);border-radius:var(--radius-md);box-shadow:var(--shadow-md);padding:24px 26px}
.zino-modal__close{position:absolute;top:10px;right:12px;border:0;background:none;font-size:1.4rem;line-height:1;color:var(--color-muted);cursor:pointer}
.zino-modal__close:hover{color:#111827}
.zino-modal__eyebrow{font-size:.7rem;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--color-accent)}
.zino-modal__title{font-size:1.15rem;font-weight:700;margin:4px 0 6px;letter-spacing:-.01em}
.zino-modal__lead{font-size:.88rem;line-height:1.6;color:#404040;margin-bottom:12px}
.zino-modal ul{margin:0 0 14px;padding-left:1.1rem;font-size:.84rem;line-height:1.6;color:#374151}
.zino-modal li{margin-bottom:4px}
.zino-modal__note{font-size:.8rem;background:#f3f4f6;border-radius:var(--radius-sm);padding:9px 12px;margin-bottom:14px;color:#374151}
.zino-modal__cta{display:flex;flex-wrap:wrap;gap:10px;align-items:center}
.zino-modal__btn{display:inline-block;padding:8px 16px;border-radius:9999px;background:var(--color-accent);color:#fff;font-size:.82rem;font-weight:600;text-decoration:none}
.zino-modal__btn:hover{opacity:.9}
.zino-modal__link{font-size:.8rem;color:var(--color-accent)}
.filter-bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px}
.chip{border:1px solid var(--color-border);background:var(--color-surface);color:#374151;border-radius:9999px;padding:4px 12px;font-size:.78rem;font-weight:500;cursor:pointer}
.chip:hover{background:#f3f4f6}
.chip--active{background:var(--color-accent);border-color:var(--color-accent);color:#fff}
.chip__n{opacity:.7;margin-left:2px}
.filter-search{margin-left:auto;min-width:200px;padding:5px 12px;border:1px solid var(--color-border);border-radius:9999px;font-size:.8rem;background:var(--color-surface)}

/* ---------- Infra ---------- */
.infra-details{list-style:disc;padding-left:20px;font-size:.85rem;margin:8px 0;color:#404040}
.infra-details li{margin-bottom:4px}
.infra-files{font-size:.78rem;color:var(--color-muted);font-family:var(--font-mono);margin-top:8px}

/* ---------- Raw JSON ---------- */
.raw-block{background:#f8f9fa;border:1px solid var(--color-border);border-radius:var(--radius-md);padding:20px;overflow-x:auto;max-height:70vh;overflow-y:auto}
.raw-block code{font-family:var(--font-mono);font-size:.78rem;line-height:1.6;white-space:pre;color:#374151}

/* ---------- Empty State ---------- */
.empty{text-align:center;padding:48px 20px;color:var(--color-muted);font-size:.9rem;font-style:italic}

/* ---------- Footer ---------- */
.footer{border-top:1px solid var(--color-border);padding:20px 0;margin-top:48px;text-align:center;font-size:.78rem;color:var(--color-muted)}

/* ---------- Help Icon + Tooltip ---------- */
.help-icon{display:inline-flex;align-items:center;justify-content:center;width:15px;height:15px;border-radius:50%;background:#e5e7eb;color:#6b7280;font-size:.68rem;font-weight:700;cursor:help;position:relative;margin-left:6px;vertical-align:middle;font-family:var(--font-sans);line-height:1;user-select:none;text-transform:none;letter-spacing:0;transition:background var(--transition),color var(--transition)}
.help-icon:hover,.help-icon:focus{background:var(--color-accent);color:#fff;outline:none}
.help-icon__tip{display:none;position:absolute;bottom:calc(100% + 8px);left:50%;transform:translateX(-50%);width:280px;max-width:calc(100vw - 48px);padding:10px 12px;background:#1f2937;color:#f9fafb;font-size:.74rem;font-weight:400;line-height:1.55;border-radius:var(--radius-sm);box-shadow:var(--shadow-md);z-index:100;text-align:left;letter-spacing:0;text-transform:none;pointer-events:none;white-space:normal;transition:opacity var(--transition),visibility var(--transition)}
.help-icon__tip::after{content:"";position:absolute;top:100%;left:50%;transform:translateX(-50%);border:5px solid transparent;border-top-color:#1f2937}
.help-icon:hover .help-icon__tip,.help-icon:focus .help-icon__tip{display:block}

/* ---------- Responsive ---------- */
@media(max-width:768px){
  .hero{grid-template-columns:1fr}
  .agent-grid{grid-template-columns:minmax(0,1fr)}
  .header{padding:22px 0 20px}
  .header-inner{flex-direction:column;align-items:flex-start}
  .header-meta{text-align:left;align-items:flex-start}
  .brand-wordmark{font-size:1.1rem}
  .brand-logo{height:34px}
  .tab-btn{padding:10px 12px;font-size:.78rem}
  td,th{padding:7px 10px;font-size:.76rem}
}
</style>
</head>
<body>

<!-- Header -->
<div class="header">
  <div class="container header-inner">
    <div class="brand">
      <img class="brand-logo" src="{{LOGO_DATA_URI}}" alt="Gain Control" />
      <div class="brand-divider" aria-hidden="true"></div>
      <div class="brand-text">
        <div class="brand-wordmark">Quin <span class="brand-accent">Scanner</span></div>
        <div class="brand-tagline">AI Agent Security &amp; Risk Report</div>
      </div>
    </div>
    <div class="header-meta" id="header-meta"></div>
  </div>
</div>

<div class="container">
  <!-- Hero Cards -->
  <div class="hero" id="hero"></div>

  <!-- Capability Pills -->
  <div class="pills" id="pills"></div>

  <!-- Scan options (CLI flags used) -->
  <div id="scan-options"></div>

  <!-- Summary -->
  <div id="summary"></div>

  <!-- Repo-level Risk Signals -->
  <div id="repo-risks"></div>

  <!-- Known Vulnerabilities (framework+version CVE lookup) -->
  <div id="vulnerabilities"></div>

  <!-- Zino governance evidence (only with --detect-zino) -->
  <div id="zino-evidence"></div>

  <!-- Tab Bar -->
  <div class="tab-bar" id="tab-bar"></div>

  <!-- Tab Panels -->
  <div id="panels"></div>
</div>

<!-- Footer -->
<div class="footer">
  <div class="container" id="footer-text"></div>
</div>

<script>
/* A hidden tooltip takes no space (display:none), so it cannot widen the page on a phone. When one is shown near
   the edge of the screen, nudge it back inside (8px margin). */
(function(){
  function fit(ev){
    var icon=ev.target&&ev.target.closest?ev.target.closest(".help-icon"):null;
    var tip=icon&&icon.querySelector(".help-icon__tip");
    if(!tip)return;
    tip.style.transform="";
    var r=tip.getBoundingClientRect(),vw=document.documentElement.clientWidth,shift=0;
    if(r.right>vw-8)shift=vw-8-r.right;
    if(r.left+shift<8)shift=8-r.left;
    if(shift)tip.style.transform="translateX(calc(-50% + "+Math.round(shift)+"px))";
  }
  document.addEventListener("mouseover",fit);
  document.addEventListener("focusin",fit);
})();
window.__REPORT_DATA__ = {{REPORT_DATA_JSON}};
</script>
<script>
(function(){
  "use strict";

  var D = window.__REPORT_DATA__ || {};

  /* ---- Deep-link base for the risk framework doc ----
     Each control label in a risk signal becomes a link to the matching
     anchor in docs/risk-framework.md, and each signal with a known
     threat_id renders a \\u2197 icon linking to the threat anchor.
     Anchors (t0NN / c0NN) are guarded by tests in tests/test_risk_framework_docs.py. */
  var DOCS_BASE = "https://github.com/Gaincontrol-Pte-Ltd/quin-agent-scanner/blob/main/docs/risk-framework.md";

  function controlLink(label){
    /* Accepts "C003: Access Control & Least Privilege" or just "C003".
       Renders a clickable link to DOCS_BASE#c003; falls back to plain text. */
    var s=String(label||"");
    var m=s.match(/^\\s*(C\\d{3})\\b/i);
    if(!m) return esc(s);
    var cid=m[1].toUpperCase();
    return '<a href="'+esc(DOCS_BASE+"#"+cid.toLowerCase())+'" target="_blank" rel="noopener" class="doc-link">'+esc(s)+'</a>';
  }
  function threatAnchor(tid){
    var s=String(tid||"");
    if(!/^T\\d{3}$/i.test(s)) return null;
    return DOCS_BASE+"#"+s.toLowerCase();
  }

  /* ---- Regulatory chips (informative crosswalk, data from D.controls) ---- */
  var REG_SHORT={"eu-ai-act":"EU","iso-42001":"ISO","nist-ai-rmf":"NIST"};
  function regChips(label){
    var m=String(label||"").match(/^\\s*(C\\d{3})\\b/i);
    if(!m) return "";
    var entry=(D.controls||{})[m[1].toUpperCase()];
    var refs=entry&&Array.isArray(entry.regulatory_refs)?entry.regulatory_refs:[];
    if(!refs.length) return "";
    var groups={},order=[];
    refs.forEach(function(r){
      var f=String(r.framework||"");
      if(!groups[f]){groups[f]=[];order.push(f)}
      groups[f].push(r);
    });
    var href=esc(DOCS_BASE+"#regulatory-crosswalk");
    return ' <span class="reg-chips">'+order.map(function(f){
      var items=groups[f];
      var text=(REG_SHORT[f]||f)+" "+items.map(function(r){return String(r.id||"")}).join(", ");
      var title="Relevant to (informative) \\u2014 "+items.map(function(r){return String(r.id||"")+" \\u2014 "+String(r.title||"")}).join("\\n");
      return '<a class="reg-chip" href="'+href+'" target="_blank" rel="noopener" title="'+esc(title)+'" onclick="event.stopPropagation()">'+esc(text)+'</a>';
    }).join("")+'</span>';
  }

  /* ---- Helpers ---- */
  function esc(s){
    if(s==null) return "";
    return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
  }
  // An agent's title as HTML: its name; else its display label (#118, a CrewAI role) with a muted hint; else "Unnamed Agent".
  function agentTitle(a){
    if(a.name) return esc(a.name);
    if(a.label) return esc(a.label)+' <span class="agent-card__hint" title="CrewAI role; the agent has no literal name">(role, unnamed)</span>';
    return "Unnamed Agent";
  }
  function el(tag,attrs,html){
    var e=document.createElement(tag);
    if(attrs) Object.keys(attrs).forEach(function(k){e.setAttribute(k,attrs[k])});
    if(html!=null) e.innerHTML=html;
    return e;
  }
  function $(id){return document.getElementById(id)}
  function truncPath(p,n){
    if(!p) return "";
    var parts=p.replace(/\\\\/g,"/").split("/");
    if(parts.length<=n) return p;
    return "\\u2026/"+parts.slice(-n).join("/");
  }
  function confClass(c){
    if(c>=0.8) return "high";
    if(c>=0.5) return "med";
    return "low";
  }
  function confLabel(c){
    if(c>=0.8) return "High";
    if(c>=0.5) return "Medium";
    return "Low";
  }
  function titleCase(s){
    if(!s) return "";
    return s.replace(/[-_]/g," ").replace(/\\b\\w/g,function(c){return c.toUpperCase()});
  }
  function helpIcon(text){
    return '<span class="help-icon" tabindex="0" role="img" aria-label="Help">?<span class="help-icon__tip">'+esc(text)+'</span></span>';
  }

  /* ---- Section help copy ---- */
  var HELP={
    verdict:"Shows whether this repo contains AI agent code and how confident the scan is. Confirms upfront that AI-specific threats (prompt injection, tool misuse, agent identity) apply here — not just traditional app security.",
    framework:"Identifies the agent framework in use (LangChain, LangGraph, CrewAI, etc.). Each framework has its own attack surface — use this to apply framework-specific hardening guides and match known CVEs.",
    risk:"Aggregated risk level derived from detected cross-cutting and agent-specific signals. Use it to prioritize: High means review before production; Medium means targeted hardening; Low means verify your defenses still hold.",
    capabilities:"High-level capabilities detected across the codebase (LLM calls, tool use, file I/O, network, etc.). Narrower capability surface means a narrower blast radius if an agent is compromised.",
    summary:"LLM-generated plain-English summary of what this repo does. Gives reviewers shared context before diving into specific agents, tools, or risk findings.",
    riskSignals:"Cross-cutting risks that apply to the system as a whole — supply chain, observability, governance, system-wide data exposure — not attributable to any single agent. Each signal is assessed against our framework combining OWASP LLM Top 10, OWASP Agentic AI Top 10, and OWASP MCP Top 10; click a signal to expand the recommended controls and the scanner findings that triggered it.",
    scanOptions:"The command-line flags this scan was run with, so the report can be reproduced and its coverage understood. For example --no-llm means no LLM-written summary or agent analysis; --no-vuln-check means known-CVE lookup was skipped; --detect-zino means Zino SDK detection and governance classification were on. Secrets such as API keys are never listed.",
    endpoints:"Where the model is called. Hosted provider = a public LLM API; Local / Private network = self-hosted inference (higher control, but check who can reach it); Unresolved = the address is built at runtime. Credentials embedded in URLs are redacted.",
    governance:"Governed = the Zino SDK is imported or wired in (or an Zino hook/plugin/config is present), so tool calls are governed. Declared, not used = Zino is listed as a dependency but no usage was found. Not governed = no Zino evidence found.",
    vulnerabilities:"Known CVEs matching the framework and dependency versions detected. Patch Critical/High items before running agents in production — AI frameworks have had serious RCE and prompt-leak issues."
  };

  /* ---- Risk helpers ---- */
  function riskSignalText(r){
    if(typeof r==="string") return r;
    if(r&&typeof r==="object") return r.signal||"";
    return "";
  }
  function riskControls(r){
    if(r&&typeof r==="object"&&Array.isArray(r.recommended_controls)) return r.recommended_controls;
    return [];
  }
  function riskThreatId(r){
    if(r&&typeof r==="object"&&typeof r.threat_id==="string") return r.threat_id;
    return null;
  }
  function riskSeverity(r){
    var allowed={critical:1,high:1,medium:1,low:1,info:1};
    if(r&&typeof r==="object"&&typeof r.severity==="string"){
      var s=r.severity.toLowerCase();
      if(allowed[s]) return s;
    }
    return "medium";
  }
  function riskEvidenceRefs(r){
    if(r&&typeof r==="object"&&Array.isArray(r.evidence_refs)) return r.evidence_refs;
    return [];
  }
  /* Build a click-through href for an evidence_ref. CVE refs use source_url
     directly; file_path refs try to construct a GitHub blob URL from
     repo_path, falling back to no link for local paths. */
  function evidenceRefHref(ref){
    if(!ref) return "";
    if(ref.source_url) return ref.source_url;
    if(!ref.file_path) return "";
    var repo=(D.repo_path||"").replace(/\\.git$/,"");
    var m=repo.match(/^https?:\\/\\/github\\.com\\/[^\\/\\s]+\\/[^\\/\\s]+/);
    if(m){
      var line=ref.line_number?"#L"+ref.line_number:"";
      return m[0]+"/blob/main/"+ref.file_path+line;
    }
    return "";
  }
  function evidenceRefLabel(ref){
    if(!ref) return "";
    if(ref.source_url){
      var m=ref.source_url.match(/^https?:\\/\\/([^\\/]+)/);
      return m?m[1]:ref.source_url;
    }
    var p=ref.file_path||"";
    return p+(ref.line_number?":"+ref.line_number:"");
  }

  /* ---- Risk derivation ---- */
  function deriveRisk(){
    var agents=D.agents||[];
    var repoRisks=D.risk_signals||[];
    var uniqueRisks={},agentOnly={};
    repoRisks.forEach(function(r){var t=riskSignalText(r);if(t)uniqueRisks[t]=true});
    agents.forEach(function(a){
      (a.risk_signals||[]).forEach(function(r){var t=riskSignalText(r);if(t&&!uniqueRisks[t])agentOnly[t]=true});
    });
    Object.keys(agentOnly).forEach(function(t){uniqueRisks[t]=true});
    var count=Object.keys(uniqueRisks).length;
    /* repoCount matches the cross-cutting list (which shows repeated signals); agentCount is the distinct agent signals
       not already cross-cutting. The old count-repoCount went negative when repo signals repeated. */
    var repoCount=repoRisks.filter(function(r){return riskSignalText(r)}).length;
    var agentCount=Object.keys(agentOnly).length;
    if(agents.length>0||repoCount>0){
      if(count>=3) return {level:"High",color:"red",count:count,agents:agents.length,repoCount:repoCount,agentCount:agentCount};
      if(count>=1) return {level:"Medium",color:"yellow",count:count,agents:agents.length,repoCount:repoCount,agentCount:agentCount};
      return {level:"Low",color:"green",count:count,agents:agents.length,repoCount:repoCount,agentCount:agentCount};
    }
    var conf=D.confidence||0;
    if(conf>=0.8) return {level:"High",color:"red",count:0,agents:0,repoCount:0,agentCount:0};
    if(conf>=0.5) return {level:"Medium",color:"yellow",count:0,agents:0,repoCount:0,agentCount:0};
    return {level:"Low",color:"green",count:0,agents:0,repoCount:0,agentCount:0};
  }

  /* ---- Header ---- */
  (function renderHeader(){
    var rp=(D.repo_path||"").trim();
    var display="Unknown", href=null;
    if(rp){
      if(/^https?:\\/\\/github\\.com\\//i.test(rp)){
        href=rp; display=rp;
      } else if(/^git@github\\.com:/i.test(rp)){
        href="https://github.com/"+rp.replace(/^git@github\\.com:/i,"").replace(/\\.git$/,"");
        display=rp;
      } else if(/^[^\\/\\s]+\\/[^\\/\\s]+$/.test(rp) && !rp.startsWith(".")){
        href="https://github.com/"+rp; display=rp;
      } else {
        display=rp;
      }
    }
    var repoHtml=href?'<a href="'+esc(href)+'" target="_blank" rel="noopener">'+esc(display)+'</a>':esc(display);
    var ts=D.scan_timestamp||"";
    var html='<div class="header-meta__repo">'+repoHtml+'</div>';
    if(ts) html+='<div class="header-meta__time">'+esc(ts)+'</div>';
    $("header-meta").innerHTML=html;
  })();

  /* ---- Hero ---- */
  (function renderHero(){
    var conf=D.confidence||0;
    var isAI=D.is_ai_application;
    var verdictColor=isAI?(conf>=0.7?"green":"yellow"):"gray";
    var verdictBorder=verdictColor==="green"?"hero-card--green":verdictColor==="yellow"?"hero-card--yellow":"";
    var verdictText=isAI?"AI Application":"Not Detected";

    var fw=D.framework||"unknown";
    var fwDisplay=fw==="unknown"?"<span style='color:var(--color-muted)'>No Framework</span>":esc(titleCase(fw));

    var risk=deriveRisk();
    var riskBorder=risk.color==="red"?"hero-card--red":risk.color==="yellow"?"hero-card--yellow":"hero-card--green";
    var riskSub=risk.repoCount+" cross-cutting, "+risk.agentCount+" agent-specific";

    var html="";
    html+='<div class="hero-card '+verdictBorder+'">';
    html+='<div class="hero-card__title">'+esc(verdictText)+'</div>';
    html+='<div class="hero-card__sub">'+Math.round(conf*100)+'% confidence'+helpIcon(HELP.verdict)+'</div>';
    html+='</div>';

    html+='<div class="hero-card hero-card--accent">';
    html+='<div class="hero-card__title">'+fwDisplay+'</div>';
    html+='<div class="hero-card__sub">Framework'+helpIcon(HELP.framework)+'</div>';
    html+='</div>';

    html+='<div class="hero-card '+riskBorder+'">';
    html+='<div class="hero-card__title">'+esc(risk.level)+'</div>';
    html+='<div class="hero-card__sub">'+esc(riskSub)+helpIcon(HELP.risk)+'</div>';
    html+='</div>';

    if(D.governance){
      var g=D.governance,gs=g.status||"not_applicable";
      var n=(g.evidence||[]).length;
      var gTitle={governed:"Governed by Zino",declared_only:"Zino declared, not used",ungoverned:"Not governed by Zino",not_applicable:"Not governed by Zino"}[gs]||"Not governed by Zino";
      var gSub=gs==="governed"?n+" Zino artifact"+(n===1?"":"s"):gs==="declared_only"?n+" dependency artifact"+(n===1?"":"s")+" only":"No Zino artifacts";
      var gBorder=gs==="governed"?"hero-card--green":gs==="ungoverned"?"hero-card--red":gs==="declared_only"?"hero-card--yellow":"";
      html+='<div class="hero-card '+gBorder+'">';
      html+='<div class="hero-card__title">'+esc(gTitle)+'</div>';
      html+='<div class="hero-card__sub">'+esc(gSub)+helpIcon(HELP.governance)+'</div>';
      html+='<button type="button" class="zino-more" id="zino-more" aria-haspopup="dialog">'+(gs==="governed"?'About Zino':'Govern this agent with Zino')+' &rarr;</button>';
      html+='</div>';
    }

    $("hero").innerHTML=html;
    var zinoBtn=$("zino-more");
    if(zinoBtn&&D.governance) zinoBtn.addEventListener("click",function(){openZinoInfo(D.governance.status)});
  })();

  /* ---- About Zino (opened from the governance card) ---- */
  var ZINO_SITE="https://gaincontrol.ai/";
  var ZINO_FRAMEWORK_PKGS=[
    ["langchain","zino-langchain"],["crewai","zino-crewai"],["autogen","zino-autogen"],
    ["strands","zino-strands"],["google","zino-google-adk"],["microsoft","zino-maf"],
    ["langflow","zino-langflow"],["agno","zino-agno"],["claude","zino-claude"],["bedrock","zino-bedrock"]
  ];
  function zinoPackageFor(fw){
    var f=String(fw||"").toLowerCase();
    for(var i=0;i<ZINO_FRAMEWORK_PKGS.length;i++){
      if(f.indexOf(ZINO_FRAMEWORK_PKGS[i][0])!==-1) return ZINO_FRAMEWORK_PKGS[i][1];
    }
    return null;
  }
  function openZinoInfo(status){
    var governed=status==="governed";
    var pkg=zinoPackageFor(D.framework);
    var box=el("div",{"class":"zino-modal__box","role":"dialog","aria-modal":"true","aria-labelledby":"zino-modal-title"});
    var h='<button type="button" class="zino-modal__close" aria-label="Close">&times;</button>';
    h+='<div class="zino-modal__eyebrow">Zino &middot; Agentic AI Security</div>';
    h+='<div class="zino-modal__title" id="zino-modal-title">'+(governed?"This agent is protected by Zino runtime enforcement":"Enforce security on this agent at runtime")+'</div>';
    h+='<div class="zino-modal__lead">Zino is an Agentic AI security platform built for runtime enforcement: policy is enforced on every agent action as it happens, so each agent operates only within its granted authority.</div>';
    h+='<ul>';
    h+='<li><b>Runtime policy enforcement</b> &mdash; authorize which tools (MCP, REST, shell) each agent may run, at the moment it tries to run them.</li>';
    h+='<li><b>Credential broker</b> &mdash; the right credentials are supplied automatically for each call, from your secret manager (AWS, Azure, Google, HashiCorp Vault, CyberArk Conjur, OpenBao, Infisical).</li>';
    h+='<li><b>MCP tool vetting</b> &mdash; new MCP tools are blocked until they are explicitly approved.</li>';
    h+='<li><b>Tamper-evident audit logs</b> &mdash; audit logs are hash-chained so tampering can be detected.</li>';
    h+='<li><b>Drop-in framework integrations</b> &mdash; LangChain, AutoGen, CrewAI, Strands, Google ADK, Microsoft Agent Framework and more.</li>';
    h+='</ul>';
    if(!governed&&pkg){
      h+='<div class="zino-modal__note">This repo uses '+esc(titleCase(String(D.framework)))+'. Zino has a drop-in integration for it: <code>'+esc(pkg)+'</code>.</div>';
    }else if(governed){
      h+='<div class="zino-modal__note">Zino evidence was found in this repo &mdash; see the <b>Zino governance</b> filter in the Artifacts tab for the exact files.</div>';
    }
    h+='<div class="zino-modal__cta"><a class="zino-modal__btn" href="'+ZINO_SITE+'" target="_blank" rel="noopener">Learn more about Zino</a>';
    h+='<a class="zino-modal__link" href="mailto:pixiedust@gaincontrol.ai">Talk to the team</a></div>';
    box.innerHTML=h;
    var overlay=el("div",{"class":"zino-modal"});
    overlay.appendChild(box);
    function close(){
      if(overlay.parentNode) overlay.parentNode.removeChild(overlay);
      document.removeEventListener("keydown",onKey);
      var b=$("zino-more"); if(b&&b.focus) b.focus();
    }
    function onKey(e){if(e.key==="Escape") close()}
    overlay.addEventListener("click",function(e){if(e.target===overlay) close()});
    document.addEventListener("keydown",onKey);
    document.body.appendChild(overlay);
    var x=box.querySelector(".zino-modal__close");
    if(x){x.addEventListener("click",close);x.focus()}
  }

  /* ---- Scan options (flags used) ---- */
  (function renderScanOptions(){
    var host=$("scan-options");
    var opts=(D.metadata||{}).scan_options;
    if(!opts||!Array.isArray(opts.flags)){host.style.display="none";return}
    var html='<div class="scan-options"><span>Scan options'+helpIcon(HELP.scanOptions)+'</span>';
    if(!opts.flags.length){
      html+='<span class="scan-options__flag" style="background:#f3f4f6;color:#374151;border-color:#e5e7eb">default</span>';
    }else{
      opts.flags.forEach(function(f){html+='<span class="scan-options__flag">'+esc(f)+'</span>'});
    }
    html+='</div>';
    host.innerHTML=html;
  })();

  /* ---- Pills ---- */
  (function renderPills(){
    var tags=D.capability_tags||[];
    if(!tags.length){$("pills").style.display="none";return}
    var html="";
    tags.forEach(function(t){html+='<span class="pill">'+esc(t)+'</span>'});
    $("pills").innerHTML=html;
  })();

  /* ---- Summary ---- */
  (function renderSummary(){
    var s=D.summary||"";
    if(!s){
      $("summary").innerHTML='<div class="summary summary--empty">No LLM analysis performed.</div>';
    }else{
      $("summary").innerHTML='<div class="summary">'+esc(s)+'</div>';
    }
  })();

  /* ---- Repo-level Risk Signals ---- */
  (function renderRepoRisks(){
    var signals=D.risk_signals||[];
    if(!signals.length){$("repo-risks").style.display="none";return}
    var html='<div style="margin:1.2rem 0"><div style="font-size:.85rem;font-weight:600;margin-bottom:.5rem">Cross-Cutting Risks'+helpIcon(HELP.riskSignals)+'</div>';
    html+=renderRiskSignals(signals);
    html+='</div>';
    $("repo-risks").innerHTML=html;
  })();

  /* ---- Known Vulnerabilities (framework+version) ---- */
  (function renderVulnerabilities(){
    var vulns=D.vulnerabilities||[];
    if(!vulns.length){$("vulnerabilities").style.display="none";return}
    var counts={critical:0,high:0,medium:0,low:0,unknown:0};
    vulns.forEach(function(v){var s=v.severity||"unknown";if(counts[s]===undefined)counts.unknown++;else counts[s]++});
    var subtitleParts=[];
    ["critical","high","medium","low","unknown"].forEach(function(k){
      if(counts[k]>0) subtitleParts.push(counts[k]+" "+k);
    });
    var html='<div style="margin:1.4rem 0">';
    html+='<div style="display:flex;align-items:baseline;gap:10px;margin-bottom:.6rem">';
    html+='<div style="font-size:.95rem;font-weight:700">Known Vulnerabilities'+helpIcon(HELP.vulnerabilities)+'</div>';
    html+='<div style="font-size:.75rem;color:var(--color-muted)">'+esc(subtitleParts.join(" &middot; "))+'</div>';
    html+='</div>';
    vulns.forEach(function(v){
      var sev=(v.severity||"unknown").toLowerCase();
      var sevClass=(sev==="critical"||sev==="high"||sev==="medium"||sev==="low")?sev:"unknown";
      html+='<div class="vuln-card vuln-card--'+esc(sevClass)+'">';
      html+='<div class="vuln-card__head">';
      var idText=v.cve_id||"(no CVE id)";
      if(v.source_url){
        html+='<a class="vuln-card__id" href="'+esc(v.source_url)+'" target="_blank" rel="noopener">'+esc(idText)+'</a>';
      }else{
        html+='<span class="vuln-card__id">'+esc(idText)+'</span>';
      }
      html+='<span class="vuln-card__sev vuln-card__sev--'+esc(sevClass)+'">'+esc(sev)+'</span>';
      if(v.cvss_score!==null&&v.cvss_score!==undefined){
        html+='<span class="vuln-card__score">CVSS '+esc(String(v.cvss_score))+'</span>';
      }
      html+='</div>';
      if(v.summary) html+='<div class="vuln-card__summary">'+esc(v.summary)+'</div>';
      var metaBits=[];
      if(v.published) metaBits.push("Published "+esc(v.published));
      if(v.affected_versions) metaBits.push("Affected: "+esc(v.affected_versions));
      if(v.source) metaBits.push("Source: "+esc(v.source));
      if(metaBits.length){
        html+='<div class="vuln-card__meta">'+metaBits.join(" &middot; ")+'</div>';
      }
      html+='</div>';
    });
    html+='</div>';
    $("vulnerabilities").innerHTML=html;
  })();

  /* ---- Zino governance summary (evidence rows live in the Artifacts tab) ---- */
  (function renderZinoSummary(){
    var g=D.governance;
    if(!g){
      // Zino detection was not requested (--detect-zino is off): promote Zino on AI applications.
      if(!D.is_ai_application){$("zino-evidence").style.display="none";return}
      var promo='<div class="zino-promo">';
      promo+='<div class="zino-promo__eyebrow">Zino &middot; Agentic AI Security</div>';
      promo+='<div class="zino-promo__title">Is this agent enforced at runtime?</div>';
      promo+='<div class="zino-promo__text">This report found an AI application, but it does not check whether it is governed. ';
      promo+='<b>Zino</b> is an Agentic AI security platform built for runtime enforcement &mdash; policy on every tool call, credentials brokered per request, and new MCP tools blocked until approved.</div>';
      promo+='<div class="zino-promo__text">Re-run with <code>--detect-zino</code> to see whether this repo already uses Zino.</div>';
      promo+='<div class="zino-modal__cta"><button type="button" class="zino-modal__btn" id="zino-promo-more" style="border:0;cursor:pointer">See how Zino works</button>';
      promo+='<a class="zino-modal__link" href="'+ZINO_SITE+'" target="_blank" rel="noopener">gaincontrol.ai</a></div>';
      promo+='</div>';
      $("zino-evidence").innerHTML=promo;
      var pb=$("zino-promo-more");
      if(pb) pb.addEventListener("click",function(){openZinoInfo("ungoverned")});
      return;
    }
    var n=(g.evidence||[]).length;
    var why={
      governed:"Zino SDK integration found in code or configuration.",
      declared_only:"Zino is listed as a dependency, but no import or usage was found in code.",
      ungoverned:"This is an AI application, but no Zino SDK, hook, plugin or config was found.",
      not_applicable:"No Zino evidence found."
    }[g.status]||"";
    var html='<div class="summary" style="margin:1.4rem 0"><b>Zino governance:</b> '+esc(why);
    if((g.packages||[]).length) html+=' Packages: <b>'+esc(g.packages.join(", "))+'</b>.';
    if(n) html+=' <a href="#" id="zino-view" style="color:var(--color-accent);font-weight:600">View '+n+' evidence item'+(n===1?"":"s")+' in Artifacts &rarr;</a>';
    html+='</div>';
    $("zino-evidence").innerHTML=html;
    var link=$("zino-view");
    if(link) link.addEventListener("click",function(e){e.preventDefault();if(artifactsFilter) artifactsFilter.showZino()});
  })();

  /* ---- Tabs ---- */
  var TABS=[
    {id:"inventory",label:"Inventory"},
    {id:"coverage",label:"Coverage"},
    {id:"relationships",label:"Agent ↔ Tools"},
    {id:"artifacts",label:"Artifacts"},
    {id:"agents",label:"Agents"},
    {id:"models",label:"Models"},
    {id:"tools",label:"Tools, Skills & MCP"},
    {id:"infra",label:"Infrastructure"},
    {id:"raw",label:"Raw Data"}
  ];
  var activeTab="artifacts";

  function renderRelationships(){
    var panel=$("panel-relationships");
    var rows=D.agent_tool_relationships||[];
    if(!rows.length){panel.innerHTML='<div class="empty">No direct agent-to-tool references detected.</div>';return}
    // An unnamed agent shows its label (#118), looked up by agent ID.
    var labels=Object.create(null);
    (D.agents||[]).forEach(function(a){if(a.id&&!a.name&&a.label) labels[a.id]=a.label});
    rows=rows.map(function(r){return (!r.agent_name&&labels[r.agent_id])?Object.assign({},r,{agent_name:labels[r.agent_id]+" (role, unnamed)"}):r});
    var columns=[
      {key:"agent_name",label:"Agent"},{key:"tool_name",label:"Tool"},
      {key:"source_file",label:"Agent reference",render:function(r){return '<span class="cell-mono" title="'+esc(r.source_file)+'">'+esc(truncPath(r.source_file,3))+(r.line_number?':'+r.line_number:'')+'</span>'}},
      {key:"tool_source_file",label:"Tool definition",render:function(r){return r.tool_source_file?'<span class="cell-mono" title="'+esc(r.tool_source_file)+'">'+esc(truncPath(r.tool_source_file,3))+(r.tool_line_number?':'+r.tool_line_number:'')+'</span>':'<span style="color:var(--color-muted)">Reference only</span>'}},
      {key:"evidence",label:"Evidence"}
    ];
    new TableEngine("panel-relationships",columns,rows,50);
  }

  /* ---- Complete scanner inventory ---- */
  function renderInventory(){
    var panel=$("panel-inventory");
    var inventory=D.inventory||[];
    if(!inventory.length){panel.innerHTML='<div class="empty">No scanner observations recorded.</div>';return}
    var columns=[
      {key:"scanner_name",label:"Scanner"},{key:"category",label:"Category"},
      {key:"file_path",label:"File",render:function(r){return '<span class="cell-mono" title="'+esc(r.file_path)+'">'+esc(truncPath(r.file_path,3))+'</span>'}},
      {key:"line_number",label:"Line"},{key:"match_text",label:"Match",render:function(r){return '<span class="cell-mono" title="'+esc(r.match_text)+'">'+esc(r.match_text)+'</span>'}},
      {key:"capability_tag",label:"Capability"},{key:"confidence",label:"Confidence",render:function(r){return Math.round((r.confidence||0)*100)+"%"}}
    ];
    new TableEngine("panel-inventory",columns,inventory,50);
  }

  /* ---- Scan coverage ---- */
  function renderCoverage(){
    var panel=$("panel-coverage"), c=D.coverage||{};
    var rows=[
      ["Files discovered",c.files_discovered], ["Files indexed for scanning",c.files_indexed],
      ["Excluded vendor/generated files",c.files_excluded_vendor_or_generated],
      ["File read attempts",c.file_read_attempts], ["Files read",c.files_read],
      ["Files failed to read",c.files_failed_to_read], ["Scanners enabled",c.scanners_enabled],
      ["Scanners completed",c.scanners_completed], ["Scanners with findings",c.scanners_with_findings]
    ];
    panel.innerHTML='<div class="raw-block"><table><tbody>'+rows.map(function(r){return '<tr><th>'+esc(r[0])+'</th><td>'+esc(String(r[1]===undefined?0:r[1]))+'</td></tr>'}).join('')+'</tbody></table></div><p style="color:var(--color-muted);font-size:.8rem">Excluded files are vendor or generated paths omitted by the file index. Read counts are unique files; attempts can include repeat reads by different scanners.</p>';
  }

  function renderTabBar(){
    var bar=$("tab-bar");
    bar.innerHTML="";
    TABS.forEach(function(t){
      var btn=el("button",{"class":"tab-btn"+(t.id===activeTab?" tab-btn--active":""),"data-tab":t.id},esc(t.label));
      btn.addEventListener("click",function(){switchTab(t.id)});
      bar.appendChild(btn);
    });
  }

  function switchTab(id){
    activeTab=id;
    renderTabBar();
    TABS.forEach(function(t){
      var p=$("panel-"+t.id);
      if(p){
        if(t.id===id){p.classList.add("panel--active")}
        else{p.classList.remove("panel--active")}
      }
    });
  }

  function createPanels(){
    var wrap=$("panels");
    wrap.innerHTML="";
    TABS.forEach(function(t){
      var d=el("div",{"class":"panel"+(t.id===activeTab?" panel--active":""),"id":"panel-"+t.id});
      wrap.appendChild(d);
    });
  }

  renderTabBar();
  createPanels();

  /* ==================================================================
     SORTABLE + PAGINATED TABLE ENGINE
     ================================================================== */
  function TableEngine(containerId,columns,rows,pageSize){
    this.container=$(containerId);
    this.columns=columns;       // [{key,label,render?,sortable?}]
    this.allRows=rows||[];
    this.pageSize=pageSize||50;
    this.page=0;
    this.sortCol=null;
    this.sortDir=1;             // 1 asc, -1 desc
    this.filterFn=null;         // optional row predicate
    this.render();
  }
  TableEngine.prototype.visibleRows=function(){
    return this.filterFn?this.allRows.filter(this.filterFn):this.allRows;
  };
  TableEngine.prototype.setFilter=function(fn){this.filterFn=fn;this.page=0;this.render()};
  TableEngine.prototype.totalPages=function(){return Math.max(1,Math.ceil(this.visibleRows().length/this.pageSize))};
  TableEngine.prototype.sortedRows=function(){
    var self=this;
    var rows=this.visibleRows().slice();
    if(this.sortCol!==null){
      var key=this.columns[this.sortCol].key;
      rows.sort(function(a,b){
        var va=a[key],vb=b[key];
        if(va==null) va="";
        if(vb==null) vb="";
        if(typeof va==="number"&&typeof vb==="number") return (va-vb)*self.sortDir;
        return String(va).localeCompare(String(vb))*self.sortDir;
      });
    }
    return rows;
  };
  TableEngine.prototype.render=function(){
    var self=this;
    if(!this.visibleRows().length){
      this.container.innerHTML='<div class="empty">No data to display.</div>';
      return;
    }
    var sorted=this.sortedRows();
    var start=this.page*this.pageSize;
    var pageRows=sorted.slice(start,start+this.pageSize);
    var html='<div class="tbl-wrap"><table><thead><tr>';
    this.columns.forEach(function(col,ci){
      var arrow="";
      if(col.sortable!==false){
        var isActive=self.sortCol===ci;
        var dir=isActive?(self.sortDir===1?"\\u25B2":"\\u25BC"):"\\u25B2";
        arrow=' <span class="sort-arrow'+(isActive?" sort-arrow--active":"")+'">'+dir+'</span>';
      }
      html+='<th data-ci="'+ci+'">'+esc(col.label)+arrow+'</th>';
    });
    html+='</tr></thead><tbody>';
    pageRows.forEach(function(row){
      html+='<tr>';
      self.columns.forEach(function(col){
        if(col.render){
          html+='<td>'+col.render(row)+'</td>';
        }else{
          html+='<td title="'+esc(row[col.key])+'">'+esc(row[col.key])+'</td>';
        }
      });
      html+='</tr>';
    });
    html+='</tbody></table>';
    // pagination
    var tp=this.totalPages();
    html+='<div class="pagination">';
    html+='<span>Page '+(this.page+1)+' of '+tp+'</span>';
    html+='<div class="pagination-btns">';
    html+='<button class="pg-prev"'+(this.page<=0?' disabled':'')+'>Prev</button>';
    html+='<button class="pg-next"'+(this.page>=tp-1?' disabled':'')+'>Next</button>';
    html+='</div></div></div>';
    this.container.innerHTML=html;

    // bind sort
    var ths=this.container.querySelectorAll("th[data-ci]");
    ths.forEach(function(th){
      th.addEventListener("click",function(){
        var ci=parseInt(th.getAttribute("data-ci"),10);
        if(self.columns[ci].sortable===false) return;
        if(self.sortCol===ci){self.sortDir*=-1}else{self.sortCol=ci;self.sortDir=1}
        self.page=0;
        self.render();
      });
    });
    // bind pagination
    var prevBtn=this.container.querySelector(".pg-prev");
    var nextBtn=this.container.querySelector(".pg-next");
    if(prevBtn) prevBtn.addEventListener("click",function(){if(self.page>0){self.page--;self.render()}});
    if(nextBtn) nextBtn.addEventListener("click",function(){if(self.page<self.totalPages()-1){self.page++;self.render()}});
  };

  /* Tab panels and the sortable table engine are ready; now render their data. */
  renderRelationships();
  renderInventory();
  renderCoverage();

  /* ---- Findings Tab ---- */
  var artifactsFilter=null;   // set below; lets the governance banner jump to the Zino filter
  (function renderFindings(){
    var panel=$("panel-artifacts");
    var artifacts=(D.artifacts||[]).slice();

    // Merge Zino governance evidence (only present with --detect-zino) into the
    // artifact list, tagged so it can be filtered on its own.
    var zinoCount=0;
    if(D.governance){
      (D.governance.evidence||[]).forEach(function(e){
        var r=Object.assign({},e);
        r._zino=true;
        artifacts.push(r);
        zinoCount++;
      });
    }
    if(!artifacts.length){panel.innerHTML='<div class="empty">No artifacts detected.</div>';return}

    // Pre-sort by confidence desc
    artifacts.sort(function(a,b){return (b.confidence||0)-(a.confidence||0)});

    var columns=[
      {key:"scanner_name",label:"Scanner"},
      {key:"artifact_type",label:"Type"},
      {key:"file_path",label:"File",render:function(r){
        return '<span class="cell-mono" title="'+esc(r.file_path)+'">'+esc(truncPath(r.file_path,3))+'</span>';
      }},
      {key:"line_number",label:"Line",render:function(r){
        return r.line_number!=null?'<span class="cell-mono">'+r.line_number+'</span>':'<span style="color:var(--color-muted)">&mdash;</span>';
      }},
      {key:"match_text",label:"Match",render:function(r){
        return '<span class="cell-mono" title="'+esc(r.match_text)+'">'+esc(r.match_text)+'</span>';
      }},
      {key:"capability_tag",label:"Capability",render:function(r){
        if(!r.capability_tag) return '';
        if(r._zino) return '<span class="pill" style="background:#ecfdf5;color:#065f46;border-color:#a7f3d0">'+esc(r.capability_tag)+'</span>';
        return '<span class="pill">'+esc(r.capability_tag)+'</span>';
      }},
      {key:"confidence",label:"Confidence",render:function(r){
        var c=r.confidence||0;
        var cls=confClass(c);
        return '<span class="confidence-pill confidence-pill--'+cls+'">'+confLabel(c)+" "+Math.round(c*100)+"%</span>";
      }}
    ];

    panel.innerHTML="";
    var bar=el("div",{"class":"filter-bar","id":"artifacts-filter"});
    var tableHost=el("div",{"id":"artifacts-table"});
    panel.appendChild(bar);
    panel.appendChild(tableHost);
    var table=new TableEngine("artifacts-table",columns,artifacts,50);

    // Filter chips: All, then one per standardised artifact type (with counts).
    var types={};
    artifacts.forEach(function(r){var t=r.artifact_type||"Other";types[t]=(types[t]||0)+1});
    var order=(D.artifact_type_order||[]).slice();
    Object.keys(types).forEach(function(t){if(order.indexOf(t)===-1) order.push(t)});
    var chips=[{key:"all",label:"All",count:artifacts.length}];
    order.forEach(function(t){if(types[t]) chips.push({key:"type:"+t,label:t,count:types[t]})});

    var active="all",query="";
    function apply(){
      var q=query.toLowerCase();
      table.setFilter(function(r){
        if(active!=="all"&&(r.artifact_type||"Other")!==active.slice(5)) return false;
        if(!q) return true;
        return (String(r.file_path)+" "+String(r.match_text)+" "+String(r.capability_tag)+" "+String(r.artifact_type)).toLowerCase().indexOf(q)!==-1;
      });
    }
    function drawBar(){
      bar.innerHTML="";
      chips.forEach(function(c){
        var b=el("button",{"class":"chip"+(c.key===active?" chip--active":""),"type":"button"},esc(c.label)+' <span class="chip__n">'+c.count+'</span>');
        b.addEventListener("click",function(){active=c.key;drawBar();apply()});
        bar.appendChild(b);
      });
      var inp=el("input",{"class":"filter-search","type":"search","placeholder":"Search file or match...","value":query});
      inp.addEventListener("input",function(){query=inp.value||"";apply()});
      bar.appendChild(inp);
    }
    drawBar();
    artifactsFilter={
      showZino:function(){active="type:Zino governance";drawBar();apply();switchTab("artifacts")}
    };
  })();

  /* ---- Risk signal renderer (handles both string and dict formats) ---- */
  function renderRiskSignals(signals){
    if(!signals||!signals.length) return '';
    var html='<div style="margin-top:0">';
    signals.forEach(function(r){
      var text=riskSignalText(r);
      var ctrls=riskControls(r);
      var refs=riskEvidenceRefs(r);
      var tid=riskThreatId(r);
      var tHref=threatAnchor(tid);
      var sev=riskSeverity(r);
      if(!text) return;
      var hasDetail=ctrls.length||refs.length;
      html+='<div style="margin-bottom:.5rem">';
      html+='<div class="risk-signal risk-signal--'+sev+' risk-toggle" style="cursor:'+(hasDetail?'pointer':'default')+'">';
      html+='<span class="risk-signal__sev">'+sev+'</span>';
      html+='<span class="risk-signal__text">'+esc(text)+'</span>';
      if(tHref){
        /* Link-arrow icon opens the threat detail; stop-propagation keeps the
           row toggle from firing when the user clicks the icon. */
        html+=' <a href="'+esc(tHref)+'" target="_blank" rel="noopener" class="doc-link doc-link--icon" title="Open '+esc(tid)+' in risk framework" onclick="event.stopPropagation()">\\u2197</a>';
      }
      if(hasDetail){
        html+=' <span style="float:right;margin-left:6px;font-size:.7rem;opacity:.6">&#9662;</span>';
      }
      html+='</div>';
      if(hasDetail){
        html+='<div class="risk-controls" style="display:none;margin:.35rem 0 .35rem 10px;font-size:.75rem;color:var(--color-muted)">';
        if(ctrls.length){
          html+='<div class="risk-detail__label">Recommended controls</div>';
          var anyChips=false;
          ctrls.forEach(function(c){var chips=regChips(c);if(chips)anyChips=true;html+='<div style="margin-bottom:.2rem">&#8594; '+controlLink(c)+chips+'</div>'});
          if(anyChips) html+='<div style="margin:.1rem 0 .2rem;font-size:.68rem;opacity:.8">Regulatory references are informative, not a compliance assessment.</div>';
        }
        if(refs.length){
          html+='<div class="risk-detail__label" style="margin-top:'+(ctrls.length?'.5rem':'0')+'">Evidence</div>';
          refs.forEach(function(ref){
            var href=evidenceRefHref(ref);
            var label=evidenceRefLabel(ref);
            var sc=ref.scanner?' <span class="risk-detail__scanner">('+esc(ref.scanner)+')</span>':'';
            if(href){
              html+='<div style="margin-bottom:.2rem">&#8594; <a href="'+esc(href)+'" target="_blank" rel="noopener" class="doc-link" onclick="event.stopPropagation()"><code>'+esc(label)+'</code></a>'+sc+'</div>';
            }else{
              html+='<div style="margin-bottom:.2rem">&#8594; <code>'+esc(label)+'</code>'+sc+'</div>';
            }
          });
        }
        html+='</div>';
      }
      html+='</div>';
    });
    html+='</div>';
    return html;
  }
  document.addEventListener("click",function(e){
    /* Let doc links (control + threat deep-links) open without toggling. */
    var target=e.target;
    if(target.closest && target.closest("a.doc-link")) return;
    /* Walk up to find the risk-toggle container — click may land on the
       inner span or anchor icon. */
    var toggle=target.closest?target.closest(".risk-toggle"):null;
    if(toggle){
      var sib=toggle.nextElementSibling;
      if(sib&&sib.classList.contains("risk-controls")){
        sib.style.display=sib.style.display==="none"?"block":"none";
      }
    }
  });

  /* ---- Agents Tab ---- */
  (function renderAgents(){
    var panel=$("panel-agents");
    var agents=D.agents||[];
    var inferredAgents=D.llm_inferred_agents||[], inferredTools=D.llm_inferred_tools||[];
    if(!agents.length&&!inferredAgents.length&&!inferredTools.length){panel.innerHTML='<div class="empty">No agents identified.</div>';return}
    var noVerified=!agents.length;

    var PAGE=50, scope="production", shown=PAGE;
    var FLAG_LABELS=Object.create(null);
    FLAG_LABELS.tool_divergence="tool divergence";FLAG_LABELS.name_collision="name collision";FLAG_LABELS.model_divergence="model divergence";FLAG_LABELS.ambiguous_instance="ambiguous instance";
    var typeBadge=function(t){
      var cls="pill--gray";
      if(t==="supervisor") cls="pill--indigo";
      else if(t==="worker") cls="pill--blue";
      return '<span class="pill '+cls+'">'+esc(t||"unknown")+'</span>';
    };
    var pillList=function(arr,cls){
      if(!arr||!arr.length) return '<span style="color:var(--color-muted);font-size:.78rem">None</span>';
      return arr.map(function(s){return '<span class="pill '+(cls||"")+'">'+esc(s)+'</span>'}).join(" ");
    };
    var llmTag=function(a,field){return (a.provenance||{})[field]==="llm"?' <span class="pill pill--gray" title="Written by the LLM">LLM</span>':""};
    var hasTool=function(inst,name){return (inst.tools||[]).some(function(t){return t.name===name})};

    function toolMatrix(a){
      var insts=a.instances||[];
      if(!insts.length) return "";
      var names=[];
      insts.forEach(function(i){(i.tools||[]).forEach(function(t){if(names.indexOf(t.name)<0) names.push(t.name)})});
      names.sort();
      // Highlight tools that only some instances have: production instances with known tools, or, when there are
      // none, every instance with known tools (so test/example-only divergence is visible; T006 stays production-only).
      var known=insts.filter(function(i){return i.tools_known!==false});
      var basis=known.filter(function(i){return i.scope==="production"});
      if(!basis.length) basis=known;
      var partial=Object.create(null);
      names.forEach(function(n){
        var holders=basis.filter(function(i){return hasTool(i,n)}).length;
        partial[n]=holders>0&&holders<basis.length;
      });
      var h='<div class="inst-wrap"><table class="inst-table"><thead><tr><th>Location</th><th>Scope</th><th>Model</th>';
      names.forEach(function(n){h+='<th class="'+(partial[n]?"inst-diff":"")+'">'+esc(n)+'</th>'});
      h+='</tr></thead><tbody>';
      insts.forEach(function(i){
        var loc=i.file+(i.line?":"+i.line:"");
        h+='<tr><td class="mono" title="'+esc(loc)+'">'+esc(truncPath(loc,3))+(i.multiplicity==="many"?' <span class="pill pill--gray" title="Created inside a loop">&times;many</span>':'')+'</td>';
        h+='<td>'+esc(i.scope||"")+'</td><td class="mono">'+esc(i.model||"—")+'</td>';
        names.forEach(function(n){
          var t=(i.tools||[]).filter(function(x){return x.name===n})[0];
          var mark=i.tools_known===false?'<span title="Tools not statically known">?</span>':(t?(t.resolved?"✓":'<span title="No definition found">✓?</span>'):"");
          h+='<td class="'+(partial[n]?"inst-diff":"")+'">'+mark+'</td>';
        });
        h+='</tr>';
      });
      return h+'</tbody></table></div>';
    }

    function card(a){
      var n=(a.instances||[]).length, many=(a.instances||[]).some(function(i){return i.multiplicity==="many"});
      var h='<div class="agent-card">';
      h+='<div class="agent-card__header"><span class="agent-card__name">'+agentTitle(a)+'</span>'+typeBadge(a.agent_type)+llmTag(a,"agent_type")+'</div>';
      h+='<div class="agent-card__meta"><span class="pill pill--gray">'+esc(a.scope||"production")+'</span>';
      h+='<span class="pill pill--blue">'+n+' instance'+(n===1?"":"s")+(many?" &times;many":"")+'</span>';
      (a.flags||[]).forEach(function(f){h+='<span class="pill agent-flag">'+esc(FLAG_LABELS[f]||f)+'</span>'});
      if(a.identity==="weak") h+='<span class="pill agent-flag" title="No literal name in the code">weak identity</span>';
      h+='</div>';
      if(a.goal) h+='<div class="agent-card__goal">'+esc(a.goal)+llmTag(a,"goal")+'</div>';
      if((a.capabilities||[]).length) h+='<div class="agent-card__section"><div class="agent-card__label">Capabilities'+llmTag(a,"capabilities")+'</div><div class="pills" style="margin-top:0">'+pillList(a.capabilities)+'</div></div>';
      if((a.skills||[]).length) h+='<div class="agent-card__section"><div class="agent-card__label">Skills</div><div class="pills" style="margin-top:0">'+pillList(a.skills)+'</div></div>';
      if((a.instances||[]).length) h+='<div class="agent-card__section"><div class="agent-card__label">Instances and tools</div>'+toolMatrix(a)+'</div>';
      if((a.risk_signals||[]).length){
        h+='<div class="agent-card__section"><div class="agent-card__label">Risk Signals</div>'+renderRiskSignals(a.risk_signals)+'</div>';
      }
      if(a.id||a.source_file){
        h+='<div class="agent-card__footer" title="'+esc(a.source_file||"")+'">'+esc(a.id||"")+(a.source_file?" &middot; "+esc(truncPath(a.source_file,3)):"")+'</div>';
      }
      return h+'</div>';
    }

    function inferred(){
      if(!inferredAgents.length&&!inferredTools.length) return "";
      var rows=inferredAgents.map(function(i){return ["agent",i]}).concat(inferredTools.map(function(i){return ["tool",i]}));
      var h='<details class="agents-inferred"><summary>Suggested by the LLM, no code evidence found ('+rows.length+')</summary><ul>';
      rows.forEach(function(r){h+='<li><b>'+esc(r[0])+'</b> '+esc(r[1].name)+(r[1].file?' <span class="mono">'+esc(r[1].file)+'</span>':'')+(r[1].evidence?' &mdash; '+esc(r[1].evidence):'')+'</li>'});
      return h+'</ul></details>';
    }

    function draw(){
      if(noVerified){panel.innerHTML='<div class="empty">No verified agents identified.</div>'+inferred();return}
      var visible=agents.filter(function(a){return scope==="all"||(a.scope||"production")===scope});
      var h='<div class="scope-filter" role="group" aria-label="Filter agents by scope">';
      [["production","Production"],["test","Test"],["example","Example"],["all","All"]].forEach(function(s){
        var count=s[0]==="all"?agents.length:agents.filter(function(a){return (a.scope||"production")===s[0]}).length;
        h+='<button type="button" data-scope="'+s[0]+'" aria-pressed="'+(scope===s[0])+'">'+s[1]+' ('+count+')</button>';
      });
      h+='</div>';
      if(!visible.length) h+='<div class="empty">No agents in this scope.</div>';
      else h+='<div class="agent-grid">'+visible.slice(0,shown).map(card).join("")+'</div>';
      if(visible.length>shown) h+='<button type="button" class="agents-more" data-more="1">Show '+Math.min(PAGE,visible.length-shown)+' more of '+(visible.length-shown)+'</button>';
      h+=inferred();
      panel.innerHTML=h;
    }

    panel.addEventListener("click",function(e){
      var b=e.target.closest("button");
      if(!b||!panel.contains(b)) return;
      if(b.dataset.scope){scope=b.dataset.scope;shown=PAGE;draw()}
      else if(b.dataset.more){shown+=PAGE;draw()}
    });
    if(!agents.some(function(a){return (a.scope||"production")==="production"})&&agents.length) scope="all";
    draw();
  })();

  /* ---- Models Tab ---- */
  (function renderModels(){
    var panel=$("panel-models");
    var models=D.model_usages||[];
    var endpoints=D.llm_endpoints||[];
    if(!models.length&&!endpoints.length){panel.innerHTML='<div class="empty">No model usages detected.</div>';return}
    panel.innerHTML="";
    if(endpoints.length){
      var kindCls={hosted_provider:"pill--blue",local:"pill--emerald",private:"pill--orange",remote:"pill--gray",unknown:"pill--gray",unresolved:"pill--gray"};
      var kindLabel={hosted_provider:"Hosted provider",local:"Local",private:"Private network",remote:"Remote (other)",unknown:"Unknown",unresolved:"Unresolved"};
      panel.appendChild(el("div",{"class":"section-title","style":"margin-top:4px"},'Inference Endpoints'+helpIcon(HELP.endpoints)));
      panel.appendChild(el("div",{"id":"endpoints-table"}));
      panel.appendChild(el("div",{"class":"section-title section-gap"},'Models'));
      panel.appendChild(el("div",{"id":"models-table"}));
      new TableEngine("endpoints-table",[
        {key:"kind",label:"Where",render:function(r){
          return '<span class="pill '+(kindCls[r.kind]||"pill--gray")+'">'+esc(kindLabel[r.kind]||r.kind)+'</span>';
        }},
        {key:"url",label:"Address",render:function(r){
          var extra=r.resolved_from?' <span style="color:var(--color-muted);font-size:.72rem">(from '+esc(r.resolved_from)+')</span>':'';
          return '<span class="cell-mono" title="'+esc(r.url)+'">'+esc(r.url)+'</span>'+extra;
        }},
        {key:"key",label:"Setting",render:function(r){return '<span class="cell-mono">'+esc(r.key)+'</span>'}},
        {key:"source",label:"Source"},
        {key:"file_path",label:"File",render:function(r){
          return '<span class="cell-mono" title="'+esc(r.file_path)+'">'+esc(truncPath(r.file_path,3))+'</span>';
        }},
        {key:"line_number",label:"Line",render:function(r){
          return r.line_number!=null?'<span class="cell-mono">'+r.line_number+'</span>':'';
        }}
      ],endpoints,50);
    }else{
      panel.appendChild(el("div",{"id":"models-table"}));
    }
    if(!models.length){$("models-table").innerHTML='<div class="empty">No model usages detected.</div>'}

    var providerCls=function(p){
      if(!p) return "pill--gray";
      var lp=p.toLowerCase();
      if(lp==="openai") return "pill--emerald";
      if(lp==="anthropic") return "pill--orange";
      if(lp==="google") return "pill--blue";
      return "pill--gray";
    };

    var columns=[
      {key:"provider",label:"Provider",render:function(r){
        return '<span class="pill '+providerCls(r.provider)+'">'+esc(r.provider)+'</span>';
      }},
      {key:"model_name",label:"Model",render:function(r){
        return '<span class="cell-mono">'+esc(r.model_name)+'</span>';
      }},
      {key:"role",label:"Role",render:function(r){
        return '<span class="pill">'+esc(r.role||"unknown")+'</span>';
      }},
      {key:"source",label:"Source"},
      {key:"file_path",label:"File",render:function(r){
        return '<span class="cell-mono" title="'+esc(r.file_path)+'">'+esc(truncPath(r.file_path,3))+'</span>';
      }},
      {key:"line_number",label:"Line",render:function(r){
        return r.line_number!=null?'<span class="cell-mono">'+r.line_number+'</span>':'<span style="color:var(--color-muted)">&mdash;</span>';
      }}
    ];
    if(models.length) new TableEngine("models-table",columns,models,50);
  })();

  /* ---- Tools, Skills & MCP Tab ---- */
  (function renderToolsMcp(){
    var panel=$("panel-tools");
    var allUsages=D.tool_usages||[];
    var mcps=D.mcp_servers||[];

    /* Split tool_usages by type */
    var agentTools=allUsages.filter(function(t){var tt=t.tool_type||"tool_definition";return tt==="tool_definition"||tt==="external_service"});
    var skills=allUsages.filter(function(t){return t.tool_type==="skill"});
    var mcpTools=allUsages.filter(function(t){return t.tool_type==="mcp_tool"});

    var html="";

    /* Agent Tools */
    html+='<div class="section-title">Agent Tools</div>';
    html+='<div id="tools-table-wrap"></div>';

    /* Skills */
    var skillAssessments=D.skills||[];
    if(skillAssessments.length){
      html+='<div class="section-title section-gap">Skill Risk Assessment</div>';
      html+='<div id="skill-cards-wrap"></div>';
    }
    html+='<div class="section-title section-gap">Skills</div>';
    html+='<div id="skills-table-wrap"></div>';

    /* MCP Servers */
    html+='<div class="section-title section-gap">MCP Servers</div>';
    html+='<div id="mcp-scope-filter"></div><div id="mcp-table-wrap"></div>';

    panel.innerHTML=html;

    function verdictClass(v){return v==="HIGH_RISK"?"pill--red":(v==="CAUTION"?"pill--amber":"pill--emerald")}
    function sevClass(s){return s==="critical"||s==="high"?"pill--red":(s==="medium"?"pill--amber":"pill--gray")}
    if(skillAssessments.length){
      var cards=skillAssessments.slice().sort(function(a,b){return b.risk_score-a.risk_score}).map(function(a){
        var r=a.record||{},counts=a.finding_counts||{};
        var countText=Object.keys(counts).map(function(k){return counts[k]+" "+k}).join(", ")||"no findings";
        var head='<summary><span class="skill-card__name">'+esc(r.name)+'</span>'
          +'<span class="pill pill--indigo">'+esc(r.ecosystem||"generic")+'</span>'
          +'<span class="pill '+verdictClass(a.verdict)+'">'+esc((a.verdict||"").replace("_"," "))+' &middot; '+esc(String(a.risk_score))+'</span>'
          +'<span class="skill-card__meta">'+esc(countText)+'</span></summary>';
        var body='<div class="skill-card__body">';
        if(r.description){body+='<div class="skill-card__meta" style="padding:8px 0">'+esc(r.description)+'</div>'}
        if(!(a.findings||[]).length){body+='<div class="empty">No findings.</div>'}
        (a.findings||[]).forEach(function(f){
          body+='<div class="skill-card__finding"><span class="pill '+sevClass(f.severity)+'">'+esc(f.severity)+'</span> '
            +'<strong>'+esc(f.title)+'</strong> <span class="skill-card__meta">'+esc(f.rule_id)+' &middot; '+esc(f.threat_id)+'</span>'
            +(f.llm_verdict&&f.llm_verdict!=="none"?' <span class="pill '+(f.llm_verdict==="confirmed"?"pill--red":"pill--gray")+'">LLM: '+esc(f.llm_verdict)+'</span>':'')
            +'<div class="skill-card__meta cell-mono">'+esc(f.file_path)+(f.line_number!=null?':'+f.line_number:'')+'</div>'
            +'<span class="skill-card__evidence">'+esc(f.evidence)+'</span>'
            +(f.explanation?'<div class="skill-card__meta" style="margin-top:4px">'+esc(f.explanation)+'</div>':'')
            +'</div>';
        });
        return '<details class="skill-card">'+head+body+'</div></details>';
      }).join("");
      $("skill-cards-wrap").innerHTML=cards;
    }

    /* Shared column renderers */
    var colToolName={key:"tool_name",label:"Name",render:function(r){return '<span class="cell-mono">'+esc(r.tool_name)+'</span>'}};
    var colFile={key:"source_file",label:"File",render:function(r){return '<span class="cell-mono" title="'+esc(r.source_file)+'">'+esc(truncPath(r.source_file,3))+'</span>'}};
    var colLine={key:"line_number",label:"Line",render:function(r){return r.line_number!=null?'<span class="cell-mono">'+r.line_number+'</span>':'<span style="color:var(--color-muted)">&mdash;</span>'}};

    /* Agent Tools table */
    if(!agentTools.length){
      $("tools-table-wrap").innerHTML='<div class="empty">No agent tools detected.</div>';
    }else{
      new TableEngine("tools-table-wrap",[
        colToolName,
        {key:"tool_type",label:"Type",render:function(r){var t=r.tool_type||"tool_definition";return t==="external_service"?'<span class="pill pill--blue">Service Integration</span>':'<span class="pill pill--indigo">Agent Tool</span>'}},
        {key:"service_category",label:"Category",render:function(r){if(!r.service_category)return'<span style="color:var(--color-muted)">&mdash;</span>';var s=r.service_category.replace(/_/g," ").replace(/\b\\w/g,function(c){return c.toUpperCase()});return '<span class="pill pill--emerald">'+esc(s)+'</span>'}},
        colFile,colLine
      ],agentTools,50);
    }

    /* Skills table */
    if(!skills.length){
      $("skills-table-wrap").innerHTML='<div class="empty">No skills detected.</div>';
    }else{
      new TableEngine("skills-table-wrap",[
        colToolName,
        {key:"tool_type",label:"Type",render:function(){return '<span class="pill pill--emerald">Skill</span>'}},
        colFile,colLine
      ],skills,50);
    }

    /* MCP Servers table */
    if(!mcps.length&&!mcpTools.length){
      $("mcp-table-wrap").innerHTML='<div class="empty">No MCP servers detected.</div>';
    }else{
      /* origin: "code" = implemented in this repository (schema 1.1), else configured in an MCP client config file */
      /* filter_scope: configured servers count as production; lines: every constructor line of a grouped server (#121) */
      var mcpRows=mcps.map(function(m){var code=m.source==="code";return{tool_name:m.name,tool_type:"mcp_server",origin:code?"implemented":"configured",source_file:m.source_file,line_number:code?m.line:null,lines:code&&m.lines&&m.lines.length>1?m.lines:null,transport:(code&&m.transport==="unknown")?"":m.transport,scope:code?m.scope:"",filter_scope:code?(m.scope||"production"):"production",tools_count:code?(m.tools||[]).length:null}});
      mcpTools.forEach(function(t){mcpRows.push({tool_name:t.tool_name,tool_type:"mcp_tool",origin:"",source_file:t.source_file,line_number:t.line_number,lines:null,transport:"",scope:t.scope||"",filter_scope:t.scope||"production",tools_count:null})});
      var dash='<span style="color:var(--color-muted)">&mdash;</span>';
      var mcpScope=mcpRows.some(function(r){return r.filter_scope==="production"})?"production":"all";
      var mcpFilter=$("mcp-scope-filter");
      var drawMcpFilter=function(){
        var h='<div class="scope-filter" role="group" aria-label="Filter MCP servers and tools by scope">';
        [["production","Production"],["test","Test"],["example","Example"],["all","All"]].forEach(function(s){
          var count=s[0]==="all"?mcpRows.length:mcpRows.filter(function(r){return r.filter_scope===s[0]}).length;
          h+='<button type="button" data-mcp-scope="'+s[0]+'" aria-pressed="'+(mcpScope===s[0])+'">'+s[1]+' ('+count+')</button>';
        });
        mcpFilter.innerHTML=h+'</div>';
      };
      var locText=function(r,full){
        var loc=(full?r.source_file:truncPath(r.source_file,3))+(r.line_number!=null?":"+r.line_number:"");
        if(r.lines) loc+=full?" (lines "+r.lines.join(", ")+")":" (+"+(r.lines.length-1)+")";
        return loc;
      };
      var mcpTable=new TableEngine("mcp-table-wrap",[
        {key:"tool_name",label:"Name",render:function(r){return '<span class="cell-mono">'+esc(r.tool_name)+'</span>'}},
        {key:"tool_type",label:"Type",render:function(r){return r.tool_type==="mcp_server"?'<span class="pill pill--amber">MCP Server</span>':'<span class="pill pill--amber">MCP Tool</span>'}},
        {key:"origin",label:"Origin",render:function(r){if(!r.origin)return dash;return r.origin==="implemented"?'<span class="pill pill--indigo" title="Implemented in this repository">Implemented</span>':'<span class="pill pill--gray" title="Named in an MCP client config file">Configured</span>'}},
        {key:"transport",label:"Transport",render:function(r){return r.transport?esc(r.transport):dash}},
        {key:"tools_count",label:"Tools",render:function(r){return r.tools_count!=null?'<span class="cell-mono">'+esc(String(r.tools_count))+'</span>':dash}},
        {key:"scope",label:"Scope",render:function(r){return r.scope?esc(r.scope):dash}},
        {key:"source_file",label:"Source File",render:function(r){return '<span class="cell-mono" title="'+esc(locText(r,true))+'">'+esc(locText(r,false))+'</span>'}}
      ],mcpRows,50);
      var applyMcpScope=function(){drawMcpFilter();mcpTable.setFilter(mcpScope==="all"?null:function(r){return r.filter_scope===mcpScope})};
      mcpFilter.addEventListener("click",function(e){
        var b=e.target.closest("button");
        if(!b||!mcpFilter.contains(b)||!b.dataset.mcpScope) return;
        mcpScope=b.dataset.mcpScope;applyMcpScope();
      });
      applyMcpScope();
    }
  })();

  /* ---- Infrastructure Tab ---- */
  (function renderInfra(){
    var panel=$("panel-infra");
    var infra=D.infra;
    if(!infra){panel.innerHTML='<div class="empty">No infrastructure configuration detected.</div>';return}

    var html='<div class="section-title">'+esc(titleCase(infra.platform||"Unknown"))+'</div>';
    if(infra.details&&infra.details.length){
      html+='<ul class="infra-details">';
      infra.details.forEach(function(d){html+='<li>'+esc(d)+'</li>'});
      html+='</ul>';
    }
    if(infra.source_files&&infra.source_files.length){
      html+='<div class="infra-files">Source files: '+infra.source_files.map(function(f){return esc(f)}).join(", ")+'</div>';
    }
    panel.innerHTML=html;
  })();

  /* ---- Raw Data Tab ---- */
  (function renderRaw(){
    var panel=$("panel-raw");
    var json;
    try{json=JSON.stringify(D,null,2)}catch(e){json="Error serializing data."}
    panel.innerHTML='<div class="raw-block"><code>'+esc(json)+'</code></div>';
  })();

  /* ---- Footer ---- */
  (function renderFooter(){
    var ts=D.scan_timestamp||"";
    $("footer-text").innerHTML="Generated by Quin Scanner"+(ts?" &middot; "+esc(ts):"");
  })();

})();
</script>
</body>
</html>
"""
