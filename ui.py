"""The single-page interface for phish-inspector (served on 127.0.0.1)."""

PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>phish-inspector</title>
<style>
  :root {
    --bg: #0a0e13; --panel: #111823; --panel-2: #16202d; --line: #22303f;
    --text: #e7eef6; --muted: #93a4b8; --accent: #3ddc97;
    --warn: #f5b642; --bad: #f2545b; --radius: 14px;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; background: var(--bg); color: var(--text); }
  body {
    font: 16px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    padding: clamp(16px, 4vw, 40px) clamp(14px, 4vw, 40px) 56px; -webkit-font-smoothing: antialiased;
  }
  .wrap { max-width: 920px; margin: 0 auto; }
  header { display: flex; flex-wrap: wrap; gap: 10px 14px; align-items: center; margin-bottom: 8px; }
  .mark { font-weight: 700; letter-spacing: -0.02em; font-size: clamp(20px, 4.6vw, 26px); }
  .mark span { color: var(--accent); }
  .badge { font-size: 12px; color: var(--muted); border: 1px solid var(--line);
           border-radius: 999px; padding: 3px 10px; background: var(--panel); }
  .lede { color: var(--muted); margin: 0 0 22px; max-width: 62ch; font-size: 15px; }
  .card { background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius);
          padding: clamp(14px, 3vw, 22px); }
  label.field { display: block; font-size: 13px; color: var(--muted); margin-bottom: 8px;
                letter-spacing: 0.04em; text-transform: uppercase; }
  textarea {
    width: 100%; min-height: 160px; resize: vertical; background: var(--bg); color: var(--text);
    border: 1px solid var(--line); border-radius: 10px; padding: 12px 14px;
    font: 13px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace;
  }
  textarea:focus, input:focus { outline: 2px solid rgba(61,220,151,0.4); outline-offset: 1px; }
  .actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
  button, .filebtn {
    font: inherit; font-size: 15px; border-radius: 10px; border: 1px solid var(--line);
    background: var(--panel-2); color: var(--text); padding: 11px 14px; cursor: pointer;
    display: inline-flex; align-items: center; justify-content: center;
  }
  button.primary { background: var(--accent); color: #04140d; border-color: var(--accent); font-weight: 600; }
  button:hover, .filebtn:hover { filter: brightness(1.08); }
  .filebtn input { display: none; }
  .verdict { margin-top: 22px; }
  .verdict strong { display: block; font-size: clamp(19px, 4.6vw, 24px); letter-spacing: -0.01em; }
  .verdict .sub { color: var(--muted); font-size: 14px; }
  .meter { height: 8px; border-radius: 99px; background: var(--panel-2); margin: 12px 0 10px; overflow: hidden; }
  .meter i { display: block; height: 100%; width: 0; transition: width 220ms ease, background 220ms ease; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-top: 16px; }
  .stat { background: var(--panel-2); border: 1px solid var(--line); border-radius: 12px; padding: 12px 14px; }
  .stat dt { font-size: 12px; color: var(--muted); letter-spacing: 0.04em; text-transform: uppercase; margin: 0 0 4px; }
  .stat dd { margin: 0; font: 500 14px/1.45 ui-monospace, SFMono-Regular, Menlo, monospace; overflow-wrap: anywhere; }
  h2 { font-size: 13px; letter-spacing: 0.06em; text-transform: uppercase; color: var(--muted);
       margin: 26px 0 12px; font-weight: 600; }
  .finding { background: var(--panel); border: 1px solid var(--line); border-left: 3px solid var(--line);
             border-radius: 12px; padding: 14px 16px; margin-bottom: 10px; }
  .finding.high { border-left-color: var(--bad); }
  .finding.medium { border-left-color: var(--warn); }
  .finding.low { border-left-color: var(--accent); }
  .finding header { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin: 0; }
  .finding h3 { font-size: 16px; margin: 0; font-weight: 600; }
  .chip { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; padding: 2px 8px;
          border-radius: 99px; border: 1px solid; }
  .chip.high { color: var(--bad); border-color: rgba(242,84,91,0.5); }
  .chip.medium { color: var(--warn); border-color: rgba(245,182,66,0.5); }
  .chip.low { color: var(--accent); border-color: rgba(61,220,151,0.5); }
  .finding p { margin: 8px 0 8px; color: var(--muted); font-size: 15px; }
  .finding ul { margin: 0; padding: 0; list-style: none; }
  .finding li { font: 12.5px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; color: #b9c7d6;
                background: var(--bg); border: 1px solid var(--line); border-radius: 8px;
                padding: 8px 10px; margin-bottom: 6px; overflow-wrap: anywhere; }
  .empty { color: var(--muted); }
  .hidden { display: none !important; }
  footer { margin-top: 30px; color: var(--muted); font-size: 13px; line-height: 1.6;
           border-top: 1px solid var(--line); padding-top: 16px; }
  footer strong { color: var(--text); font-weight: 600; }
  @media (max-width: 520px) {
    .actions button, .actions .filebtn { flex: 1 1 100%; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="mark">phish<span>inspector</span></div>
    <div class="badge">Defensive tool &middot; educational use only</div>
  </header>
  <p class="lede">Paste a raw email or load an .eml file. The inspector reads the headers, links and wording, then lists what looks like phishing: failed sender authentication, lookalike domains, links that hide their real destination, urgency, and attachments that can run code. It never opens a link or an attachment.</p>

  <section class="card">
    <label class="field" for="email">Raw email</label>
    <textarea id="email" spellcheck="false" placeholder="Paste the full message with its headers, starting at Return-Path or Received"></textarea>
    <div class="actions">
      <label class="filebtn">Choose an .eml<input id="file" type="file" accept=".eml,.txt,message/rfc822,text/plain"></label>
      <button id="sample" type="button">Load sample phish</button>
      <button id="run" class="primary" type="button">Inspect</button>
    </div>
    <div id="out" class="hidden">
      <div class="verdict">
        <strong id="verdict"></strong>
        <span class="sub" id="sub"></span>
      </div>
      <div class="meter"><i id="bar"></i></div>
      <dl class="grid" id="stats"></dl>
      <h2>Findings</h2>
      <div id="findings"></div>
    </div>
  </section>

  <footer>
    <strong>For educational and defensive use only.</strong> Inspect mail you received or are authorised to review. Signals here are heuristics: a low score does not make a message safe, and a high score is a reason to verify through another channel before you click or reply. No link is opened, no attachment is saved, and nothing leaves this machine.
  </footer>
</div>
<script>
const $ = (id) => document.getElementById(id);
const COLORS = { high: "#f2545b", medium: "#f5b642", low: "#3ddc97" };
const esc = (s) => String(s).replace(/[<>&"]/g, (c) => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;" }[c]));

$("file").onchange = (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => { $("email").value = reader.result; inspect(); };
  reader.readAsText(file);
};

$("sample").onclick = async () => {
  const res = await fetch("/api/sample");
  if (res.ok) { $("email").value = await res.text(); inspect(); }
};

function statCard(dt, dd) {
  return `<div class="stat"><dt>${dt}</dt><dd>${esc(dd || "none")}</dd></div>`;
}

function render(r) {
  const tone = r.tone;
  $("verdict").textContent = r.verdict.replace(/^\w/, (c) => c.toUpperCase());
  $("verdict").style.color = COLORS[tone];
  $("sub").textContent = `Score ${r.score} of 100 from ${r.findings.length} indicator(s)`;
  const bar = $("bar");
  bar.style.width = Math.max(r.score, 2) + "%";
  bar.style.background = COLORS[tone];

  const h = r.headers;
  $("stats").innerHTML =
    statCard("From", h.from) +
    statCard("Reply-To", h.reply_to) +
    statCard("Subject", h.subject) +
    statCard("Links", `${r.urls.total} found, ${r.urls.flagged.length} flagged`) +
    statCard("Attachments", r.attachments.length ? r.attachments.join(", ") : "none");

  $("findings").innerHTML = r.findings.length
    ? r.findings.map((f) => `
      <article class="finding ${f.severity}">
        <header>
          <span class="chip ${f.severity}">${f.severity}</span>
          <h3>${esc(f.title)}</h3>
        </header>
        <p>${esc(f.detail)}</p>
        ${f.evidence.length ? `<ul>${f.evidence.map((e) => `<li>${esc(e)}</li>`).join("")}</ul>` : ""}
      </article>`).join("")
    : '<p class="empty">No phishing indicators matched. That is not a clean bill of health: check the sender through another channel if the message asks for anything.</p>';
  $("out").classList.remove("hidden");
}

async function inspect() {
  const raw = $("email").value;
  if (!raw.trim()) { $("out").classList.add("hidden"); return; }
  const res = await fetch("/api/analyse", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: raw })
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: res.status }));
    $("verdict").textContent = "Could not read that message";
    $("sub").textContent = err.error || "parse error";
    $("out").classList.remove("hidden");
    return;
  }
  render(await res.json());
}

$("run").onclick = inspect;
</script>
</body>
</html>
"""
