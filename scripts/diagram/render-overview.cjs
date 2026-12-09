// Renders docs/media/overview.png (1600x700, deviceScaleFactor 2): the
// ten-second picture for the README and the docs home. Plain words only;
// the detailed, numbered diagram is architecture.png (How it works).
//
//   node scripts/diagram/render-overview.cjs
const fs = require("fs");
const path = require("path");
const { chromium } = require("playwright");

const dir = __dirname;
const icon = (name, color) => {
  let svg = fs.readFileSync(path.join(dir, "icons", name + ".svg"), "utf8");
  svg = svg.replace(/<title>.*?<\/title>/, "");
  if (color) svg = svg.replace("<svg ", `<svg fill="${color}" `);
  return `<span class="ic">${svg}</span>`;
};
const badge = (t) => `<span class="badge">${t}</span>`;

const W = 1600, H = 620;
const agent = { x: 40, y: 230, w: 330, h: 170 };
const issuer = { x: 40, y: 40, w: 330, h: 86 };
const gw = { x: 470, y: 170, w: 400, h: 290 };
const cred = { x: 965, y: 130, w: 370, rowH: 70, gap: 14 };
const srv = { x: 1400, y: 230, w: 170, h: 170 };
const strip = { y: 515, h: 84 };

const creds = [
  { t: "SSH certificate", d: "from Vault or OpenBao", ic: icon("vault", "#000000") + icon("openbao", "#5C6BC0") },
  { t: "AWS or Google Cloud", d: "temporary cloud credentials", ic: badge("AWS") + icon("googlecloud", "#4285F4") },
  { t: "Token for your MCP servers", d: "and APIs, signed by wag-gateway itself", ic: icon("modelcontextprotocol", "#000000") },
  { t: "Keycloak or Entra token", d: "from the identity system you run", ic: icon("keycloak", "#4D4D4D") + icon("entra") },
];
const credH = creds.length * cred.rowH + (creds.length - 1) * cred.gap;

const html = `<!doctype html><html><head><meta charset="utf-8"><style>
  * { box-sizing: border-box; }
  body { margin: 0; width: ${W}px; height: ${H}px; background: #fff; font-family: "DejaVu Sans", Helvetica, Arial, sans-serif; color: #1f2933; position: relative; }
  .box { position: absolute; border: 2px solid #9aa5b1; border-radius: 12px; background: #fff; }
  .t { font-size: 22px; font-weight: 700; }
  .d { font-size: 16px; color: #52606d; margin-top: 6px; }
  .pill { display: inline-block; font-size: 15px; border: 1.5px solid #9aa5b1; border-radius: 14px; padding: 4px 10px; margin: 10px 6px 0 0; color: #323f4b; background: #f8fafc; }
  .gw { border: 3px solid #0f766e; background: #f0fdfa; }
  .gw h1 { margin: 0 0 14px; font-size: 32px; color: #0f766e; }
  .gw ul { margin: 0; padding: 0; list-style: none; font-size: 18px; line-height: 1.35; }
  .gw li { display: flex; gap: 10px; margin-bottom: 12px; }
  .gw li::before { content: "✓"; color: #0f766e; font-weight: 800; }
  .ic svg { width: 24px; height: 24px; vertical-align: middle; }
  .ic { display: inline-block; margin-right: 8px; line-height: 0; }
  .badge { display: inline-block; margin-right: 8px; font-weight: 800; font-size: 13px; border: 2px solid #232F3E; color: #232F3E; border-radius: 4px; padding: 1px 4px; line-height: 1.1; vertical-align: middle; }
  .row { display: flex; align-items: center; }
  .ct { font-size: 18px; font-weight: 700; white-space: nowrap; }
  .cd { font-size: 14.5px; color: #52606d; margin-top: 3px; }
  .lbl { position: absolute; font-size: 16px; color: #323f4b; line-height: 1.3; text-align: center; }
  .head { position: absolute; font-size: 14px; letter-spacing: .08em; text-transform: uppercase; color: #52606d; font-weight: 700; }
  .strip { position: absolute; left: 40px; right: 30px; border-radius: 10px; display: flex; flex-direction: column; justify-content: center; padding: 0 24px; font-size: 17px; }
</style></head><body>

<div class="box" style="left:${issuer.x}px; top:${issuer.y}px; width:${issuer.w}px; height:${issuer.h}px; padding:14px 18px">
  <div class="t" style="font-size:19px">Agent platform or IdP</div>
  <div class="d" style="margin-top:4px">Claude, Okta, Entra or your own</div>
</div>

<div class="box" style="left:${agent.x}px; top:${agent.y}px; width:${agent.w}px; height:${agent.h}px; padding:18px 20px">
  <div class="t" style="font-size:26px">AI agent</div>
  <div><span class="pill">working on its own</span><span class="pill">acting for a signed-in person</span></div>
  <div class="d" style="margin-top:12px">no stored keys or passwords</div>
</div>

<div class="box gw" style="left:${gw.x}px; top:${gw.y}px; width:${gw.w}px; height:${gw.h}px; padding:22px 26px">
  <h1>wag-gateway</h1>
  <ul>
    <li><span>checks the ID is genuine and not reused</span></li>
    <li><span>applies your rules: which agent or person may get what</span></li>
    <li><span>gets a short-lived credential from your system</span></li>
    <li><span>logs who got what</span></li>
  </ul>
</div>
<div class="head" style="left:${gw.x}px; top:${gw.y - 30}px">Runs in your network</div>

<div class="head" style="left:${cred.x}px; top:${cred.y - 30}px">The agent gets one of</div>
${creds.map((c, i) => `<div class="box" style="left:${cred.x}px; top:${cred.y + i * (cred.rowH + cred.gap)}px; width:${cred.w}px; height:${cred.rowH}px; padding:10px 14px">
  <div class="row">${c.ic}<span class="ct">${c.t}</span></div><div class="cd">${c.d}</div></div>`).join("")}

<div class="box" style="left:${srv.x}px; top:${srv.y}px; width:${srv.w}px; height:${srv.h}px; padding:18px 16px; text-align:center">
  <div class="t" style="font-size:20px">Your servers and APIs</div>
  <div class="d" style="hyphens:none">accept it as usual.<br>It is short-lived.</div>
</div>

<div class="strip" style="top:${strip.y}px; height:${strip.h}px; background:#f8fafc; border:1.5px solid #cbd2d9">
  <div><b style="color:#b91c1c; display:inline-block; width:120px">Without it</b>long-lived API keys copied into every agent, shared and hard to revoke.</div>
  <div style="margin-top:6px"><b style="color:#0f766e; display:inline-block; width:120px">With it</b>no long-lived keys anywhere; every credential is short-lived and tied to one agent or person.</div>
</div>

<svg width="${W}" height="${H}" style="position:absolute; left:0; top:0" xmlns="http://www.w3.org/2000/svg">
  <defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto">
    <path d="M0,0 L10,5 L0,10 z" fill="#3e4c59"/></marker></defs>
  <g stroke="#3e4c59" stroke-width="2.6" fill="none">
    <line x1="${agent.x + 150}" y1="${issuer.y + issuer.h}" x2="${agent.x + 150}" y2="${agent.y - 4}" marker-end="url(#a)"/>
    <line x1="${agent.x + agent.w}" y1="${agent.y + 85}" x2="${gw.x - 4}" y2="${agent.y + 85}" marker-end="url(#a)"/>
    <line x1="${gw.x + gw.w}" y1="${gw.y + gw.h / 2}" x2="${cred.x - 4}" y2="${gw.y + gw.h / 2}" marker-end="url(#a)"/>
    <line x1="${cred.x + cred.w}" y1="${srv.y + srv.h / 2}" x2="${srv.x - 4}" y2="${srv.y + srv.h / 2}" marker-end="url(#a)"/>
  </g>
</svg>
<div class="lbl" style="left:${agent.x + 165}px; top:${issuer.y + issuer.h + 20}px; width:220px; text-align:left">issue it a signed ID<br>that lasts minutes</div>
<div class="lbl" style="left:${agent.x + agent.w}px; width:${gw.x - agent.x - agent.w}px; top:${agent.y + 32}px">shows its<br>signed ID</div>
<div class="lbl" style="left:${gw.x + gw.w}px; width:${cred.x - gw.x - gw.w}px; top:${gw.y + gw.h / 2 - 50}px">hands it a<br>credential</div>
<div class="lbl" style="left:${cred.x + cred.w}px; width:${srv.x - cred.x - cred.w}px; top:${srv.y + srv.h / 2 - 30}px">uses it</div>
</body></html>`;

(async () => {
  const out = path.join(dir, "..", "..", "docs", "media");
  fs.writeFileSync(path.join(dir, "overview.html"), html);
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: W, height: H }, deviceScaleFactor: 2 });
  await page.setContent(html);
  await page.screenshot({ path: path.join(out, "overview.png") });
  await browser.close();
  console.log("wrote docs/media/overview.png");
})();
