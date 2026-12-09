// Renders docs/media/architecture.png (1600x1100, deviceScaleFactor 2) from
// the HTML below with Playwright. Run from the repository root:
//
//   node scripts/diagram/render.cjs
//
// Every product has its own box and its own mark (Simple Icons; the Entra
// mark is Microsoft's own); products without a mark there are named in text.
// Arrows are one-directional and numbered like the list in the gateway box.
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
const n = (i) => `<span class="num">${i}</span>`;

const W = 1600, H = 1100;

// Geometry.
const iss = { x: 46, y: 104, w: 330, rowH: 70, gap: 10 };         // grant issuers, stacked in a region
const agent = { x: 30, y: 520, w: 330, h: 104 };
const gw = { x: 540, y: 300, w: 440, h: 400 };
const right = { x: 1180, w: 390 };
const res = { y: 890, h: 82 };

const issuers = [
  { t: "Claude Managed Agents", ic: icon("claude", "#D97757"), d: "one issuer per organization" },
  { t: "Claude Tag", ic: icon("claude", "#D97757"), d: "shared issuer, tenant pinned" },
  { t: "Defakto, or your own issuer", ic: "", d: "any WAG issuer you register" },
];
const issH = issuers.length * iss.rowH + (issuers.length - 1) * iss.gap;

// Right column: regions of downstream systems the gateway calls.
const regions = [
  { label: "Secrets and SSH CA", items: [
    { t: "HashiCorp Vault", ic: icon("vault", "#000000") },
    { t: "OpenBao", ic: icon("openbao", "#5C6BC0") } ] },
  { label: "Identity providers", items: [
    { t: "Keycloak", ic: icon("keycloak", "#4D4D4D") },
    { t: "Ory Hydra", ic: icon("ory", "#5528FF") },
    { t: "Microsoft Entra ID", ic: icon("entra") } ] },
  { label: "Clouds", items: [
    { t: "AWS IAM (STS)", ic: badge("AWS") },
    { t: "Google Cloud", ic: icon("googlecloud", "#4285F4") } ] },
];
const itemH = 46, itemGap = 8, regPad = 14, regLabel = 28, regGap = 18;
let ry = 214;
const regionBoxes = regions.map((r) => {
  const h = regLabel + regPad + r.items.length * itemH + (r.items.length - 1) * itemGap + regPad;
  const box = { ...r, y: ry, h };
  ry += h + regGap;
  return box;
});
const rightTop = regionBoxes[0].y, rightBottom = regionBoxes[regionBoxes.length - 1].y + regionBoxes[regionBoxes.length - 1].h;

// Bottom row: what the agent calls with what it got.
const resources = [
  { t: "MCP servers and APIs", ic: icon("modelcontextprotocol", "#000000"), d: "verify the gateway's own token" },
  { t: "Kubernetes API", ic: icon("kubernetes", "#326CE5"), d: "trusts the gateway as an issuer" },
  { t: "SSH servers", ic: "", d: "trust the Vault or OpenBao SSH CA" },
  { t: "Other APIs", ic: "", d: "accept the credential from step 5" },
];
const resW = 350, resGap = (W - 60 - resources.length * resW) / (resources.length - 1);

const html = `<!doctype html><html><head><meta charset="utf-8"><style>
  * { box-sizing: border-box; }
  body { margin: 0; width: ${W}px; height: ${H}px; background: #ffffff; font-family: "DejaVu Sans", Helvetica, Arial, sans-serif; color: #1f2933; position: relative; }
  .box { position: absolute; border: 2px solid #9aa5b1; border-radius: 10px; background: #ffffff; }
  .region { position: absolute; border: 1.5px dashed #bcccdc; border-radius: 12px; background: #f8fafc; }
  .rlabel { position: absolute; font-size: 13px; letter-spacing: .08em; text-transform: uppercase; color: #52606d; font-weight: 700; }
  .head { font-size: 14px; letter-spacing: .08em; text-transform: uppercase; color: #52606d; font-weight: 700; position: absolute; }
  .ic svg { width: 22px; height: 22px; vertical-align: middle; }
  .ic { display: inline-block; margin-right: 10px; line-height: 0; }
  .badge { display: inline-block; margin-right: 10px; font-weight: 800; font-size: 12px; border: 2px solid #232F3E; color: #232F3E; border-radius: 4px; padding: 1px 4px; line-height: 1.1; }
  .t { font-size: 17px; font-weight: 700; display: flex; align-items: center; white-space: nowrap; }
  .d { font-size: 13.5px; color: #52606d; margin-top: 4px; white-space: nowrap; }
  .gw { border: 3px solid #0f766e; background: #f0fdfa; }
  .gw h1 { margin: 0 0 16px; font-size: 30px; color: #0f766e; }
  .gw ol { margin: 0; padding: 0; list-style: none; font-size: 15.5px; line-height: 1.35; }
  .gw li { margin-bottom: 12px; display: flex; gap: 10px; }
  .gw li b { display: block; }
  .gw li span.s { color: #52606d; font-size: 13.5px; }
  .inner { border: 1.5px solid #5eead4; background: #ffffff; border-radius: 8px; padding: 10px 14px; font-size: 14px; margin-top: 10px; }
  .inner b { color: #0f766e; }
  .num { display: inline-flex; align-items: center; justify-content: center; min-width: 22px; height: 22px; border-radius: 11px; background: #0f766e; color: #fff; font-size: 12.5px; font-weight: 700; flex: none; }
  .lbl { position: absolute; font-size: 13.5px; color: #323f4b; line-height: 1.3; display: flex; gap: 6px; align-items: flex-start; }
  .lbl.c { justify-content: center; text-align: center; }
</style></head><body>

<div class="region" style="left:30px; top:${iss.y - 46}px; width:${iss.w + 32}px; height:${issH + 62}px"></div>
<div class="rlabel" style="left:46px; top:${iss.y - 34}px">Grant issuers</div>
${issuers.map((b, i) => `<div class="box" style="left:${iss.x}px; top:${iss.y + i * (iss.rowH + iss.gap)}px; width:${iss.w}px; height:${iss.rowH}px; padding:12px 16px">
  <div class="t">${b.ic}${b.t}</div><div class="d">${b.d}</div></div>`).join("")}

<div class="head" style="left:${agent.x}px; top:${agent.y - 32}px">The agent</div>
<div class="head" style="left:30px; top:${res.y + res.h + 14}px">Resources (credential: token, AWS/Google credentials or SSH certificate)</div>
<div class="box" style="left:${agent.x}px; top:${agent.y}px; width:${agent.w}px; height:${agent.h}px; padding:16px 18px">
  <div class="t">AI agent</div>
  <div class="d" style="white-space:normal">runs on an issuer's platform;<br>holds no long-lived secret</div>
</div>

<div class="head" style="left:${gw.x}px; top:${gw.y - 32}px">Runs in your network</div>
<div class="box gw" style="left:${gw.x}px; top:${gw.y}px; width:${gw.w}px; height:${gw.h}px; padding:22px 24px">
  <h1>wag-gateway</h1>
  <ol>
    <li>${n(4)}<div><b>Checks the grant, then your policy</b><span class="s">signature with the issuer's keys, audience, expiry;<br>then tenant, workspace or agent</span></div></li>
  </ol>
  <div class="inner"><b>Replay cache</b><br>each grant is used once (memory or Redis)</div>
  <div class="inner"><b>Asks a system for a credential</b> (step 5)<br>authenticating as itself; never forwards the grant</div>
  <div class="inner"><b>Or signs its own token</b> (no step 5)<br>for MCP servers, APIs and Kubernetes; keys at /jwks.json</div>
</div>

<div class="region" style="left:${right.x - 14}px; top:${rightTop - 44}px; width:${right.w + 28}px; height:${rightBottom - rightTop + 58}px; background:#ffffff"></div>
<div class="rlabel" style="left:${right.x + 2}px; top:${rightTop - 32}px">Systems the gateway asks</div>
${regionBoxes.map((r) => `<div class="region" style="left:${right.x}px; top:${r.y}px; width:${right.w}px; height:${r.h}px"></div>
  <div class="rlabel" style="left:${right.x + 16}px; top:${r.y + 12}px">${r.label}</div>
  ${r.items.map((it, j) => `<div class="box" style="left:${right.x + 16}px; top:${r.y + regLabel + regPad + j * (itemH + itemGap)}px; width:${right.w - 32}px; height:${itemH}px; padding:10px 14px">
    <div class="t" style="font-size:16px">${it.ic}${it.t}</div></div>`).join("")}`).join("")}


${resources.map((r, i) => `<div class="box" style="left:${30 + i * (resW + resGap)}px; top:${res.y}px; width:${resW}px; height:${res.h}px; padding:14px 18px">
  <div class="t">${r.ic}${r.t}</div><div class="d">${r.d}</div></div>`).join("")}

<svg width="${W}" height="${H}" style="position:absolute; left:0; top:0" xmlns="http://www.w3.org/2000/svg">
  <defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto">
    <path d="M0,0 L10,5 L0,10 z" fill="#3e4c59"/></marker></defs>
  <g stroke="#3e4c59" stroke-width="2.2" fill="none">
    <!-- 1: issuer -> agent (down) -->
    <line x1="${agent.x + 120}" y1="${iss.y + issH + 16}" x2="${agent.x + 120}" y2="${agent.y - 3}" marker-end="url(#a)"/>
    <!-- 2: agent -> gateway; 6: gateway -> agent (parallel) -->
    <line x1="${agent.x + agent.w}" y1="${agent.y + 34}" x2="${gw.x - 3}" y2="${agent.y + 34}" marker-end="url(#a)"/>
    <line x1="${gw.x}" y1="${agent.y + agent.h - 30}" x2="${agent.x + agent.w + 3}" y2="${agent.y + agent.h - 30}" marker-end="url(#a)"/>
    <!-- 3: gateway -> issuers (keys), elbow over the top -->
    <polyline points="${iss.x + iss.w + 16},${iss.y + 80} ${gw.x + 380},${iss.y + 80} ${gw.x + 380},${gw.y - 3}" marker-end="url(#a)"/>
    <!-- 5: gateway -> systems; and back -->
    <line x1="${gw.x + gw.w}" y1="${gw.y + 200}" x2="${right.x - 17}" y2="${gw.y + 200}" marker-end="url(#a)"/>
    <line x1="${right.x - 14}" y1="${gw.y + 270}" x2="${gw.x + gw.w + 3}" y2="${gw.y + 270}" marker-end="url(#a)"/>
    <!-- 7: agent -> resources (down, left of the gateway) -->
    <polyline points="${agent.x + 120},${agent.y + agent.h} ${agent.x + 120},${res.y - 30} ${30 + 3 * (resW + resGap) + resW / 2},${res.y - 30}"/>
    ${resources.map((r, i) => `<line x1="${30 + i * (resW + resGap) + resW / 2}" y1="${res.y - 31}" x2="${30 + i * (resW + resGap) + resW / 2}" y2="${res.y - 3}" marker-end="url(#a)"/>`).join("")}
  </g>
</svg>

<div class="lbl" style="left:${agent.x + 134}px; top:${iss.y + issH + 40}px; width:220px">${n(1)}<span>signs a grant<br>for one agent</span></div>
<div class="lbl c" style="left:${agent.x + agent.w}px; width:${gw.x - agent.x - agent.w}px; top:${agent.y + 8}px">${n(2)}<span>presents the grant</span></div>
<div class="lbl c" style="left:${agent.x + agent.w}px; width:${gw.x - agent.x - agent.w}px; top:${agent.y + agent.h - 22}px">${n(6)}<span>the credential</span></div>
<div class="lbl" style="left:${iss.x + iss.w + 34}px; top:${iss.y + 90}px; width:${gw.x + 360 - iss.x - iss.w - 34}px">${n(3)}<span>the issuer's public keys (JWKS),<br>fetched by the gateway and cached</span></div>
<div class="lbl c" style="left:${gw.x + gw.w}px; width:${right.x - gw.x - gw.w}px; top:${gw.y + 156}px">${n(5)}<span>asks for a credential<br>for this agent</span></div>
<div class="lbl c" style="left:${gw.x + gw.w}px; width:${right.x - gw.x - gw.w}px; top:${gw.y + 278}px"><span>the credential</span></div>
<div class="lbl" style="left:${agent.x + 134}px; top:${agent.y + agent.h + 50}px; width:260px">${n(7)}<span>calls a resource with<br>the credential</span></div>
</body></html>`;

(async () => {
  const out = path.join(dir, "..", "..", "docs", "media");
  fs.mkdirSync(out, { recursive: true });
  fs.writeFileSync(path.join(dir, "architecture.html"), html);
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: W, height: H }, deviceScaleFactor: 2 });
  await page.setContent(html);
  await page.screenshot({ path: path.join(out, "architecture.png") });
  await browser.close();
  console.log("wrote docs/media/architecture.png");
})();
