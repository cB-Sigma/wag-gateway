// Renders docs/media/architecture.png (1600x960, deviceScaleFactor 2) from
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

const W = 1600, H = 940;

// Geometry. Left column: two lanes, agents (WAG) above people (ID-JAG).
const L = { x: 50, w: 340 };                                   // left column boxes
const bus = 28;                                                // the callers' shared line to resources
const iss = { y: 72, rowH: 60, gap: 8 };                       // agent grant issuers
const agent = { y: 330, h: 78 };
const idp = { y: 480, h: 76 };                                 // enterprise identity provider
const client = { y: 630, h: 78 };
const gw = { x: 570, y: 72, w: 440, h: 642 };
const right = { x: 1196, w: 374 };
const res = { y: 800, h: 78 };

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
const itemH = 44, itemGap = 8, regPad = 12, regLabel = 26, regGap = 14;
let ry = gw.y + 40;
const regionBoxes = regions.map((r) => {
  const h = regLabel + regPad + r.items.length * itemH + (r.items.length - 1) * itemGap + regPad;
  const box = { ...r, y: ry, h };
  ry += h + regGap;
  return box;
});
const rightTop = regionBoxes[0].y, rightBottom = regionBoxes[regionBoxes.length - 1].y + regionBoxes[regionBoxes.length - 1].h;

// Bottom row: what the callers reach with what they got.
const resources = [
  { t: "MCP servers and APIs", ic: icon("modelcontextprotocol", "#000000"), d: "verify the gateway's own token" },
  { t: "Kubernetes API", ic: icon("kubernetes", "#326CE5"), d: "trusts the gateway as an issuer" },
  { t: "SSH servers", ic: "", d: "trust the Vault or OpenBao SSH CA" },
  { t: "APIs", ic: "", d: "behind Entra, Keycloak, AWS or Google" },
];
const resX0 = 50, resW = 356, resGap = (W - resX0 - 30 - resources.length * resW) / (resources.length - 1);
const resMid = (i) => resX0 + i * (resW + resGap) + resW / 2;

const html = `<!doctype html><html><head><meta charset="utf-8"><style>
  * { box-sizing: border-box; }
  body { margin: 0; width: ${W}px; height: ${H}px; background: #ffffff; font-family: "DejaVu Sans", Helvetica, Arial, sans-serif; color: #1f2933; position: relative; }
  .box { position: absolute; border: 2px solid #9aa5b1; border-radius: 10px; background: #ffffff; }
  .region { position: absolute; border: 1.5px dashed #bcccdc; border-radius: 12px; background: #f8fafc; }
  .rlabel { position: absolute; font-size: 13px; letter-spacing: .08em; text-transform: uppercase; color: #52606d; font-weight: 700; }
  .ic svg { width: 22px; height: 22px; vertical-align: middle; }
  .ic { display: inline-block; margin-right: 10px; line-height: 0; }
  .badge { display: inline-block; margin-right: 10px; font-weight: 800; font-size: 12px; border: 2px solid #232F3E; color: #232F3E; border-radius: 4px; padding: 1px 4px; line-height: 1.1; }
  .t { font-size: 17px; font-weight: 700; display: flex; align-items: center; white-space: nowrap; }
  .d { font-size: 13.5px; color: #52606d; margin-top: 4px; white-space: nowrap; }
  .gw { border: 3px solid #0f766e; background: #f0fdfa; }
  .gw h1 { margin: 0 0 14px; font-size: 30px; color: #0f766e; }
  .step { display: flex; gap: 10px; font-size: 15.5px; line-height: 1.35; }
  .step b { display: block; margin-bottom: 4px; }
  .who { font-size: 13.5px; color: #52606d; margin-top: 2px; }
  .who i { font-style: normal; font-weight: 700; color: #323f4b; }
  .inner { border: 1.5px solid #5eead4; background: #ffffff; border-radius: 8px; padding: 9px 14px; font-size: 14px; margin-top: 10px; line-height: 1.35; }
  .inner b { color: #0f766e; }
  .num { display: inline-flex; align-items: center; justify-content: center; min-width: 22px; height: 22px; border-radius: 11px; background: #0f766e; color: #fff; font-size: 12.5px; font-weight: 700; flex: none; }
  .lbl { position: absolute; font-size: 13.5px; color: #323f4b; line-height: 1.3; display: flex; gap: 6px; align-items: flex-start; }
  .lbl.c { justify-content: center; text-align: center; }
  .lane { position: absolute; font-size: 12px; letter-spacing: .08em; text-transform: uppercase; font-weight: 700; color: #0f766e; }
</style></head><body>

<!-- Agents lane -->
<div class="region" style="left:${L.x - 14}px; top:${iss.y - 40}px; width:${L.w + 28}px; height:${issH + 54}px"></div>
<div class="rlabel" style="left:${L.x}px; top:${iss.y - 30}px">Agent grant issuers <span style="color:#0f766e">· WAG</span></div>
${issuers.map((b, i) => `<div class="box" style="left:${L.x}px; top:${iss.y + i * (iss.rowH + iss.gap)}px; width:${L.w}px; height:${iss.rowH}px; padding:9px 16px">
  <div class="t">${b.ic}${b.t}</div><div class="d">${b.d}</div></div>`).join("")}
<div class="box" style="left:${L.x}px; top:${agent.y}px; width:${L.w}px; height:${agent.h}px; padding:12px 18px">
  <div class="t">AI agent</div>
  <div class="d">acts as itself; holds no long-lived secret</div>
</div>

<!-- People lane -->
<div class="region" style="left:${L.x - 14}px; top:${idp.y - 40}px; width:${L.w + 28}px; height:${idp.h + 54}px"></div>
<div class="rlabel" style="left:${L.x}px; top:${idp.y - 30}px">Enterprise identity provider <span style="color:#0f766e">· ID-JAG</span></div>
<div class="box" style="left:${L.x}px; top:${idp.y}px; width:${L.w}px; height:${idp.h}px; padding:11px 16px">
  <div class="t">${icon("entra")}Okta, Entra ID or your IdP</div>
  <div class="d">the person signs in once (SSO)</div>
</div>
<div class="box" style="left:${L.x}px; top:${client.y}px; width:${L.w}px; height:${client.h}px; padding:12px 18px">
  <div class="t">Client acting for a person</div>
  <div class="d">authenticates with its own credentials</div>
</div>

<div class="rlabel" style="left:${gw.x}px; top:${gw.y - 28}px">Runs in your network</div>
<div class="box gw" style="left:${gw.x}px; top:${gw.y}px; width:${gw.w}px; height:${gw.h}px; padding:20px 24px">
  <h1>wag-gateway</h1>
  <div class="step">${n(4)}<div><b>Checks the grant, then your policy</b>
    <div class="who"><i>Agents:</i> issuer's signature, audience, expiry;<br>tenant, workspace or agent</div>
    <div class="who" style="margin-top:6px"><i>People:</i> the client's credentials, the IdP's signature;<br>the person linked to a local user, the client</div>
  </div></div>
  <div class="inner"><b>Replay cache</b><br>each grant is used once (memory or Redis)</div>
  <div class="inner"><b>Asks a system for a credential</b> (step 5)<br>authenticating as itself; never forwards the grant</div>
  <div class="inner"><b>Or signs its own token</b> (no step 5)<br>for MCP, APIs, Kubernetes; keys at /jwks.json<br><span style="color:#52606d">a person's token names the person and the client</span></div>
  <div class="inner"><b>Audit log</b><br>every token: which agent, or which person via which client</div>
</div>

<div class="region" style="left:${right.x - 14}px; top:${rightTop - 40}px; width:${right.w + 28}px; height:${rightBottom - rightTop + 54}px; background:#ffffff"></div>
<div class="rlabel" style="left:${right.x + 2}px; top:${rightTop - 30}px">Systems the gateway asks</div>
${regionBoxes.map((r) => `<div class="region" style="left:${right.x}px; top:${r.y}px; width:${right.w}px; height:${r.h}px"></div>
  <div class="rlabel" style="left:${right.x + 16}px; top:${r.y + 10}px">${r.label}</div>
  ${r.items.map((it, j) => `<div class="box" style="left:${right.x + 16}px; top:${r.y + regLabel + regPad + j * (itemH + itemGap)}px; width:${right.w - 32}px; height:${itemH}px; padding:9px 14px">
    <div class="t" style="font-size:16px">${it.ic}${it.t}</div></div>`).join("")}`).join("")}

${resources.map((r, i) => `<div class="box" style="left:${resX0 + i * (resW + resGap)}px; top:${res.y}px; width:${resW}px; height:${res.h}px; padding:13px 18px">
  <div class="t">${r.ic}${r.t}</div><div class="d">${r.d}</div></div>`).join("")}
<div class="rlabel" style="left:${resX0}px; top:${res.y + res.h + 12}px">Resources (credential: token, AWS/Google credentials or SSH certificate)</div>

<svg width="${W}" height="${H}" style="position:absolute; left:0; top:0" xmlns="http://www.w3.org/2000/svg">
  <defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto">
    <path d="M0,0 L10,5 L0,10 z" fill="#3e4c59"/></marker></defs>
  <g stroke="#3e4c59" stroke-width="2.2" fill="none">
    <!-- 1: issuer -> agent; IdP -> client -->
    <line x1="${L.x + 170}" y1="${iss.y + issH + 14}" x2="${L.x + 170}" y2="${agent.y - 3}" marker-end="url(#a)"/>
    <line x1="${L.x + 170}" y1="${idp.y + idp.h + 14}" x2="${L.x + 170}" y2="${client.y - 3}" marker-end="url(#a)"/>
    <!-- 2 and 6 for each caller -->
    ${[agent, client].map((c) => `
    <line x1="${L.x + L.w}" y1="${c.y + 24}" x2="${gw.x - 3}" y2="${c.y + 24}" marker-end="url(#a)"/>
    <line x1="${gw.x}" y1="${c.y + c.h - 18}" x2="${L.x + L.w + 3}" y2="${c.y + c.h - 18}" marker-end="url(#a)"/>`).join("")}
    <!-- 3: keys, from the issuers (over the top) and from the IdP -->
    <line x1="${L.x + L.w + 14}" y1="${iss.y + 120}" x2="${gw.x - 3}" y2="${iss.y + 120}" marker-end="url(#a)"/>
    <line x1="${L.x + L.w + 14}" y1="${idp.y + 36}" x2="${gw.x - 3}" y2="${idp.y + 36}" marker-end="url(#a)"/>
    <!-- 5: gateway -> systems; and back -->
    <line x1="${gw.x + gw.w}" y1="${gw.y + 250}" x2="${right.x - 17}" y2="${gw.y + 250}" marker-end="url(#a)"/>
    <line x1="${right.x - 14}" y1="${gw.y + 330}" x2="${gw.x + gw.w + 3}" y2="${gw.y + 330}" marker-end="url(#a)"/>
    <!-- 7: both callers -> resources, along the left edge -->
    <polyline points="${L.x},${agent.y + agent.h / 2} ${bus},${agent.y + agent.h / 2} ${bus},${res.y - 34} ${resMid(3)},${res.y - 34}"/>
    <line x1="${L.x}" y1="${client.y + client.h / 2}" x2="${bus}" y2="${client.y + client.h / 2}"/>
    ${resources.map((r, i) => `<line x1="${resMid(i)}" y1="${res.y - 35}" x2="${resMid(i)}" y2="${res.y - 3}" marker-end="url(#a)"/>`).join("")}
  </g>
</svg>

<div class="lbl" style="left:${L.x + 184}px; top:${iss.y + issH + 16}px; width:180px">${n(1)}<span>signs a grant<br>for one agent</span></div>
<div class="lbl" style="left:${L.x + 184}px; top:${idp.y + idp.h + 17}px; width:200px">${n(1)}<span>issues an ID-JAG<br>for the person</span></div>
${[["presents the grant", agent], ["presents the ID-JAG", client]].map(([t, c]) => `
<div class="lbl c" style="left:${L.x + L.w}px; width:${gw.x - L.x - L.w}px; top:${c.y}px">${n(2)}<span>${t}</span></div>
<div class="lbl c" style="left:${L.x + L.w}px; width:${gw.x - L.x - L.w}px; top:${c.y + c.h - 14}px">${n(6)}<span>the credential</span></div>`).join("")}
<div class="lbl c" style="left:${L.x + L.w + 14}px; width:${gw.x - L.x - L.w - 14}px; top:${iss.y + 128}px">${n(3)}<span>public keys (JWKS),<br>fetched and cached</span></div>
<div class="lbl c" style="left:${L.x + L.w}px; width:${gw.x - L.x - L.w}px; top:${idp.y + 44}px">${n(3)}<span>public keys</span></div>
<div class="lbl c" style="left:${gw.x + gw.w}px; width:${right.x - gw.x - gw.w - 14}px; top:${gw.y + 186}px">${n(5)}<span>asks for a credential<br>for the agent<br>or person</span></div>
<div class="lbl c" style="left:${gw.x + gw.w}px; width:${right.x - gw.x - gw.w - 14}px; top:${gw.y + 338}px"><span>the credential</span></div>
<div class="lbl" style="left:${bus + 10}px; top:${res.y - 62}px; width:320px">${n(7)}<span>calls a resource with the credential</span></div>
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
