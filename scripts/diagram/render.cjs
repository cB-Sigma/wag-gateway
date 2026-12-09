// Renders docs/media/architecture.png (1600x1100, deviceScaleFactor 2) from
// the HTML below with Playwright. Run from the repository root:
//
//   node scripts/diagram/render.cjs
//
// Brand colours come from Simple Icons; the Entra mark is Microsoft's own.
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

const W = 1600, H = 1100;

// Column and row geometry (pixels). Gaps between columns hold the arrow
// labels, so no label ever sits on a box or another arrow.
const agents = { x: 30, y: 110, w: 340, h: 600 };
const gw = { x: 590, y: 110, w: 380, h: 710 };
const be = { x: 1190, w: 380, h: 150 };
const rows = [110, 297, 484, 671]; // backend box tops (last ends at 821)
const res = { x: 1190, y: 905, w: 380, h: 150 };
const lane = 980; // y of the agent -> resources arrow

const backends = [
  { t: "Own JWT (default)", ic: icon("jsonwebtokens", "#000000"), d: "RFC 9068 access token signed by the<br>gateway; audience = the resource", a: ["signs with", "its own key"] },
  { t: "Vault / OpenBao", ic: icon("vault", "#000000") + icon("openbao", "#5C6BC0"), d: "scoped Vault token, or a short-lived<br>SSH certificate for the agent's key", a: ["login JWT,", "AppRole or K8s"] },
  { t: "Microsoft Entra ID", ic: icon("entra"), d: "Entra access token for the gateway's<br>app, or per agent (Agent ID)", a: ["federated", "credential"] },
  { t: "Keycloak / Ory Hydra", ic: icon("keycloak", "#4D4D4D") + icon("ory", "#5528FF"), d: "the server's own access token,<br>the gateway acting as its client", a: ["re-signed", "assertion"] },
];

const html = `<!doctype html><html><head><meta charset="utf-8"><style>
  * { box-sizing: border-box; }
  body { margin: 0; width: ${W}px; height: ${H}px; background: #ffffff; font-family: "DejaVu Sans", Helvetica, Arial, sans-serif; color: #1f2933; position: relative; }
  .box { position: absolute; border: 2px solid #9aa5b1; border-radius: 10px; background: #ffffff; }
  .head { font-size: 14px; letter-spacing: .08em; text-transform: uppercase; color: #52606d; font-weight: 700; position: absolute; }
  .ic svg { width: 24px; height: 24px; vertical-align: middle; }
  .ic { display: inline-block; margin-right: 8px; line-height: 0; }
  .item { display: flex; align-items: center; font-size: 19px; font-weight: 700; margin: 0 0 6px; white-space: nowrap; }
  .sub { font-size: 15px; color: #52606d; margin: 0 0 26px 32px; line-height: 1.4; }
  .note { font-size: 15px; color: #323f4b; line-height: 1.4; border-top: 1px solid #d9e2ec; padding-top: 16px; }
  .gw { border: 3px solid #0f766e; background: #f0fdfa; }
  .gw h1 { margin: 0 0 26px; font-size: 32px; color: #0f766e; }
  .gw ol { margin: 0; padding-left: 24px; font-size: 19px; line-height: 1.4; }
  .gw li { margin-bottom: 26px; font-weight: 700; }
  .gw li span { display: block; font-weight: 400; font-size: 15px; color: #52606d; margin-top: 4px; }
  .be h3 { margin: 0 0 10px; font-size: 19px; display: flex; align-items: center; white-space: nowrap; }
  .be p { margin: 0; font-size: 15px; color: #52606d; line-height: 1.4; }
  .res .row { display: flex; align-items: center; font-size: 16px; margin-bottom: 12px; white-space: nowrap; }
  .lbl { position: absolute; font-size: 14px; color: #323f4b; text-align: center; line-height: 1.3; }
</style></head><body>
<div class="head" style="left:${agents.x}px; top:${agents.y - 34}px">AI agents</div>
<div class="box" style="left:${agents.x}px; top:${agents.y}px; width:${agents.w}px; height:${agents.h}px; padding:26px 24px">
  <div class="item">${icon("claude", "#D97757")}Claude Managed Agents</div>
  <div class="sub">one issuer per organization</div>
  <div class="item">${icon("claude", "#D97757")}Claude Tag (in Slack)</div>
  <div class="sub">shared issuer; your organization<br>pinned by the tenant claim</div>
  <div class="item">${icon("docker", "#2496ED")}Your own agent platform</div>
  <div class="sub">any issuer of draft-carleton-<br>workload-authz-grant grants</div>
  <div class="note">The platform signs a grant (WAG) for one agent, valid for seconds to minutes. The agent presents it; it holds no secret of yours.</div>
</div>

<div class="head" style="left:${gw.x}px; top:${gw.y - 34}px">Runs in your network</div>
<div class="box gw" style="left:${gw.x}px; top:${gw.y}px; width:${gw.w}px; height:${gw.h}px; padding:30px 30px">
  <h1>wag-gateway</h1>
  <ol>
    <li>Checks the grant<span>typ, signature with the issuer's own keys, audience, expiry, single use (jti)</span></li>
    <li>Applies your policy<span>by tenant, workspace or agent; which resource and scopes</span></li>
    <li>Gets a token from a backend<span>authenticating as itself; the grant is never forwarded</span></li>
    <li>Returns it to the agent<span>audience-restricted, short-lived, no refresh token</span></li>
  </ol>
</div>

<div class="head" style="left:${be.x}px; top:${rows[0] - 34}px">Identity you already run</div>
${backends.map((b, i) => `<div class="box be" style="left:${be.x}px; top:${rows[i]}px; width:${be.w}px; height:${be.h}px; padding:22px 22px">
  <h3>${b.ic}${b.t}</h3><p>${b.d}</p></div>`).join("")}

<div class="head" style="left:${res.x}px; top:${res.y - 34}px">What the agent calls next</div>
<div class="box res" style="left:${res.x}px; top:${res.y}px; width:${res.w}px; height:${res.h}px; padding:22px 22px">
  <div class="row">${icon("modelcontextprotocol", "#000000")}MCP servers and APIs</div>
  <div class="row">${icon("gnubash", "#4EAA25")}servers over SSH (certificate)</div>
  <div class="row">${icon("vault", "#000000")}APIs behind Vault, Entra or Keycloak</div>
</div>

<svg width="${W}" height="${H}" style="position:absolute; left:0; top:0" xmlns="http://www.w3.org/2000/svg">
  <defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse">
    <path d="M0,0 L10,5 L0,10 z" fill="#3e4c59"/></marker></defs>
  <g stroke="#3e4c59" stroke-width="2.2" fill="none">
    <line x1="${agents.x + agents.w}" y1="300" x2="${gw.x - 3}" y2="300" marker-end="url(#a)"/>
    <line x1="${gw.x}" y1="580" x2="${agents.x + agents.w + 3}" y2="580" marker-end="url(#a)"/>
    ${rows.map((y) => `<line x1="${gw.x + gw.w + 3}" y1="${y + be.h / 2}" x2="${be.x - 3}" y2="${y + be.h / 2}" marker-start="url(#a)" marker-end="url(#a)"/>`).join("")}
    <polyline points="${agents.x + 60},${agents.y + agents.h} ${agents.x + 60},${lane} ${res.x - 3},${lane}" marker-end="url(#a)"/>
  </g>
</svg>
<div class="lbl" style="left:${agents.x + agents.w}px; width:${gw.x - agents.x - agents.w}px; top:252px">grant (WAG)<br>jwt-bearer + resource</div>
<div class="lbl" style="left:${agents.x + agents.w}px; width:${gw.x - agents.x - agents.w}px; top:592px">access token<br>or SSH certificate</div>
${backends.map((b, i) => `<div class="lbl" style="left:${gw.x + gw.w}px; width:${be.x - gw.x - gw.w}px; top:${rows[i] + be.h / 2 - 44}px">${b.a.join("<br>")}</div>`).join("")}
<div class="lbl" style="left:${agents.x + 80}px; width:${res.x - agents.x - 100}px; top:${lane - 26}px">the agent calls with the access token, or logs in over SSH with the certificate</div>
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
