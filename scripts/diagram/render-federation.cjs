// Renders docs/media/federation.png (1600x1040, deviceScaleFactor 2), in the
// style of render.cjs. Run from the repository root:
//
//   node scripts/diagram/render-federation.cjs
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
const text = (t, color) => `<span class="txt" style="color:${color}">${t}</span>`;

const W = 1600, H = 1040;
const left = { x: 30, y: 110, w: 340, h: 760 };
const gw = { x: 560, y: 110, w: 420, h: 760 };
const right = { x: 1200, w: 370, h: 96 };
const rows = [110, 220, 330, 440, 550, 660, 770];

const systems = [
  { t: "MCP servers and APIs", ic: icon("modelcontextprotocol", "#000000"), d: "the gateway's own access token", a: "JWKS" },
  { t: "Vault / OpenBao", ic: icon("vault", "#000000") + icon("openbao", "#5C6BC0"), d: "a scoped token or SSH certificate", a: "JWT auth" },
  { t: "Keycloak / Ory Hydra", ic: icon("keycloak", "#4D4D4D") + icon("ory", "#5528FF"), d: "a token for the linked user", a: "JWT grant" },
  { t: "Microsoft Entra ID", ic: icon("entra"), d: "an Entra token (app or Agent ID)", a: "federated credential" },
  { t: "AWS IAM", ic: text("AWS", "#232F3E"), d: "temporary credentials from STS", a: "OIDC provider" },
  { t: "Google Cloud", ic: icon("googlecloud", "#4285F4"), d: "a federated or service account token", a: "workload identity" },
  { t: "Kubernetes", ic: icon("kubernetes", "#326CE5"), d: "RBAC on the agent's user and groups", a: "structured authn" },
];

const html = `<!doctype html><html><head><meta charset="utf-8"><style>
  * { box-sizing: border-box; }
  body { margin: 0; width: ${W}px; height: ${H}px; background: #ffffff; font-family: "DejaVu Sans", Helvetica, Arial, sans-serif; color: #1f2933; position: relative; }
  .box { position: absolute; border: 2px solid #9aa5b1; border-radius: 10px; background: #ffffff; }
  .head { font-size: 14px; letter-spacing: .08em; text-transform: uppercase; color: #52606d; font-weight: 700; position: absolute; }
  .ic svg { width: 24px; height: 24px; vertical-align: middle; }
  .ic { display: inline-block; margin-right: 8px; line-height: 0; }
  .txt { display: inline-block; margin-right: 8px; font-weight: 800; font-size: 15px; border: 2px solid currentColor; border-radius: 4px; padding: 1px 4px; line-height: 1.1; }
  .item { display: flex; align-items: center; font-size: 19px; font-weight: 700; margin: 0 0 6px; white-space: nowrap; }
  .sub { font-size: 15px; color: #52606d; margin: 0 0 24px 32px; line-height: 1.4; }
  .note { font-size: 15px; color: #323f4b; line-height: 1.4; border-top: 1px solid #d9e2ec; padding-top: 16px; }
  .gw { border: 3px solid #0f766e; background: #f0fdfa; }
  .gw h1 { margin: 0 0 22px; font-size: 32px; color: #0f766e; }
  .gw h4 { margin: 0 0 6px; font-size: 14px; letter-spacing: .08em; text-transform: uppercase; color: #0f766e; }
  .gw ul { margin: 0 0 22px; padding-left: 22px; font-size: 16px; line-height: 1.45; }
  .gw li { margin-bottom: 6px; }
  .gw code { font-family: "DejaVu Sans Mono", monospace; font-size: 14px; background: #ccfbf1; padding: 0 3px; border-radius: 3px; }
  .sys h3 { margin: 0 0 6px; font-size: 18px; display: flex; align-items: center; white-space: nowrap; }
  .sys p { margin: 0 0 0 32px; font-size: 14px; color: #52606d; }
  .lbl { position: absolute; font-size: 14px; color: #323f4b; text-align: center; line-height: 1.3; }
</style></head><body>
<div class="head" style="left:${left.x}px; top:${left.y - 34}px">AI agents and their grant issuers</div>
<div class="box" style="left:${left.x}px; top:${left.y}px; width:${left.w}px; height:${left.h}px; padding:26px 24px">
  <div class="item">${icon("claude", "#D97757")}Claude Managed Agents</div>
  <div class="sub">one issuer per organization</div>
  <div class="item">${icon("claude", "#D97757")}Claude Tag (in Slack)</div>
  <div class="sub">shared issuer; tenant pinned,<br>opt-in profile</div>
  <div class="item">${text("IdP", "#52606d")}Agentic IdPs</div>
  <div class="sub">agentic identity providers such<br>as Defakto; attestation is the<br>issuer's choice</div>
  <div class="item">${icon("docker", "#2496ED")}Your own agent platform</div>
  <div class="sub">any WAG issuer you register</div>
  <div class="note">The issuer signs a grant for one agent; the agent presents it. Each issuer is registered once, and a grant must match exactly one registration and verify under that issuer's own keys.</div>
</div>

<div class="head" style="left:${gw.x}px; top:${gw.y - 34}px">The hub</div>
<div class="box gw" style="left:${gw.x}px; top:${gw.y}px; width:${gw.w}px; height:${gw.h}px; padding:30px 30px">
  <h1>wag-gateway</h1>
  <h4>Accepts</h4>
  <ul><li>grants from registered issuers, tenant pinned, used once</li><li>your policy per agent: which system, role, scope</li></ul>
  <h4>Is an OIDC issuer</h4>
  <ul><li><code>/.well-known/openid-configuration</code></li><li><code>/jwks.json</code> (ES256)</li></ul>
  <h4>Signs, per agent and request</h4>
  <ul><li><code>sub</code> = registration : agent</li><li><code>aud</code> = one per downstream system</li><li>workspace, agent ID, policy as claims</li><li>minutes, never refreshed</li></ul>
  <h4>Not in scope</h4>
  <ul><li>acting on behalf of a user; chaining</li></ul>
</div>

<div class="head" style="left:${right.x}px; top:${rows[0] - 34}px">Trust the gateway once (outbound)</div>
${systems.map((b, i) => `<div class="box sys" style="left:${right.x}px; top:${rows[i]}px; width:${right.w}px; height:${right.h}px; padding:18px 20px">
  <h3>${b.ic}${b.t}</h3><p>${b.d}</p></div>`).join("")}

<svg width="${W}" height="${H}" style="position:absolute; left:0; top:0" xmlns="http://www.w3.org/2000/svg">
  <defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse">
    <path d="M0,0 L10,5 L0,10 z" fill="#3e4c59"/></marker></defs>
  <g stroke="#3e4c59" stroke-width="2.2" fill="none">
    <line x1="${left.x + left.w}" y1="330" x2="${gw.x - 3}" y2="330" marker-end="url(#a)"/>
    <line x1="${gw.x}" y1="640" x2="${left.x + left.w + 3}" y2="640" marker-end="url(#a)"/>
    ${rows.map((y) => `<line x1="${gw.x + gw.w + 3}" y1="${y + right.h / 2}" x2="${right.x - 3}" y2="${y + right.h / 2}" marker-end="url(#a)"/>`).join("")}
  </g>
</svg>
<div class="lbl" style="left:${left.x + left.w}px; width:${gw.x - left.x - left.w}px; top:282px">the agent's grant<br>(WAG)</div>
<div class="lbl" style="left:${left.x + left.w}px; width:${gw.x - left.x - left.w}px; top:652px">a credential for<br>the agent</div>
${systems.map((b, i) => `<div class="lbl" style="left:${gw.x + gw.w}px; width:${right.x - gw.x - gw.w}px; top:${rows[i] + right.h / 2 - 22}px">${b.a}</div>`).join("")}
<div class="lbl" style="left:${left.x}px; width:${W - 60}px; top:${H - 120}px; font-size:15px">Every downstream trust rule conditions on audience and subject or claims, never on the issuer alone.<br>Per-agent identity reaches each system: an AWS role session, a Kubernetes user, a Google principal, a Keycloak user.</div>
</body></html>`;

(async () => {
  const out = path.join(dir, "..", "..", "docs", "media");
  fs.mkdirSync(out, { recursive: true });
  fs.writeFileSync(path.join(dir, "federation.html"), html);
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: W, height: H }, deviceScaleFactor: 2 });
  await page.setContent(html);
  await page.screenshot({ path: path.join(out, "federation.png") });
  await browser.close();
  console.log("wrote docs/media/federation.png");
})();
