// Renders docs/media/architecture.png (1450x680, deviceScaleFactor 2): the
// one diagram for the README, the docs home and How it works. Two lanes,
// plain words first and protocol second, the same six step numbers in
// both. No protocol jargon on the image; the docs text has the details.
//
//   node scripts/diagram/render.cjs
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

const W = 1620, H = 680;
const laneH = 260, laneY = [20, 400];               // two lanes; the resources strip sits between them
const strip = { x: 20, y: 296, w: 580, h: 88 };
const iss = { x: 40, w: 192, dy: 52, h: [140, 162] };  // who issues the ID (per lane)
const agent = { x: 344, w: 196, h: 130, dy: [86, 56] };  // who presents it (lane A lower, lane B higher)
const gw = { x: 640, y: 30, w: 380, h: 630 };
const sys = { x: 1350, w: 250 };
const pdp = { x: 1100, y: 214, w: 200, h: 120 };     // your own policy engine (optional)

const lanes = [
  { label: `An agent working <b>on its own</b> <span class="proto">(WAG)</span>`,
    iss: `<div class="t">Agent platform</div><div class="d">Claude Managed Agents, Claude Tag, Defakto or your own</div>`,
    agent: `<div class="t">AI agent</div><div class="d"><b>triage-bot</b>, working on its own. No stored keys.</div>`,
    a1: "signed ID" },
  { label: `An agent working <b>for a person</b> <span class="proto">(ID-JAG)</span>`,
    iss: `<div class="t">Company sign-in</div><div class="d">Okta, Entra ID or your own identity provider. Alice signs in once.</div>`,
    agent: `<div class="t">App or agent</div><div class="d"><b>desk-agent</b>, acting for Alice. Holds none of her passwords or keys.</div>`,
    a1: "signed note<br>naming Alice" },
];

const groups = [
  { label: "Secrets and SSH CA", items: [["HashiCorp Vault", icon("vault", "#000000")], ["OpenBao", icon("openbao", "#5C6BC0")]] },
  { label: "Identity providers", items: [["Keycloak", icon("keycloak", "#4D4D4D")], ["Ory Hydra", icon("ory", "#5528FF")], ["Microsoft Entra ID", icon("entra")]] },
  { label: "Clouds", items: [["AWS IAM", badge("AWS")], ["Google Cloud", icon("googlecloud", "#4285F4")]] },
];
const itemH = 42, itemGap = 8, gPad = 10, gLabel = 26, gGap = 14;
let gy = 112;
const gboxes = groups.map((g) => {
  const h = gLabel + gPad + g.items.length * itemH + (g.items.length - 1) * itemGap + gPad;
  const b = { ...g, y: gy, h };
  gy += h + gGap;
  return b;
});

const resources = [
  ["MCP servers", icon("modelcontextprotocol", "#000000")],
  ["Kubernetes", icon("kubernetes", "#326CE5")],
  ["SSH servers", ""],
  ["Cloud APIs", ""],
];
const resW = (strip.w - 24 - 3 * 8) / 4;
const a6x = [agent.x + 100, agent.x + 170];   // where each lane's "uses it" arrow leaves its agent

const html = `<!doctype html><html><head><meta charset="utf-8"><style>
  * { box-sizing: border-box; }
  body { margin: 0; width: ${W}px; height: ${H}px; background: #fff; font-family: "DejaVu Sans", Helvetica, Arial, sans-serif; color: #1f2933; position: relative; }
  .lane { position: absolute; left: 20px; width: 580px; border-radius: 14px; background: #f8fafc; border: 1.5px dashed #bcccdc; }
  .lanelabel { position: absolute; left: 40px; font-size: 18px; color: #1f2933; }
  .lanelabel .proto { color: #52606d; font-weight: 400; font-size: 15px; }
  .box { position: absolute; border: 2px solid #9aa5b1; border-radius: 10px; background: #fff; padding: 12px 14px; }
  .t { font-size: 17px; font-weight: 700; display: flex; align-items: center; white-space: nowrap; }
  .d { font-size: 14.5px; color: #52606d; margin-top: 6px; line-height: 1.35; }
  .d b { color: #1f2933; }
  .gw { border: 3px solid #0f766e; background: #f0fdfa; padding: 18px 22px; }
  .gw h1 { margin: 0 0 14px; font-size: 30px; color: #0f766e; }
  .sec { background: #fff; border: 1.5px solid #5eead4; border-radius: 8px; padding: 12px 14px; margin-bottom: 14px; font-size: 16px; line-height: 1.45; }
  .sec .h { font-weight: 700; color: #0f766e; font-size: 17px; display: flex; gap: 8px; align-items: center; margin-bottom: 4px; }
  .log { font-family: "DejaVu Sans Mono", monospace; font-size: 14.5px; color: #0f766e; }
  .group { position: absolute; border: 1.5px dashed #bcccdc; border-radius: 12px; background: #f8fafc; }
  .glabel { position: absolute; font-size: 12px; letter-spacing: .08em; text-transform: uppercase; color: #52606d; font-weight: 700; }
  .item { position: absolute; border: 2px solid #9aa5b1; border-radius: 8px; background: #fff; padding: 8px 12px; font-size: 15.5px; font-weight: 700; display: flex; align-items: center; }
  .ic svg { width: 20px; height: 20px; vertical-align: middle; }
  .ic { display: inline-block; margin-right: 8px; line-height: 0; }
  .badge { display: inline-block; margin-right: 8px; font-weight: 800; font-size: 11px; border: 2px solid #232F3E; color: #232F3E; border-radius: 4px; padding: 1px 3px; line-height: 1.1; }
  .num { display: inline-flex; align-items: center; justify-content: center; min-width: 22px; height: 22px; border-radius: 11px; background: #0f766e; color: #fff; font-size: 12.5px; font-weight: 700; flex: none; }
  .lbl { position: absolute; font-size: 14px; color: #323f4b; line-height: 1.3; display: flex; gap: 6px; align-items: center; justify-content: center; text-align: center; }
  .side { position: absolute; font-size: 13px; color: #52606d; font-style: italic; }
</style></head><body>

${lanes.map((l, i) => {
  const y = laneY[i];
  return `<div class="lane" style="top:${y}px; height:${laneH}px"></div>
<div class="lanelabel" style="top:${y + 14}px">${l.label}</div>
<div class="box" style="left:${iss.x}px; top:${y + iss.dy}px; width:${iss.w}px; height:${iss.h[i]}px">${l.iss}</div>
<div class="box" style="left:${agent.x}px; top:${y + agent.dy[i]}px; width:${agent.w}px; height:${agent.h}px">${l.agent}</div>`;
}).join("")}

<div class="group" style="left:${strip.x}px; top:${strip.y}px; width:${strip.w}px; height:${strip.h}px; background:#fff"></div>
<div class="glabel" style="left:${strip.x + 12}px; top:${strip.y + 8}px">Your servers and APIs</div>
${resources.map(([t, ic], j) => `<div class="item" style="left:${strip.x + 12 + j * (resW + 8)}px; top:${strip.y + 30}px; width:${resW}px; height:44px; font-size:13.5px; padding:6px 8px">${ic}<span>${t}</span></div>`).join("")}

<div class="box gw" style="left:${gw.x}px; top:${gw.y}px; width:${gw.w}px; height:${gw.h}px">
  <h1>wag-gateway</h1>
  <div class="sec"><div class="h">${n(3)}Checks</div>the ID is genuine, not expired, not reused; for a person, also the app</div>
  <div class="sec"><div class="h">Your rules</div>which agent, or which person with which app, may get what; optionally also your own policy engine</div>
  <div class="sec"><div class="h">${n(4)}Credential</div>a short-lived one from Vault, Entra, AWS and others, or its own signed token</div>
  <div class="sec" style="margin-bottom:0"><div class="h">Audit</div><span class="log">agent triage-bot</span><br><span class="log">Alice via desk-agent</span></div>
</div>

<div class="box" style="left:${pdp.x}px; top:${pdp.y}px; width:${pdp.w}px; height:${pdp.h}px; border-style:dashed">
  <div class="t" style="font-size:16px">Your policy engine</div>
  <div class="d" style="font-size:13.5px">optional; can only narrow your rules. OPA, Cedar, Cerbos… via AuthZEN</div>
</div>
<div class="group" style="left:${sys.x - 14}px; top:${gboxes[0].y - 42}px; width:${sys.w + 28}px; height:${gboxes[gboxes.length - 1].y + gboxes[gboxes.length - 1].h - gboxes[0].y + 56}px; background:#fff"></div>
<div class="glabel" style="left:${sys.x}px; top:${gboxes[0].y - 30}px">Systems the gateway asks</div>
${gboxes.map((g) => `<div class="group" style="left:${sys.x}px; top:${g.y}px; width:${sys.w}px; height:${g.h}px"></div>
<div class="glabel" style="left:${sys.x + 12}px; top:${g.y + 9}px">${g.label}</div>
${g.items.map(([t, ic], j) => `<div class="item" style="left:${sys.x + 12}px; top:${g.y + gLabel + gPad + j * (itemH + itemGap)}px; width:${sys.w - 24}px; height:${itemH}px">${ic}${t}</div>`).join("")}`).join("")}

<svg width="${W}" height="${H}" style="position:absolute; left:0; top:0" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#3e4c59"/></marker>
    <marker id="g" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#9aa5b1"/></marker>
  </defs>
  <g stroke="#3e4c59" stroke-width="2.4" fill="none">
    ${laneY.map((y, i) => {
      const ay = y + agent.dy[i];
      return `
    <line x1="${iss.x + iss.w}" y1="${ay + 50}" x2="${agent.x - 4}" y2="${ay + 50}" marker-end="url(#a)"/>
    <line x1="${agent.x + agent.w}" y1="${ay + 34}" x2="${gw.x - 4}" y2="${ay + 34}" marker-end="url(#a)"/>
    <line x1="${gw.x}" y1="${ay + 100}" x2="${agent.x + agent.w + 4}" y2="${ay + 100}" marker-end="url(#a)"/>
    ${i === 0
      ? `<line x1="${a6x[0]}" y1="${ay + agent.h}" x2="${a6x[0]}" y2="${strip.y - 4}" marker-end="url(#a)"/>`
      : `<line x1="${a6x[1]}" y1="${ay}" x2="${a6x[1]}" y2="${strip.y + strip.h + 4}" marker-end="url(#a)"/>`}`;
    }).join("")}
    <line x1="${gw.x + gw.w}" y1="${pdp.y + 34}" x2="${pdp.x - 4}" y2="${pdp.y + 34}" marker-end="url(#a)"/>
    <line x1="${pdp.x}" y1="${pdp.y + 86}" x2="${gw.x + gw.w + 4}" y2="${pdp.y + 86}" marker-end="url(#a)"/>
    <line x1="${gw.x + gw.w}" y1="400" x2="${sys.x - 18}" y2="400" marker-end="url(#a)"/>
    <line x1="${sys.x - 14}" y1="470" x2="${gw.x + gw.w + 4}" y2="470" marker-end="url(#a)"/>
  </g>
  <g stroke="#9aa5b1" stroke-width="1.8" fill="none" stroke-dasharray="6 5">
    <line x1="${gw.x}" y1="${laneY[0] + 70}" x2="${iss.x + iss.w + 4}" y2="${laneY[0] + 70}" marker-end="url(#g)"/>
    <line x1="${gw.x}" y1="${laneY[1] + 200}" x2="${iss.x + iss.w + 4}" y2="${laneY[1] + 200}" marker-end="url(#g)"/>
  </g>
</svg>

${lanes.map((l, i) => {
  const ay = laneY[i] + agent.dy[i];
  return `<div class="lbl" style="left:${iss.x + iss.w}px; width:${agent.x - iss.x - iss.w}px; top:${ay + 50 - (i ? 60 : 44)}px; flex-direction:column; gap:2px; font-size:13px">${n(1)}<span>${l.a1}</span></div>
<div class="lbl" style="left:${agent.x + agent.w}px; width:${gw.x - agent.x - agent.w}px; top:${ay + 8}px">${n(2)}<span>shows it</span></div>
<div class="lbl" style="left:${agent.x + agent.w}px; width:${gw.x - agent.x - agent.w}px; top:${ay + 106}px">${n(5)}<span>credential</span></div>`;
}).join("")}
<div class="side" style="left:${agent.x - 70}px; top:${laneY[0] + 48}px">the gateway fetches the issuer's public keys</div>
<div class="side" style="left:${agent.x - 70}px; top:${laneY[1] + 206}px">the gateway fetches the issuer's public keys</div>
<div class="lbl" style="left:${a6x[0] + 8}px; top:${laneY[0] + agent.dy[0] + agent.h + 8}px">${n(6)}<span>uses it</span></div>
<div class="lbl" style="left:${a6x[1] - 96}px; top:${strip.y + strip.h + 14}px">${n(6)}<span>uses it</span></div>
<div class="lbl" style="left:${gw.x + gw.w}px; width:${pdp.x - gw.x - gw.w}px; top:${pdp.y + 6}px; font-size:13px">allowed?</div>
<div class="lbl" style="left:${gw.x + gw.w}px; width:${pdp.x - gw.x - gw.w}px; top:${pdp.y + 92}px; font-size:13px">yes / no</div>
<div class="lbl" style="left:${gw.x + gw.w}px; width:${sys.x - 14 - gw.x - gw.w}px; top:372px">${n(4)}<span>asks for a credential</span></div>
<div class="lbl" style="left:${gw.x + gw.w}px; width:${sys.x - 14 - gw.x - gw.w}px; top:478px; font-size:13px">SSH certificate, cloud<br>credentials or a token</div>
</body></html>`;

(async () => {
  const out = path.join(dir, "..", "..", "docs", "media");
  fs.writeFileSync(path.join(dir, "architecture.html"), html);
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: W, height: H }, deviceScaleFactor: 2 });
  await page.setContent(html);
  await page.screenshot({ path: path.join(out, "architecture.png") });
  await browser.close();
  console.log("wrote docs/media/architecture.png");
})();
