// Renders the two plain-language flow diagrams, a matching pair:
//   docs/media/flow-agent.png   an agent working on its own (WAG)
//   docs/media/flow-person.png  an agent working for a person (ID-JAG)
// 1600x380 each, deviceScaleFactor 2. No protocol words on the images.
//
//   node scripts/diagram/render-flows.cjs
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
const W = 1600, H = 400;

// Four boxes left to right, with a label on each arrow.
const cols = [{ x: 30, w: 280 }, { x: 450, w: 270 }, { x: 860, w: 340 }, { x: 1300, w: 270 }];
const top = 110, h = 210;

function page(f) {
  const arrows = cols.slice(0, -1).map((c, i) => {
    const x1 = c.x + c.w, x2 = cols[i + 1].x, y = top + h / 2;
    return { x1, x2, y, label: f.arrows[i] };
  });
  return `<!doctype html><html><head><meta charset="utf-8"><style>
  * { box-sizing: border-box; }
  body { margin: 0; width: ${W}px; height: ${H}px; background: #fff; font-family: "DejaVu Sans", Helvetica, Arial, sans-serif; color: #1f2933; position: relative; }
  .title { position: absolute; left: 30px; top: 26px; font-size: 26px; font-weight: 800; }
  .title span { color: #0f766e; }
  .sub { position: absolute; left: 30px; top: 64px; font-size: 16px; color: #52606d; }
  .box { position: absolute; border: 2px solid #9aa5b1; border-radius: 12px; background: #fff; padding: 18px 20px; }
  .gw { border: 3px solid #0f766e; background: #f0fdfa; }
  .t { font-size: 21px; font-weight: 700; }
  .gw .t { color: #0f766e; font-size: 24px; }
  .d { font-size: 15.5px; color: #52606d; margin-top: 8px; line-height: 1.4; }
  .d b { color: #1f2933; }
  .ic svg { width: 22px; height: 22px; vertical-align: middle; }
  .ic { display: inline-block; margin-right: 6px; line-height: 0; }
  .badge { display: inline-block; margin-right: 6px; font-weight: 800; font-size: 12px; border: 2px solid #232F3E; color: #232F3E; border-radius: 4px; padding: 1px 4px; line-height: 1.1; vertical-align: middle; }
  .row { margin-top: 10px; font-size: 16px; font-weight: 700; display: flex; align-items: center; }
  .lbl { position: absolute; font-size: 15px; color: #323f4b; text-align: center; line-height: 1.3; }
  .log { display: inline-block; margin-top: 10px; font-family: "DejaVu Sans Mono", monospace; font-size: 14px; background: #fff; border: 1.5px solid #5eead4; border-radius: 6px; padding: 4px 8px; color: #0f766e; }
</style></head><body>
<div class="title">${f.title}</div>
<div class="sub">${f.sub}</div>
${f.boxes.map((b, i) => `<div class="box${i === 2 ? " gw" : ""}" style="left:${cols[i].x}px; top:${top}px; width:${cols[i].w}px; height:${h}px">${b}</div>`).join("")}
<svg width="${W}" height="${H}" style="position:absolute; left:0; top:0" xmlns="http://www.w3.org/2000/svg">
  <defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto">
    <path d="M0,0 L10,5 L0,10 z" fill="#3e4c59"/></marker></defs>
  <g stroke="#3e4c59" stroke-width="2.6" fill="none">
    ${arrows.map((a) => `<line x1="${a.x1}" y1="${a.y}" x2="${a.x2 - 4}" y2="${a.y}" marker-end="url(#a)"/>`).join("")}
  </g>
</svg>
${arrows.map((a) => `<div class="lbl" style="left:${a.x1}px; width:${a.x2 - a.x1}px; top:${a.y - 78}px; display:flex; align-items:flex-end; justify-content:center; height:70px">${a.label}</div>`).join("")}
<div class="lbl" style="left:${cols[3].x - 40}px; width:${cols[3].w + 40}px; top:${top + h + 14}px; color:#52606d">used with your servers;<br>expires in minutes</div>
</body></html>`;
}

const flows = {
  "flow-agent": {
    title: `An agent working <span>on its own</span>`,
    sub: "No person involved: the agent acts as itself, for example a scheduled job or a team's assistant.",
    arrows: ["gives the agent<br>a signed ID", "shows the ID", "hands it a<br>credential"],
    boxes: [
      `<div class="t">Agent platform</div><div class="d">Claude Managed Agents, Claude Tag or your own platform. The ID names this one agent and lasts minutes.</div>`,
      `<div class="t">AI agent</div><div class="d">working on its own.<br>No stored keys or passwords.</div>`,
      `<div class="t">wag-gateway</div><div class="d">checks the ID is genuine and not reused, and that your rules allow <b>this agent</b> what it asks for</div><div class="log">log: agent triage-bot</div>`,
      `<div class="t">For example</div><div class="row">${badge("AWS")}AWS credentials</div><div class="row">${icon("modelcontextprotocol", "#000000")}MCP server token</div>`,
    ],
  },
  "flow-person": {
    title: `An agent working <span>for a person</span>`,
    sub: "Alice signs in once; the app or agent then acts for her, and only with what Alice herself may use.",
    arrows: ["gives the app a<br>signed note<br>naming Alice", "shows the note<br>and proves<br>which app it is", "hands it a<br>credential"],
    boxes: [
      `<div class="t">Company sign-in</div><div class="d">Okta, Entra or your own identity provider. Alice signs in once.</div>`,
      `<div class="t">App or agent</div><div class="d">working for Alice.<br>No stored keys or passwords for her.</div>`,
      `<div class="t">wag-gateway</div><div class="d">checks the note and the app, that Alice is on your list, and that your rules allow <b>Alice with this app</b></div><div class="log">log: alice via desk-agent</div>`,
      `<div class="t">For example</div><div class="row">${icon("vault", "#000000")}SSH certificate</div><div class="d" style="margin-top:4px">for Alice's own login only, never root</div>`,
    ],
  },
};

(async () => {
  const out = path.join(dir, "..", "..", "docs", "media");
  const browser = await chromium.launch();
  for (const [name, f] of Object.entries(flows)) {
    const html = page(f);
    fs.writeFileSync(path.join(dir, name + ".html"), html);
    const p = await browser.newPage({ viewport: { width: W, height: H }, deviceScaleFactor: 2 });
    await p.setContent(html);
    await p.screenshot({ path: path.join(out, name + ".png") });
    console.log("wrote docs/media/" + name + ".png");
  }
  await browser.close();
})();
