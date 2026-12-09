// Renders docs/media/architecture.png (deviceScaleFactor 2): the one diagram
// for the README, the docs home and How it works.
//
// What it shows: wag-gateway in the middle trades a caller's signed ID for a
// short-lived credential from systems you already run. Left: who vouches
// (agent platforms, your identity provider) and the callers. Right: where
// credentials come from and where they are used. Each flow is one coloured
// line: platform -> caller -> gateway -> backend -> gateway -> caller -> server.
//
// Text only, no icons. Every position is computed here; the page checks
// itself for text overflowing a box, labels overlapping boxes or lines, and
// lines crossing each other.
//
//   node scripts/diagram/render.cjs
const fs = require("fs");
const path = require("path");
const { chromium } = require("playwright");

const C = {
  bg: "#ffffff", ink: "#111827", sub: "#4b5563", border: "#d1d5db", head: "#6b7280",
  gw: "#14161f", gwSub: "#c7cad6", gwCell: "#262a38",
  agent: "#0f9488", person: "#e8710a", idp: "#7c3aed", grey: "#9ca3af",
};

const W = 1520, H = 940;
// Columns
const A = { x0: 40, x1: 270 };     // who vouches
const B = { x0: 350, x1: 550 };    // callers
const G = { x0: 600, x1: 880 };    // wag-gateway
const D = { x0: 990, x1: 1260 };   // where credentials come from
const E = { x0: 1310, x1: 1480 };  // where they are used
// Rows
const TOPROW = { y0: 72, y1: 160 };
const BOTROW = { y0: 700, y1: 788 };
const GW = { y0: 236, y1: 576 };
const midY = (r) => (r.y0 + r.y1) / 2;

// Backends: three boxes spread over the gateway's height.
const bH = 84, bGap = (GW.y1 - GW.y0 - 3 * bH) / 2;
const backends = [
  { id: "aws", t: "AWS or Google Cloud", d: "temporary cloud credentials", c: C.agent },
  { id: "kc", t: "Keycloak, Entra ID<br>or Ory Hydra", d: "tokens your apps already trust", c: C.idp },
  { id: "vault", t: "HashiCorp Vault<br>or OpenBao", d: "an SSH certificate for Alice", c: C.person },
].map((b, i) => ({ ...b, y0: GW.y0 + i * (bH + bGap), y1: GW.y0 + i * (bH + bGap) + bH }));

// Lane x positions for the caller <-> gateway elbows.
const GOX = 500, BACKX = 400;
const tIn = GW.y0 + 40, tOut = GW.y0 + 96;       // agent: in to gateway, credential back
const pOut = GW.y1 - 96, pIn = GW.y1 - 40;       // person: credential back, in to gateway

const paths = []; // {d, c, pts}
// pts: polyline points; drawn with rounded corners.
const P = (c, pts, opts = {}) => paths.push({ c, pts, ...opts });

// Flow 1: agent on its own (teal)
P(C.agent, [[A.x1, midY(TOPROW)], [B.x0, midY(TOPROW)]]);                         // platform -> triage-bot
P(C.agent, [[GOX, TOPROW.y1], [GOX, tIn], [G.x0, tIn]]);                          // triage-bot -> gateway
P(C.agent, [[G.x1, backends[0].y0 + 32], [D.x0, backends[0].y0 + 32]]);           // gateway -> AWS/GCP
P(C.agent, [[D.x0, backends[0].y0 + 56], [G.x1, backends[0].y0 + 56]]);           // AWS/GCP -> gateway
P(C.agent, [[G.x0, tOut], [BACKX, tOut], [BACKX, TOPROW.y1]]);                    // gateway -> triage-bot
P(C.agent, [[B.x1, midY(TOPROW)], [E.x0, midY(TOPROW)]]);                         // triage-bot -> server
// Flow 2: agent for a person (orange)
P(C.person, [[A.x1, midY(BOTROW)], [B.x0, midY(BOTROW)]]);
P(C.person, [[GOX, BOTROW.y0], [GOX, pIn], [G.x0, pIn]]);
P(C.person, [[G.x1, backends[2].y0 + 28], [D.x0, backends[2].y0 + 28]]);
P(C.person, [[D.x0, backends[2].y0 + 52], [G.x1, backends[2].y0 + 52]]);
P(C.person, [[G.x0, pOut], [BACKX, pOut], [BACKX, BOTROW.y0]]);
P(C.person, [[B.x1, midY(BOTROW)], [E.x0, midY(BOTROW)]]);
// Flow 3: a token from the identity provider you already run (violet)
P(C.idp, [[G.x1, backends[1].y0 + 30], [D.x0, backends[1].y0 + 30]]);
P(C.idp, [[D.x0, backends[1].y0 + 54], [G.x1, backends[1].y0 + 54]]);
// Policy engine: asked by the gateway (grey, both ways)
const POL = { x0: 610, x1: 870, y0: GW.y1 + 44, y1: GW.y1 + 108 };
P(C.grey, [[720, GW.y1], [720, POL.y0]]);
P(C.grey, [[760, POL.y0], [760, GW.y1]]);

function roundedPath(pts, r = 14) {
  let d = `M${pts[0][0]},${pts[0][1]}`;
  for (let i = 1; i < pts.length; i++) {
    const [x, y] = pts[i];
    if (i < pts.length - 1) {
      const [px, py] = pts[i - 1], [nx, ny] = pts[i + 1];
      const s = (a, b) => Math.sign(b - a);
      const ax = x - s(px, x) * r, ay = y - s(py, y) * r;
      const bx = x + s(x, nx) * r, by = y + s(y, ny) * r;
      d += ` L${ax},${ay} Q${x},${y} ${bx},${by}`;
    } else d += ` L${x},${y}`;
  }
  return d;
}

const colors = [C.agent, C.person, C.idp, C.grey];
const mk = (c) => "m" + c.slice(1);
const svg = `<svg width="${W}" height="${H}" style="position:absolute;left:0;top:0" xmlns="http://www.w3.org/2000/svg">
  <defs>${colors.map((c) => `<marker id="${mk(c)}" viewBox="0 0 10 10" refX="9" refY="5" markerUnits="userSpaceOnUse" markerWidth="11" markerHeight="11" orient="auto"><path d="M0,0.5 L10,5 L0,9.5 z" fill="${c}"/></marker>`).join("")}</defs>
  ${paths.map((p) => `<path class="flow" data-pts='${JSON.stringify(p.pts)}' d="${roundedPath(p.pts)}" stroke="${p.c}" stroke-width="${p.c === C.grey ? 1.75 : 3}" fill="none" stroke-linecap="round" stroke-linejoin="round" marker-end="url(#${mk(p.c)})"/>`).join("\n  ")}
</svg>`;

const box = (x0, y0, x1, y1, t, d, cls = "", style = "") =>
  `<div class="box ${cls}" style="left:${x0}px;top:${y0}px;width:${x1 - x0}px;height:${y1 - y0}px;${style}"><div class="t">${t}</div>${d ? `<div class="d">${d}</div>` : ""}</div>`;
// A label anchored at (x, y): "l" starts at x, "r" ends at x, "c" centred on x.
const lab = (x, y, html, align, color) => {
  const pos = align === "l" ? `left:${x}px` : align === "r" ? `right:${W - x}px;text-align:right` : `left:${x}px;transform:translateX(-50%);text-align:center`;
  return `<div class="lbl" style="${pos};top:${y}px;color:${color}">${html}</div>`;
};
const head = (x, y, t) => `<div class="head" style="left:${x}px;top:${y}px">${t}</div>`;

const html = `<!doctype html><html><head><meta charset="utf-8"><style>
  * { box-sizing: border-box; }
  body { margin: 0; width: ${W}px; height: ${H}px; background: ${C.bg}; position: relative; overflow: hidden;
         font-family: Inter, Arial, sans-serif; color: ${C.ink}; -webkit-font-smoothing: antialiased; }
  .box { position: absolute; background: #fff; border: 1.5px solid ${C.border}; border-radius: 12px; padding: 0 16px;
         display: flex; flex-direction: column; justify-content: center; overflow: hidden; }
  .t { font-size: 17px; font-weight: 700; line-height: 22px; }
  .d { font-size: 14px; color: ${C.sub}; line-height: 19px; margin-top: 3px; }
  .head { position: absolute; font-size: 13px; font-weight: 600; color: ${C.head}; white-space: nowrap; letter-spacing: .01em; }
  .gw { position: absolute; background: ${C.gw}; border-radius: 16px; color: #fff; padding: 20px 20px; }
  .gw h1 { margin: 0; font-size: 24px; line-height: 30px; font-weight: 800; letter-spacing: -.01em; }
  .gw .p { font-size: 15px; line-height: 21px; color: ${C.gwSub}; margin: 6px 0 16px; }
  .gw .cell { background: ${C.gwCell}; border: 1px solid #3a3f52; border-radius: 8px; padding: 8px 12px; font-size: 14px;
              line-height: 19px; font-weight: 600; margin-top: 8px; }
  .gw .cell span { font-weight: 400; color: ${C.gwSub}; }
  .lbl { position: absolute; font-size: 14px; line-height: 18px; font-weight: 600; white-space: nowrap; background: ${C.bg}; padding: 0 3px; }
  .legend { position: absolute; left: ${A.x0}px; top: 836px; display: flex; gap: 40px; font-size: 14.5px; line-height: 20px; color: ${C.ink}; }
  .legend div { display: flex; align-items: flex-start; gap: 10px; max-width: 450px; }
  .legend i { flex: none; width: 30px; height: 4px; border-radius: 2px; margin-top: 8px; }
  .legend b { font-weight: 700; }
</style></head><body>

${head(A.x0, 40, "Who vouches")}
${head(B.x0, 40, "Callers (no stored keys)")}
${head(D.x0, GW.y0 - 30, "Where credentials come from")}
${head(E.x0, 40, "Where they're used")}

${box(A.x0, TOPROW.y0, A.x1, TOPROW.y1, "Agent platform", "Claude, Defakto or your own")}
${box(A.x0, BOTROW.y0, A.x1, BOTROW.y1, "Your identity provider", "Okta, Entra ID or your own · Alice signs in once")}
${box(B.x0, TOPROW.y0, B.x1, TOPROW.y1, "triage-bot", "an agent on its own")}
${box(B.x0, BOTROW.y0, B.x1, BOTROW.y1, "desk-agent", "an app acting for Alice")}

<div class="gw" id="gw" style="left:${G.x0}px;top:${GW.y0}px;width:${G.x1 - G.x0}px;height:${GW.y1 - GW.y0}px">
  <h1>wag-gateway</h1>
  <div class="p">Trades an agent's signed ID for a short-lived credential from the systems you already run</div>
  <div class="cell">Checks the ID</div>
  <div class="cell">Applies your rules <span>(and your policy engine: OPA, Cedar… via AuthZEN)</span></div>
  <div class="cell">Logs who got what</div>
</div>
${box(POL.x0, POL.y0, POL.x1, POL.y1, "Your policy engine", "can only narrow your rules", "", "padding:0 14px")}

${backends.map((b) => box(D.x0, b.y0, D.x1, b.y1, b.t, b.d)).join("\n")}

${box(E.x0, TOPROW.y0, E.x1, TOPROW.y1, "MCP servers", "APIs, Kubernetes", "", "padding:0 14px")}
${box(E.x0, BOTROW.y0, E.x1, BOTROW.y1, "SSH servers", "trust the Vault / OpenBao SSH CA", "", "padding:0 14px")}

${svg}

${lab((A.x1 + B.x0) / 2, midY(TOPROW) - 28, "signed ID", "c", C.agent)}
${lab((A.x1 + B.x0) / 2, midY(BOTROW) - 28, "signed ID", "c", C.person)}
${lab(GOX + 8, 176, "signed ID", "l", C.agent)}
${lab(GOX + 8, 666, "signed ID", "l", C.person)}
${lab(BACKX - 8, 176, "short-lived<br>credential", "r", C.agent)}
${lab(BACKX - 8, 648, "short-lived<br>credential", "r", C.person)}
${lab(768, GW.y1 + 12, "asks: allowed?", "l", C.head)}
${lab(1130 - 10, midY(TOPROW) - 28, "uses it", "c", C.agent)}
${lab(1130 - 10, midY(BOTROW) - 28, "uses it", "c", C.person)}

<div class="legend">
  <div><i style="background:${C.agent}"></i><span><b>Agent on its own.</b> Its platform vouches for it; it gets cloud credentials, or the gateway's own token for an MCP server or API.</span></div>
  <div><i style="background:${C.person}"></i><span><b>Agent for a person.</b> Alice signs in once at your identity provider; desk-agent gets an SSH certificate for her.</span></div>
  <div><i style="background:${C.idp}"></i><span><b>Or plug into the identity you already run.</b> For an agent on its own, the credential can be a Keycloak, Entra ID or Hydra token.</span></div>
</div>
</body></html>`;

(async () => {
  const out = path.join(__dirname, "..", "..", "docs", "media", "architecture.png");
  fs.writeFileSync(path.join(__dirname, "architecture.html"), html);
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: W, height: H }, deviceScaleFactor: 2 });
  await page.setContent(html);
  await page.evaluate(() => document.fonts.ready);
  const problems = await page.evaluate(() => {
    const p = [];
    const r = (e) => e.getBoundingClientRect();
    const hit = (a, b) => a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
    for (const e of document.querySelectorAll(".box, .gw")) {
      if (e.scrollWidth > e.clientWidth + 1 || e.scrollHeight > e.clientHeight + 1) p.push("overflow: " + e.textContent.trim().slice(0, 40));
    }
    const solids = [...document.querySelectorAll(".box, .gw, .head, .legend")];
    const lbls = [...document.querySelectorAll(".lbl")];
    lbls.forEach((a, i) => {
      for (const b of lbls.slice(i + 1)) if (hit(r(a), r(b))) p.push("labels overlap: " + a.textContent + " / " + b.textContent);
      for (const b of solids) if (hit(r(a), r(b))) p.push("label on box: " + a.textContent + " / " + b.textContent.slice(0, 30));
    });
    // Segments: labels must not sit on them; segments of different paths must not cross.
    const segs = [];
    document.querySelectorAll("path.flow").forEach((el, k) => {
      const pts = JSON.parse(el.dataset.pts);
      for (let i = 1; i < pts.length; i++) segs.push({ k, a: pts[i - 1], b: pts[i] });
    });
    const box = (s) => ({ left: Math.min(s.a[0], s.b[0]) - 3, right: Math.max(s.a[0], s.b[0]) + 3, top: Math.min(s.a[1], s.b[1]) - 3, bottom: Math.max(s.a[1], s.b[1]) + 3 });
    for (const s of segs) for (const a of lbls) if (hit(r(a), box(s))) p.push("label on line: " + a.textContent);
    for (const s of segs) for (const b of solids) {
      const bb = r(b), sb = box(s);
      const inner = { left: bb.left + 4, right: bb.right - 4, top: bb.top + 4, bottom: bb.bottom - 4 };
      if (hit(inner, sb)) p.push("line through box: " + b.textContent.slice(0, 30));
    }
    segs.forEach((s, i) => segs.slice(i + 1).forEach((t) => {
      if (s.k !== t.k && hit({ ...box(s), left: box(s).left + 2, right: box(s).right - 2, top: box(s).top + 2, bottom: box(s).bottom - 2 },
                             { ...box(t), left: box(t).left + 2, right: box(t).right - 2, top: box(t).top + 2, bottom: box(t).bottom - 2 })) p.push(`lines cross: ${JSON.stringify(s.a)} / ${JSON.stringify(t.a)}`);
    }));
    return p;
  });
  for (const m of problems) console.log(m);
  await page.screenshot({ path: out });
  await browser.close();
  console.log("wrote docs/media/architecture.png");
})();
