// Renders docs/media/architecture.png (deviceScaleFactor 2): the one diagram
// for the README, the docs home and How it works.
//
// What it shows: wag-gateway, a tall box in the middle, trades a caller's
// signed ID for a short-lived credential from systems you already run. Each
// grant type is one horizontal lane in its own colour, read left to right,
// with the same numbered steps in every lane:
//   1 signed ID          platform / identity provider -> caller
//   2 shows it           caller -> gateway
//   3 asks your system   gateway -> backend, and back
//   4 short-lived cred.  gateway -> caller
//   5 uses it            caller -> resource (arc above / below the lane)
// Teal (top) is a Workload Authorization Grant (WAG); violet is an optional
// backend in the WAG lane (federation into your identity provider); orange
// (bottom) is an Identity Assertion JWT Authorization Grant (ID-JAG).
//
// Text only, no icons. Every position is computed here; the page checks
// itself for text overflowing a box, labels overlapping boxes or lines, lines
// crossing each other, lines ending inside the gateway instead of on its
// border, and loose line ends that touch no box.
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

// Columns
const A = { x0: 40, x1: 272 };     // who vouches
const B = { x0: 382, x1: 582 };    // callers
const G = { x0: 792, x1: 1072 };   // wag-gateway
const D = { x0: 1252, x1: 1492 };  // where credentials come from
const E = { x0: 1562, x1: 1742 };  // where they are used
const W = E.x1 + 40;
const cx = (c) => (c.x0 + c.x1) / 2;
const midY = (r) => (r.y0 + r.y1) / 2;

// Lanes
const L1 = { title: 52, arc: 104, y0: 136, y1: 224 };    // WAG (teal), plus violet backend below
const KC = { y0: 254, y1: 342 };                         // violet backend box, in lane 1
const L3 = { title: 380, y0: 420, y1: 508 };             // ID-JAG (orange)
const GW = { y0: L1.y0, y1: L3.y1 + 14 };
const POL = { x0: cx(G) - 130, x1: cx(G) + 130, y0: GW.y1 + 40, y1: GW.y1 + 96 };
const ARC3 = POL.y1 + 26;
const LEG = ARC3 + 52;
const H = LEG + 104;

const PAIR = 12; // half the gap between the two arrows of a pair
const paths = []; // {c, pts}
const P = (c, pts) => paths.push({ c, pts });

// Lane 1: Workload Authorization Grant (teal)
const m1 = midY(L1), mk1 = midY(KC);
P(C.agent, [[A.x1, m1], [B.x0, m1]]);                                   // 1 platform -> triage-bot
P(C.agent, [[B.x1, m1 - PAIR], [G.x0, m1 - PAIR]]);                     // 2 triage-bot -> gateway
P(C.agent, [[G.x1, m1 - PAIR], [D.x0, m1 - PAIR]]);                     // 3 gateway -> AWS/GCP
P(C.agent, [[D.x0, m1 + PAIR], [G.x1, m1 + PAIR]]);                     //   AWS/GCP -> gateway
P(C.idp, [[G.x1, mk1 - PAIR], [D.x0, mk1 - PAIR]]);                     // 3 (or) gateway -> Keycloak...
P(C.idp, [[D.x0, mk1 + PAIR], [G.x1, mk1 + PAIR]]);                     //   Keycloak... -> gateway
P(C.agent, [[G.x0, m1 + PAIR], [B.x1, m1 + PAIR]]);                     // 4 gateway -> triage-bot
P(C.agent, [[cx(B), L1.y0], [cx(B), L1.arc], [cx(E), L1.arc], [cx(E), L1.y0]]); // 5 uses it
// Lane 3: Identity Assertion JWT Authorization Grant (orange)
const m3 = midY(L3);
P(C.person, [[A.x1, m3], [B.x0, m3]]);
P(C.person, [[B.x1, m3 - PAIR], [G.x0, m3 - PAIR]]);
P(C.person, [[G.x1, m3 - PAIR], [D.x0, m3 - PAIR]]);
P(C.person, [[D.x0, m3 + PAIR], [G.x1, m3 + PAIR]]);
P(C.person, [[G.x0, m3 + PAIR], [B.x1, m3 + PAIR]]);
P(C.person, [[cx(B), L3.y1], [cx(B), ARC3], [cx(E), ARC3], [cx(E), L3.y1]]);
// Policy engine: asked by the gateway (grey, both ways)
const polAsk = cx(G) - 24, polAns = cx(G) + 24;
P(C.grey, [[polAsk, GW.y1], [polAsk, POL.y0]]);
P(C.grey, [[polAns, POL.y0], [polAns, GW.y1]]);

function roundedPath(pts, r = 22) {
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
const lab = (x, y, html, align, color, cls = "") => {
  const pos = align === "l" ? `left:${x}px` : align === "r" ? `right:${W - x}px;text-align:right` : `left:${x}px;transform:translateX(-50%);text-align:center`;
  return `<div class="lbl ${cls}" style="${pos};top:${y}px;color:${color}">${html}</div>`;
};
// A numbered step label.
const step = (n, text, color) => `<span class="n" style="background:${color}">${n}</span>${text}`;
const head = (x, y, t) => `<div class="head" style="left:${x}px;top:${y}px">${t}</div>`;
const laneTitle = (y, color, name, gloss) =>
  `<div class="lane" style="left:${A.x0}px;top:${y}px"><b style="color:${color}">${name}</b><span>${gloss}</span></div>`;

const gapA = (A.x1 + B.x0) / 2, gapB = (B.x1 + G.x0) / 2, gapD = (G.x1 + D.x0) / 2, arcMid = (cx(B) + cx(E)) / 2;
const above = (y) => y - 24, below = (y) => y + 6;

const html = `<!doctype html><html><head><meta charset="utf-8"><style>
  * { box-sizing: border-box; }
  body { margin: 0; width: ${W}px; height: ${H}px; background: ${C.bg}; position: relative; overflow: hidden;
         font-family: Inter, Arial, sans-serif; color: ${C.ink}; -webkit-font-smoothing: antialiased; }
  .box { position: absolute; background: #fff; border: 1.5px solid ${C.border}; border-radius: 12px; padding: 0 16px;
         display: flex; flex-direction: column; justify-content: center; overflow: hidden; }
  .t { font-size: 17px; font-weight: 700; line-height: 22px; }
  .d { font-size: 14px; color: ${C.sub}; line-height: 19px; margin-top: 3px; }
  .head { position: absolute; font-size: 13px; font-weight: 600; color: ${C.head}; white-space: nowrap; letter-spacing: .01em; }
  .lane { position: absolute; font-size: 16px; line-height: 22px; white-space: nowrap; }
  .lane b { font-weight: 700; }
  .lane span { color: ${C.sub}; margin-left: 10px; }
  .gw { position: absolute; background: ${C.gw}; border-radius: 16px; color: #fff; padding: 22px 22px; }
  .gw h1 { margin: 0; font-size: 24px; line-height: 30px; font-weight: 800; letter-spacing: -.01em; }
  .gw .p { font-size: 15px; line-height: 21px; color: ${C.gwSub}; margin: 6px 0 18px; }
  .gw .cell { background: ${C.gwCell}; border: 1px solid #3a3f52; border-radius: 8px; padding: 8px 12px; font-size: 14px;
              line-height: 19px; font-weight: 600; margin-top: 8px; }
  .gw .cell span { font-weight: 400; color: ${C.gwSub}; }
  .lbl { position: absolute; font-size: 14px; line-height: 18px; font-weight: 600; white-space: nowrap; background: ${C.bg}; padding: 0 3px; }
  .lbl .n { display: inline-block; width: 18px; height: 18px; border-radius: 9px; color: #fff; font-size: 11.5px; line-height: 18px;
            text-align: center; font-weight: 700; margin-right: 5px; vertical-align: top; }
  .legend { position: absolute; left: ${A.x0}px; top: ${LEG}px; display: flex; gap: 44px; font-size: 14.5px; line-height: 20px; color: ${C.ink}; }
  .legend div { display: flex; align-items: flex-start; gap: 10px; max-width: 530px; }
  .legend i { flex: none; width: 30px; height: 4px; border-radius: 2px; margin-top: 8px; }
  .legend b { font-weight: 700; }
</style></head><body>

${head(A.x0, 18, "Who vouches")}
${head(B.x0, 18, "Callers (no stored keys)")}
${head(D.x0, 18, "Where credentials come from")}
${head(E.x0, 18, "Where they're used")}

${laneTitle(L1.title, C.agent, "Workload Authorization Grant (WAG)", "the agent acts as itself")}
${laneTitle(L3.title, C.person, "Identity Assertion JWT Authorization Grant (ID-JAG)", "the agent acts for a signed-in person")}

${box(A.x0, L1.y0, A.x1, L1.y1, "Agent platform", "Claude, Defakto or your own")}
${box(B.x0, L1.y0, B.x1, L1.y1, "triage-bot", "an agent on its own")}
${box(D.x0, L1.y0, D.x1, L1.y1, "AWS or Google Cloud", "temporary cloud credentials")}
${box(D.x0, KC.y0, D.x1, KC.y1, "Keycloak, Entra ID<br>or Ory Hydra", "a token your apps already trust")}
${box(E.x0, L1.y0, E.x1, L1.y1, "MCP servers", "APIs, Kubernetes, cloud, your apps", "", "padding:0 14px")}

${box(A.x0, L3.y0, A.x1, L3.y1, "Your identity provider", "Okta, Entra ID or your own · Alice signs in once")}
${box(B.x0, L3.y0, B.x1, L3.y1, "desk-agent", "an app acting for Alice")}
${box(D.x0, L3.y0, D.x1, L3.y1, "HashiCorp Vault<br>or OpenBao", "an SSH certificate for Alice")}
${box(E.x0, L3.y0, E.x1, L3.y1, "SSH servers", "trust the Vault / OpenBao SSH CA", "", "padding:0 14px")}

<div class="gw" id="gw" style="left:${G.x0}px;top:${GW.y0}px;width:${G.x1 - G.x0}px;height:${GW.y1 - GW.y0}px">
  <h1>wag-gateway</h1>
  <div class="p">Trades an agent's signed ID for a short-lived credential from the systems you already run</div>
  <div class="cell">Checks the ID</div>
  <div class="cell">Applies your rules <span>(and your policy engine: OPA, Cedar… via AuthZEN)</span></div>
  <div class="cell">Logs who got what</div>
</div>
${box(POL.x0, POL.y0, POL.x1, POL.y1, "Your policy engine", "can only narrow your rules", "", "padding:0 14px")}

${svg}

${lab(gapA, above(m1), step(1, "signed ID", C.agent), "c", C.agent, "s1")}
${lab(gapB, above(m1 - PAIR), step(2, "shows it", C.agent), "c", C.agent, "s2")}
${lab(gapD, above(m1 - PAIR), step(3, "asks your system", C.agent), "c", C.agent, "s3")}
${lab(gapD, above(mk1 - PAIR), step(3, "or asks your IdP", C.idp), "c", C.idp)}
${lab(gapB, below(m1 + PAIR), step(4, "short-lived credential", C.agent), "c", C.agent, "s4")}
${lab(arcMid, L1.arc - 24, step(5, "uses it", C.agent), "c", C.agent, "s5")}

${lab(gapA, m3 - 44, step(1, "signed ID<br>naming Alice", C.person), "c", C.person, "s1")}
${lab(gapB, above(m3 - PAIR), step(2, "shows it", C.person), "c", C.person, "s2")}
${lab(gapD, above(m3 - PAIR), step(3, "asks your system", C.person), "c", C.person, "s3")}
${lab(gapB, below(m3 + PAIR), step(4, "short-lived credential", C.person), "c", C.person, "s4")}
${lab(arcMid, ARC3 + 6, step(5, "uses it", C.person), "c", C.person, "s5")}

${lab(polAsk - 8, GW.y1 + 11, "allowed?", "r", C.head)}
${lab(polAns + 8, GW.y1 + 11, "yes / no", "l", C.head)}

<div class="legend">
  <div><i style="background:${C.agent}"></i><span><b>Workload Authorization Grant (WAG):</b> the agent acts as itself (MCP: Workload Identity Federation). Its platform vouches for it; it gets cloud credentials, or the gateway's own token for an MCP server or API.</span></div>
  <div><i style="background:${C.idp}"></i><span><b>Federation into your identity provider:</b> for WAG callers, the credential can be a Keycloak, Entra ID or Ory Hydra token.</span></div>
  <div><i style="background:${C.person}"></i><span><b>Identity Assertion JWT Authorization Grant (ID-JAG):</b> the agent acts for a signed-in person (MCP: Enterprise-Managed Authorization). Alice signs in once; desk-agent gets an SSH certificate for her.</span></div>
</div>
</body></html>`;

(async () => {
  const out = path.join(__dirname, "..", "..", "docs", "media", "architecture.png");
  fs.writeFileSync(path.join(__dirname, "architecture.html"), html);
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: W, height: H }, deviceScaleFactor: 2 });
  await page.setContent(html);
  await page.evaluate(() => document.fonts.ready);
  const problems = await page.evaluate(({ W, H }) => {
    const p = [];
    const r = (e) => e.getBoundingClientRect();
    const hit = (a, b) => a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
    for (const e of document.querySelectorAll(".box, .gw")) {
      if (e.scrollWidth > e.clientWidth + 1 || e.scrollHeight > e.clientHeight + 1) p.push("overflow: " + e.textContent.trim().slice(0, 40));
    }
    // Everything inside the canvas.
    for (const e of document.querySelectorAll(".box, .gw, .head, .lane, .lbl, .legend")) {
      const b = r(e);
      if (b.left < 0 || b.top < 0 || b.right > W || b.bottom > H) p.push("off canvas: " + e.textContent.slice(0, 30));
    }
    const solids = [...document.querySelectorAll(".box, .gw, .head, .lane, .legend")];
    const lbls = [...document.querySelectorAll(".lbl")];
    lbls.forEach((a, i) => {
      for (const b of lbls.slice(i + 1)) if (hit(r(a), r(b))) p.push("labels overlap: " + a.textContent + " / " + b.textContent);
      for (const b of solids) if (hit(r(a), r(b))) p.push("label on box: " + a.textContent + " / " + b.textContent.slice(0, 30));
    });
    solids.forEach((a, i) => { for (const b of solids.slice(i + 1)) if (hit(r(a), r(b))) p.push("boxes overlap: " + a.textContent.slice(0, 20) + " / " + b.textContent.slice(0, 20)); });
    // Segments: labels must not sit on them; segments of different paths must not cross.
    const segs = [];
    const flows = [...document.querySelectorAll("path.flow")].map((el) => JSON.parse(el.dataset.pts));
    flows.forEach((pts, k) => { for (let i = 1; i < pts.length; i++) segs.push({ k, a: pts[i - 1], b: pts[i] }); });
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
    // Both ends of every line sit on the outer border of a box (the gateway's
    // inner cells are labels, never endpoints), and no line is long and
    // pointless: every straight run between boxes is at most 210px, except the
    // step-5 arcs, which run around the gateway.
    const boxes = [...document.querySelectorAll(".box, .gw")].map(r);
    const cells = [...document.querySelectorAll(".gw .cell")].map(r);
    const onBorder = ([x, y], b) => {
      const inX = x >= b.left - 1 && x <= b.right + 1, inY = y >= b.top - 1 && y <= b.bottom + 1;
      return (inY && (Math.abs(x - b.left) < 1.5 || Math.abs(x - b.right) < 1.5)) || (inX && (Math.abs(y - b.top) < 1.5 || Math.abs(y - b.bottom) < 1.5));
    };
    flows.forEach((pts) => {
      for (const end of [pts[0], pts[pts.length - 1]]) {
        if (!boxes.some((b) => onBorder(end, b))) p.push("loose line end: " + JSON.stringify(end));
        if (cells.some((c) => end[0] >= c.left - 2 && end[0] <= c.right + 2 && end[1] >= c.top - 2 && end[1] <= c.bottom + 2)) p.push("line ends on an inner box: " + JSON.stringify(end));
      }
      if (pts.length === 2 && Math.hypot(pts[1][0] - pts[0][0], pts[1][1] - pts[0][1]) > 210) p.push("long straight line: " + JSON.stringify(pts));
    });
    // Every lane has steps 1 to 5, once each.
    for (const c of ["rgb(15, 148, 136)", "rgb(232, 113, 10)"]) {
      for (let n = 1; n <= 5; n++) {
        const k = [...document.querySelectorAll(".lbl.s" + n)].filter((e) => getComputedStyle(e).color === c).length;
        if (k !== 1) p.push(`lane ${c}: step ${n} appears ${k} times`);
      }
    }
    return p;
  }, { W, H });
  for (const m of problems) console.log(m);
  await page.screenshot({ path: out });
  await browser.close();
  console.log("wrote docs/media/architecture.png");
})();
