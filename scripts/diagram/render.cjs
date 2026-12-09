// Renders the architecture diagram twice from one description (deviceScaleFactor 2):
//   docs/media/architecture.png           README and docs, landscape (about 16:10)
//   docs/media/architecture-linkedin.png  social post, 4:5 portrait, larger text
//
// What it shows: wag-gateway trades a caller's signed ID for a short-lived
// credential from systems you already run. Each grant is one lane in its own
// colour, with the same numbered steps:
//   1 signed ID          platform / identity provider -> caller
//   2 shows it           caller -> gateway
//   3 asks your system   gateway -> credential source, and back (grey: shared by both grants)
//   4 short-lived cred.  gateway -> caller
//   5 uses it            caller -> where it is used
// Teal is a Workload Authorization Grant (WAG); orange is an Identity Assertion
// JWT Authorization Grant (ID-JAG). Each credential source carries a tag per
// grant it supports today: edit SOURCES below when a backend gains support.
//
// Text only, no icons. Every position is computed here; each page checks
// itself for text overflowing a box, labels overlapping boxes or lines, lines
// crossing each other, lines ending inside the gateway instead of on its
// border, loose line ends, long straight lines and missing steps.
//
//   node scripts/diagram/render.cjs

// Which grants each credential source supports (docs/guides/id-jag.md, "Backends").
const SOURCES = [
  { id: "vault", t: "HashiCorp Vault or OpenBao", d: "a token or an SSH certificate", grants: ["WAG", "ID-JAG"] },
  { id: "cloud", t: "AWS or Google Cloud", d: "temporary cloud credentials", grants: ["WAG"] },
  { id: "kc", t: "Keycloak or Ory Hydra", d: "a token your apps already trust", grants: ["WAG"] },
  { id: "entra", t: "Microsoft Entra ID", d: "an Entra ID token", grants: ["WAG"] },
  { id: "own", t: "or the gateway signs its own token", d: "", grants: ["WAG", "ID-JAG"], own: true },
];

const fs = require("fs");
const path = require("path");
const { chromium } = require("playwright");

const C = {
  bg: "#ffffff", ink: "#111827", sub: "#4b5563", border: "#d1d5db", head: "#6b7280",
  gw: "#14161f", gwSub: "#c7cad6", gwCell: "#262a38",
  agent: "#0f9488", person: "#e8710a", src: "#6b7280", grey: "#a3a9b5",
};
const GRANT_COLOR = { WAG: C.agent, "ID-JAG": C.person };

const T = {
  wagName: "Workload Authorization Grant (WAG)", wagGloss: "the agent acts as itself",
  jagName: 'Identity Assertion JWT Authorization Grant <span style="white-space:nowrap;display:inline;color:inherit">(ID-JAG)</span>', jagGloss: "the agent acts for a signed-in person",
  purpose: "Trades an agent's signed ID for a short-lived credential from the systems you already run",
  wagUse: ["MCP servers, APIs, Kubernetes, SSH, your apps", "and your cloud"],
  jagUse: ["SSH servers, your apps", "SSH servers trust the Vault / OpenBao CA; apps check the token"],
};

function roundedPath(pts, r) {
  let d = `M${pts[0][0]},${pts[0][1]}`;
  for (let i = 1; i < pts.length; i++) {
    const [x, y] = pts[i];
    if (i < pts.length - 1) {
      const [px, py] = pts[i - 1], [nx, ny] = pts[i + 1];
      const s = (a, b) => Math.sign(b - a);
      d += ` L${x - s(px, x) * r},${y - s(py, y) * r} Q${x},${y} ${x + s(x, nx) * r},${y + s(y, ny) * r}`;
    } else d += ` L${x},${y}`;
  }
  return d;
}

// Shared page parts for a canvas W x H with font scale F (CSS px).
function kit(W, H, F) {
  const paths = [];
  const P = (c, pts, arc = false) => paths.push({ c, pts, arc });
  const tags = (g) => `<div class="tags">${g.map((x) => `<span class="tag" style="background:${GRANT_COLOR[x]}">${x}</span>`).join("")}</div>`;
  const box = (x0, y0, x1, y1, t, d, extra = "", cls = "") =>
    `<div class="box ${cls}" style="left:${x0}px;top:${y0}px;width:${x1 - x0}px;height:${y1 - y0}px"><div class="t">${t}</div>${d ? `<div class="d">${d}</div>` : ""}${extra}</div>`;
  const source = (s, x0, y0, x1, y1) => box(x0, y0, x1, y1, s.t, s.d, tags(s.grants), s.own ? "own" : "");
  const lab = (x, y, html, align, color, cls = "") => {
    const pos = align === "l" ? `left:${x}px` : align === "r" ? `right:${W - x}px;text-align:right` : `left:${x}px;transform:translateX(-50%);text-align:center`;
    return `<div class="lbl ${cls}" style="${pos};top:${y}px;color:${color}">${html}</div>`;
  };
  const step = (n, text, color) => `<span class="n" style="background:${color}">${n}</span>${text}`;
  const head = (x, y, t) => `<div class="head" style="left:${x}px;top:${y}px">${t}</div>`;
  const lane = (x, y, color, name, gloss, width) =>
    `<div class="lane" style="left:${x}px;top:${y}px;${width ? `width:${width}px;white-space:normal` : ""}"><b style="color:${color}">${name}</b><span>${gloss}</span></div>`;
  const gateway = (x0, y0, x1, y1) => `<div class="gw" id="gw" style="left:${x0}px;top:${y0}px;width:${x1 - x0}px;height:${y1 - y0}px">
  <h1>wag-gateway</h1>
  <div class="p">${T.purpose}</div>
  <div class="cell">Checks the ID</div>
  <div class="cell">Applies your rules <span>(and your policy engine: OPA, Cedar… via AuthZEN)</span></div>
  <div class="cell">Logs who got what</div>
</div>`;
  const css = `
  * { box-sizing: border-box; }
  body { margin: 0; width: ${W}px; height: ${H}px; background: ${C.bg}; position: relative; overflow: hidden;
         font-family: Inter, Arial, sans-serif; color: ${C.ink}; -webkit-font-smoothing: antialiased; }
  .box { position: absolute; background: #fff; border: 1.5px solid ${C.border}; border-radius: 12px; padding: 0 ${F.pad}px;
         display: flex; flex-direction: column; justify-content: center; overflow: hidden; }
  .box.own { border-style: dashed; }
  .t { font-size: ${F.t}px; font-weight: 700; line-height: ${F.t + 5}px; }
  .d { font-size: ${F.d}px; color: ${C.sub}; line-height: ${F.d + 5}px; margin-top: 2px; }
  .tags { display: flex; gap: 5px; margin-top: 5px; }
  .tag { color: #fff; font-size: ${F.tag}px; line-height: ${F.tag + 6}px; font-weight: 700; padding: 0 ${Math.round(F.tag / 2)}px; border-radius: 5px; }
  .head { position: absolute; font-size: ${F.head}px; font-weight: 600; color: ${C.head}; white-space: nowrap; letter-spacing: .01em; }
  .lane { position: absolute; font-size: ${F.lane}px; line-height: ${F.lane + 6}px; white-space: nowrap; }
  .lane b { font-weight: 700; display: block; }
  .lane span { color: ${C.sub}; display: block; }
  .gw { position: absolute; background: ${C.gw}; border-radius: 16px; color: #fff; padding: ${F.gwPad}px; }
  .gw h1 { margin: 0; font-size: ${F.h1}px; line-height: ${F.h1 + 6}px; font-weight: 800; letter-spacing: -.01em; white-space: nowrap; }
  .gw .p { font-size: ${F.p}px; line-height: ${F.p + 6}px; color: ${C.gwSub}; margin: 6px 0 ${F.gwPad - 4}px; }
  .gw .cell { background: ${C.gwCell}; border: 1px solid #3a3f52; border-radius: 8px; padding: 8px 12px; font-size: ${F.cell}px;
              line-height: ${F.cell + 5}px; font-weight: 600; margin-top: 8px; }
  .gw .cell span { font-weight: 400; color: ${C.gwSub}; }
  .lbl { position: absolute; font-size: ${F.lbl}px; line-height: ${F.lbl + 4}px; font-weight: 600; white-space: nowrap; background: ${C.bg}; padding: 0 3px; }
  .lbl .n { display: inline-block; width: ${F.lbl + 4}px; height: ${F.lbl + 4}px; border-radius: 50%; color: #fff; font-size: ${F.lbl - 2.5}px;
            line-height: ${F.lbl + 4}px; text-align: center; font-weight: 700; margin-right: 5px; vertical-align: top; }
  .legend { position: absolute; display: flex; font-size: ${F.leg}px; line-height: ${F.leg + 6}px; color: ${C.ink}; }
  .legend div { display: flex; align-items: flex-start; gap: 10px; }
  .legend i { flex: none; width: 30px; height: 4px; border-radius: 2px; margin-top: ${(F.leg + 6) / 2 - 2}px; }
  .legend b { font-weight: 700; }
  .foot { position: absolute; font-size: ${F.foot}px; color: ${C.head}; white-space: nowrap; }`;
  const legend = (x, y, w, dir, gap) => `<div class="legend" style="left:${x}px;top:${y}px;width:${w}px;flex-direction:${dir};gap:${gap}px">
  <div><i style="background:${C.agent}"></i><span><b>WAG</b> (MCP: Workload Identity Federation): an agent acting as itself</span></div>
  <div><i style="background:${C.person}"></i><span><b>ID-JAG</b> (MCP: Enterprise-Managed Authorization): an app acting for a signed-in person</span></div>
  <div><i style="background:${C.src}"></i><span><b>Grey:</b> the gateway asks your system; tags show which grant each supports</span></div>
</div>`;
  const svg = () => {
    const colors = [C.agent, C.person, C.src, C.grey];
    const mk = (c) => "m" + c.slice(1);
    return `<svg width="${W}" height="${H}" style="position:absolute;left:0;top:0" xmlns="http://www.w3.org/2000/svg">
  <defs>${colors.map((c) => `<marker id="${mk(c)}" viewBox="0 0 10 10" refX="9" refY="5" markerUnits="userSpaceOnUse" markerWidth="${F.arrow}" markerHeight="${F.arrow}" orient="auto"><path d="M0,0.5 L10,5 L0,9.5 z" fill="${c}"/></marker>`).join("")}</defs>
  ${paths.map((p) => `<path class="flow" data-arc="${p.arc ? 1 : 0}" data-pts='${JSON.stringify(p.pts)}' d="${roundedPath(p.pts, 16)}" stroke="${p.c}" stroke-width="${p.c === C.grey ? 1.75 : F.stroke}" fill="none" stroke-linecap="round" stroke-linejoin="round" marker-end="url(#${mk(p.c)})"/>`).join("\n  ")}
</svg>`;
  };
  const page = (body) => `<!doctype html><html><head><meta charset="utf-8"><style>${css}</style></head><body>\n${body}\n${svg()}\n</body></html>`;
  return { P, box, source, lab, step, head, lane, gateway, legend, page, W, H };
}

// Landscape: lanes run left to right, the gateway is a tall box in the middle,
// the credential sources are one column on the right.
function landscape() {
  const W = 1280;
  const A = { x0: 28, x1: 232 }, B = { x0: 326, x1: 506 }, G = { x0: 628, x1: 888 }, D = { x0: 990, x1: 1252 };
  const L1 = { title: 36, y0: 150, y1: 246 }, L3 = { title: 404, y0: 462, y1: 572 };
  const GW = { y0: L1.y0, y1: L3.y1 + 14 };
  // The policy engine sits between the lanes, left of the gateway; where each
  // credential is used sits at the right end of its lane, so step 5 ends the story.
  const POL = { x0: B.x0, x1: B.x1, y0: 286, y1: 382 };
  const USE1 = { x0: D.x0, x1: D.x1, y0: 30, y1: 118 }, USE3 = { x0: D.x0, x1: D.x1, y0: GW.y1 + 30, y1: GW.y1 + 112 };
  const H = 800, LEG = H - 86;
  const k = kit(W, H, { pad: 16, t: 17, d: 14, tag: 11.5, head: 13, lane: 16, gwPad: 22, h1: 28, p: 18, cell: 16.5, lbl: 14, leg: 14.5, foot: 13, arrow: 11, stroke: 3 });
  const { P, box, source, lab, step, head, lane } = k;
  const mid = (r) => (r.y0 + r.y1) / 2, PAIR = 12, useX = 460;
  const m1 = mid(L1), m3 = mid(L3);
  // Source column: spread over the gateway's height.
  const hs = { vault: 90, cloud: 74, kc: 74, entra: 74, own: 74 };
  const total = SOURCES.reduce((a, s) => a + hs[s.id], 0), gap = (GW.y1 - GW.y0 - total) / (SOURCES.length - 1);
  let y = GW.y0;
  const src = SOURCES.map((s) => { const r = { ...s, y0: y, y1: y + hs[s.id] }; y += hs[s.id] + gap; return r; });

  P(C.agent, [[A.x1, m1], [B.x0, m1]]);
  P(C.agent, [[B.x1, m1 - PAIR], [G.x0, m1 - PAIR]]);
  P(C.agent, [[G.x0, m1 + PAIR], [B.x1, m1 + PAIR]]);
  P(C.agent, [[useX, L1.y0], [useX, mid(USE1)], [D.x0, mid(USE1)]], true);
  P(C.person, [[A.x1, m3], [B.x0, m3]]);
  P(C.person, [[B.x1, m3 - PAIR], [G.x0, m3 - PAIR]]);
  P(C.person, [[G.x0, m3 + PAIR], [B.x1, m3 + PAIR]]);
  P(C.person, [[useX, L3.y1], [useX, mid(USE3)], [D.x0, mid(USE3)]], true);
  for (const s of src) if (!s.own) {
    P(C.src, [[G.x1, mid(s) - PAIR], [D.x0, mid(s) - PAIR]]);
    P(C.src, [[D.x0, mid(s) + PAIR], [G.x1, mid(s) + PAIR]]);
  }
  P(C.grey, [[G.x0, mid(POL) - PAIR], [POL.x1, mid(POL) - PAIR]]);
  P(C.grey, [[POL.x1, mid(POL) + PAIR], [G.x0, mid(POL) + PAIR]]);

  const gA = (A.x1 + B.x0) / 2, gB = (B.x1 + G.x0) / 2, gD = (G.x1 + D.x0) / 2;
  const body = `
${head(A.x0, 12, "Who vouches")}
${head(B.x0, 12, "Callers (no stored keys)")}
${head(D.x0, 12, "Where it's used")}
${head(D.x0, USE1.y1 + 10, "Where credentials come from")}
${lane(A.x0, L1.title, C.agent, T.wagName, T.wagGloss)}
${lane(A.x0, L3.title, C.person, T.jagName, T.jagGloss)}
${box(USE1.x0, USE1.y0, USE1.x1, USE1.y1, T.wagUse[0], T.wagUse[1])}
${box(A.x0, L1.y0, A.x1, L1.y1, "Agent platform", "Claude, Defakto or your own")}
${box(B.x0, L1.y0, B.x1, L1.y1, "Your agent", "acts as itself")}
${box(A.x0, L3.y0, A.x1, L3.y1, "Your identity provider", "Okta, Entra ID or your own · the person signs in once")}
${box(B.x0, L3.y0, B.x1, L3.y1, "Your agent or app", "acts for a signed-in person")}
${box(USE3.x0, USE3.y0, USE3.x1, USE3.y1, T.jagUse[0], T.jagUse[1])}
${k.gateway(G.x0, GW.y0, G.x1, GW.y1)}
${box(POL.x0, POL.y0, POL.x1, POL.y1, "Your policy engine", "can only narrow your rules")}
${src.map((s) => source(s, D.x0, s.y0, D.x1, s.y1)).join("\n")}
${lab(gA, m1 - 24, step(1, "signed ID", C.agent), "c", C.agent, "s1")}
${lab(gB, m1 - PAIR - 42, step(2, "presents<br>the ID", C.agent), "c", C.agent, "s2")}
${lab(gB, m1 + PAIR + 6, step(4, "short-lived<br>credential", C.agent), "c", C.agent, "s4")}
${lab((useX + D.x0) / 2, mid(USE1) - 24, step(5, "uses it", C.agent), "c", C.agent, "s5")}
${lab(gA, m3 - 68, step(1, "signed ID<br>naming<br>the person", C.person), "c", C.person, "s1")}
${lab(gB, m3 - PAIR - 78, step(2, "presents<br>the ID and<br>proves which<br>app it is", C.person), "c", C.person, "s2")}
${lab(gB, m3 + PAIR + 6, step(4, "short-lived<br>credential", C.person), "c", C.person, "s4")}
${lab((useX + D.x0) / 2, mid(USE3) + 6, step(5, "uses it", C.person), "c", C.person, "s5")}
${lab(gD, mid(src[0]) - PAIR - 42, step(3, "asks your<br>system", C.src), "c", C.src, "s3")}
${lab(gB, mid(POL) - PAIR - 24, "allowed?", "c", C.head)}
${lab(gB, mid(POL) + PAIR + 6, "yes / no", "c", C.head)}
${k.legend(A.x0, LEG, W - 2 * A.x0, "row", 36)}`;
  return { name: "architecture.png", W, H, html: k.page(body), maxStraight: 210 };
}

// Portrait (4:5) for a social post, read like the landscape one: callers on
// the left (WAG at the top, ID-JAG at the bottom, the policy engine between
// them), the gateway in the middle, the credential sources on the right (step
// 3), and where each credential is used above (WAG) and below (ID-JAG) the
// sources, so both lanes end on the right.
function portrait() {
  const W = 1080, H = 1350;
  const k = kit(W, H, { pad: 14, t: 21, d: 18, tag: 15, head: 16, lane: 20, gwPad: 22, h1: 29, p: 21, cell: 19, lbl: 18, leg: 18, foot: 16, arrow: 14, stroke: 3.5 });
  const { P, box, source, lab, step, lane, head } = k;
  const C0 = { x0: 40, x1: 250 }, G = { x0: 390, x1: 640 }, D = { x0: 740, x1: 1040 };
  const PLAT = { y0: 96, y1: 196 }, AG = { y0: 270, y1: 370 };
  const AOA = { y0: 730, y1: 830 }, IDP = { y0: 914, y1: 1054 };
  const GW = { y0: AG.y0, y1: AOA.y1 };
  const mid = (r) => (r.y0 + r.y1) / 2, PAIR = 14, step1X = 80, arcX = 228, landX = (D.x0 + D.x1) / 2;
  const USE1 = { x0: 560, x1: D.x1, y0: 24, y1: 120 }, USE3 = { x0: 560, x1: D.x1, y0: IDP.y0, y1: IDP.y0 + 104 };
  const ARC1 = 236, ARC3 = 860;
  const POL = { x0: C0.x0, x1: C0.x1, y0: mid(GW) - 66, y1: mid(GW) + 66 };
  const hs = { vault: 116, cloud: 94, kc: 94, entra: 94, own: 94 };
  const total = SOURCES.reduce((a, s) => a + hs[s.id], 0), gap = (GW.y1 - GW.y0 - total) / (SOURCES.length - 1);
  let y = GW.y0;
  const src = SOURCES.map((s) => { const r = { ...s, y0: y, y1: y + hs[s.id] }; y += hs[s.id] + gap; return r; });

  const m1 = mid(AG), m3 = mid(AOA);
  P(C.agent, [[step1X, PLAT.y1], [step1X, AG.y0]]);
  P(C.agent, [[C0.x1, m1 - PAIR], [G.x0, m1 - PAIR]]);
  P(C.agent, [[G.x0, m1 + PAIR], [C0.x1, m1 + PAIR]]);
  P(C.agent, [[arcX, AG.y0], [arcX, ARC1], [landX, ARC1], [landX, USE1.y1]], true);
  P(C.person, [[step1X, IDP.y0], [step1X, AOA.y1]]);
  P(C.person, [[C0.x1, m3 - PAIR], [G.x0, m3 - PAIR]]);
  P(C.person, [[G.x0, m3 + PAIR], [C0.x1, m3 + PAIR]]);
  P(C.person, [[arcX, AOA.y1], [arcX, ARC3], [landX, ARC3], [landX, USE3.y0]], true);
  for (const s of src) if (!s.own) {
    P(C.src, [[G.x1, mid(s) - PAIR], [D.x0, mid(s) - PAIR]]);
    P(C.src, [[D.x0, mid(s) + PAIR], [G.x1, mid(s) + PAIR]]);
  }
  P(C.grey, [[G.x0, mid(POL) - PAIR], [POL.x1, mid(POL) - PAIR]]);
  P(C.grey, [[POL.x1, mid(POL) + PAIR], [G.x0, mid(POL) + PAIR]]);

  const gC = (C0.x1 + G.x0) / 2, gD = (G.x1 + D.x0) / 2;
  const body = `
${lane(C0.x0, 24, C.agent, T.wagName, T.wagGloss)}
${box(USE1.x0, USE1.y0, USE1.x1, USE1.y1, T.wagUse[0], T.wagUse[1])}
${box(C0.x0, PLAT.y0, C0.x1, PLAT.y1, "Agent platform", "Claude, Defakto or your own")}
${box(C0.x0, AG.y0, C0.x1, AG.y1, "Your agent", "acts as itself")}
${k.gateway(G.x0, GW.y0, G.x1, GW.y1)}
${box(POL.x0, POL.y0, POL.x1, POL.y1, "Your policy engine", "can only narrow your rules")}
${src.map((s) => source(s, D.x0, s.y0, D.x1, s.y1)).join("\n")}
${box(C0.x0, AOA.y0, C0.x1, AOA.y1, "Your agent or app", "acts for a signed-in person")}
${box(C0.x0, IDP.y0, C0.x1, IDP.y1, "Your identity provider", "Okta, Entra ID or your own · the person signs in once")}
${box(USE3.x0, USE3.y0, USE3.x1, USE3.y1, T.jagUse[0], T.jagUse[1])}
${lane(C0.x0, IDP.y1 + 12, C.person, T.jagName, T.jagGloss)}
${lab(step1X + 10, (PLAT.y1 + AG.y0) / 2 - 22, step(1, "signed ID", C.agent), "l", C.agent, "s1")}
${lab(gC, m1 - PAIR - 52, step(2, "presents<br>the ID", C.agent), "c", C.agent, "s2")}
${lab(gC, m1 + PAIR + 6, step(4, "short-lived<br>credential", C.agent), "c", C.agent, "s4")}
${lab((arcX + landX) / 2, ARC1 - 30, step(5, "uses it", C.agent), "c", C.agent, "s5")}
${lab(step1X + 10, AOA.y1 + 8, step(1, "signed ID<br>naming<br>the person", C.person), "l", C.person, "s1")}
${lab(gC, m3 - PAIR - 98, step(2, "presents<br>the ID and<br>proves which<br>app it is", C.person), "c", C.person, "s2")}
${lab(gC, m3 + PAIR + 6, step(4, "short-lived<br>credential", C.person), "c", C.person, "s4")}
${lab((arcX + landX) / 2, ARC3 + 8, step(5, "uses it", C.person), "c", C.person, "s5")}
${lab(gD, mid(src[0]) - PAIR - 72, step(3, "asks<br>your<br>system", C.src), "c", C.src, "s3")}
${lab(gC, mid(POL) - PAIR - 28, "allowed?", "c", C.head)}
${lab(gC, mid(POL) + PAIR + 6, "yes / no", "c", C.head)}
${k.legend(C0.x0, 1172, W - 2 * C0.x0, "column", 6)}
<div class="foot" style="right:${C0.x0}px;top:${H - 40}px">github.com/cB-Sigma/wag-gateway</div>`;
  return { name: "architecture-linkedin.png", W, H, html: k.page(body), maxStraight: 210 };
}

function check({ W, H, maxStraight }) {
  const p = [];
  const r = (e) => e.getBoundingClientRect();
  const hit = (a, b) => a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
  for (const e of document.querySelectorAll(".box, .gw, .gw .cell")) {
    if (e.scrollWidth > e.clientWidth + 1 || e.scrollHeight > e.clientHeight + 1) p.push("overflow: " + e.textContent.trim().slice(0, 40));
  }
  for (const e of document.querySelectorAll(".box, .gw, .head, .lane, .lbl, .legend, .foot")) {
    const b = r(e);
    if (b.left < 0 || b.top < 0 || b.right > W || b.bottom > H) p.push("off canvas: " + e.textContent.slice(0, 30));
  }
  const solids = [...document.querySelectorAll(".box, .gw, .head, .lane, .legend, .foot")];
  const lbls = [...document.querySelectorAll(".lbl")];
  lbls.forEach((a, i) => {
    for (const b of lbls.slice(i + 1)) if (hit(r(a), r(b))) p.push("labels overlap: " + a.textContent + " / " + b.textContent);
    for (const b of solids) if (hit(r(a), r(b))) p.push("label on box: " + a.textContent + " / " + b.textContent.slice(0, 30));
  });
  solids.forEach((a, i) => { for (const b of solids.slice(i + 1)) if (hit(r(a), r(b))) p.push("boxes overlap: " + a.textContent.slice(0, 20) + " / " + b.textContent.slice(0, 20)); });
  const flowEls = [...document.querySelectorAll("path.flow")];
  const flows = flowEls.map((el) => JSON.parse(el.dataset.pts));
  const segs = [];
  flows.forEach((pts, k) => { for (let i = 1; i < pts.length; i++) segs.push({ k, a: pts[i - 1], b: pts[i] }); });
  const sb = (s, e = 3) => ({ left: Math.min(s.a[0], s.b[0]) - e, right: Math.max(s.a[0], s.b[0]) + e, top: Math.min(s.a[1], s.b[1]) - e, bottom: Math.max(s.a[1], s.b[1]) + e });
  for (const s of segs) for (const a of lbls) if (hit(r(a), sb(s))) p.push("label on line: " + a.textContent);
  for (const s of segs) for (const b of solids) {
    const bb = r(b);
    if (hit({ left: bb.left + 4, right: bb.right - 4, top: bb.top + 4, bottom: bb.bottom - 4 }, sb(s))) p.push("line through box: " + b.textContent.slice(0, 30));
  }
  segs.forEach((s, i) => segs.slice(i + 1).forEach((t) => {
    if (s.k !== t.k && hit(sb(s, 1), sb(t, 1))) p.push(`lines cross: ${JSON.stringify(s.a)} / ${JSON.stringify(t.a)}`);
  }));
  // Both ends of every line sit on the outer border of a box; the gateway's
  // inner cells are labels, never endpoints. No straight line is long.
  const boxes = [...document.querySelectorAll(".box, .gw")].map(r);
  const cells = [...document.querySelectorAll(".gw .cell")].map(r);
  const onBorder = ([x, y], b) => {
    const inX = x >= b.left - 1 && x <= b.right + 1, inY = y >= b.top - 1 && y <= b.bottom + 1;
    return (inY && (Math.abs(x - b.left) < 1.5 || Math.abs(x - b.right) < 1.5)) || (inX && (Math.abs(y - b.top) < 1.5 || Math.abs(y - b.bottom) < 1.5));
  };
  flows.forEach((pts, fi) => {
    for (const end of [pts[0], pts[pts.length - 1]]) {
      if (!boxes.some((b) => onBorder(end, b))) p.push("loose line end: " + JSON.stringify(end));
      if (cells.some((c) => end[0] >= c.left - 2 && end[0] <= c.right + 2 && end[1] >= c.top - 2 && end[1] <= c.bottom + 2)) p.push("line ends on an inner box: " + JSON.stringify(end));
    }
    // The step-5 arcs may be long; the checks above keep them off boxes, text and other lines.
    if (flowEls[fi].dataset.arc !== "1") for (let i = 1; i < pts.length; i++) if (Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]) > maxStraight) p.push("long straight line: " + JSON.stringify(pts));
  });
  // Steps 1, 2, 4 and 5 once per grant colour; step 3 once, in grey.
  const col = (e) => getComputedStyle(e).color;
  const want = { "rgb(15, 148, 136)": [1, 2, 4, 5], "rgb(232, 113, 10)": [1, 2, 4, 5], "rgb(107, 114, 128)": [3] };
  for (const [c, ns] of Object.entries(want)) for (const n of ns) {
    const k = [...document.querySelectorAll(".lbl.s" + n)].filter((e) => col(e) === c).length;
    if (k !== 1) p.push(`colour ${c}: step ${n} appears ${k} times`);
  }
  return p;
}

(async () => {
  const browser = await chromium.launch();
  let bad = 0;
  for (const v of [landscape(), portrait()]) {
    fs.writeFileSync(path.join(__dirname, v.name.replace(".png", ".html")), v.html);
    const page = await browser.newPage({ viewport: { width: v.W, height: v.H }, deviceScaleFactor: 2 });
    await page.setContent(v.html);
    await page.evaluate(() => document.fonts.ready);
    const problems = await page.evaluate(check, { W: v.W, H: v.H, maxStraight: v.maxStraight });
    for (const m of problems) console.log(`${v.name}: ${m}`);
    bad += problems.length;
    await page.screenshot({ path: path.join(__dirname, "..", "..", "docs", "media", v.name) });
    await page.close();
    console.log(`wrote docs/media/${v.name} (${v.W}x${v.H})`);
  }
  await browser.close();
  if (bad) process.exitCode = 1;
})();
