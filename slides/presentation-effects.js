const JSZip = require("jszip");

function themeXml(xml, theme) {
  const c = theme.colors;
  const slot = (k) => `<a:${k}><a:srgbClr val="${c[k]}"/></a:${k}>`;
  const scheme = `<a:clrScheme name="${theme.name}">${slot("dk1")}${slot("lt1")}${slot("dk2")}${slot("lt2")}` +
    ["accent1", "accent2", "accent3", "accent4", "accent5", "accent6", "hlink", "folHlink"].map(slot).join("") + "</a:clrScheme>";
  return xml
    .replace(/<a:clrScheme [\s\S]*?<\/a:clrScheme>/, scheme)
    .replace(/(<a:majorFont>\s*<a:latin typeface=")[^"]*/, `$1${theme.headFontFace}`)
    .replace(/(<a:minorFont>\s*<a:latin typeface=")[^"]*/, `$1${theme.bodyFontFace}`);
}

const TRANSITIONS = {
  fade: '<p:transition spd="med"><p:fade/></p:transition>',
  push: '<p:transition spd="med"><p:push dir="u"/></p:transition>',
};

// Une animation d'entrée PowerPoint, à la main : visibilité puis effet.
function effect(ids, spid, kind, nodeType, delay) {
  const id = () => ids.next++;
  const tgt = `<p:tgtEl><p:spTgt spid="${spid}"/></p:tgtEl>`;
  const show = `<p:set><p:cBhvr><p:cTn id="${id()}" dur="1" fill="hold"><p:stCondLst><p:cond delay="0"/></p:stCondLst></p:cTn>${tgt}` +
    `<p:attrNameLst><p:attrName>style.visibility</p:attrName></p:attrNameLst></p:cBhvr><p:to><p:strVal val="visible"/></p:to></p:set>`;
  let preset, body;
  if (kind === "wipe") {
    preset = 'presetID="22" presetClass="entr" presetSubtype="8"';
    body = `<p:animEffect transition="in" filter="wipe(left)"><p:cBhvr><p:cTn id="${id()}" dur="500"/>${tgt}</p:cBhvr></p:animEffect>`;
  } else if (kind === "fly") {
    preset = 'presetID="2" presetClass="entr" presetSubtype="4"';
    const anim = (attr, from, to) => `<p:anim calcmode="lin" valueType="num"><p:cBhvr additive="base"><p:cTn id="${id()}" dur="500" fill="hold"/>${tgt}` +
      `<p:attrNameLst><p:attrName>${attr}</p:attrName></p:attrNameLst></p:cBhvr><p:tavLst><p:tav tm="0"><p:val><p:strVal val="${from}"/></p:val></p:tav>` +
      `<p:tav tm="100000"><p:val><p:strVal val="${to}"/></p:val></p:tav></p:tavLst></p:anim>`;
    body = anim("ppt_x", "#ppt_x", "#ppt_x") + anim("ppt_y", "1+#ppt_h/2", "#ppt_y");
  } else {
    preset = 'presetID="10" presetClass="entr" presetSubtype="0"';
    body = `<p:animEffect transition="in" filter="fade"><p:cBhvr><p:cTn id="${id()}" dur="500"/>${tgt}</p:cBhvr></p:animEffect>`;
  }
  const own = id();
  return `<p:par><p:cTn id="${own}" ${preset} fill="hold" grpId="0" nodeType="${nodeType}"><p:stCondLst><p:cond delay="${delay}"/></p:stCondLst>` +
    `<p:childTnLst>${show}${body}</p:childTnLst></p:cTn></p:par>`;
}

function timingXml(spec, shapeIds, textShapes) {
  const ids = { next: 3 };
  const pars = [];
  for (const g of spec.groups) {
    const spids = g.items.map((name) => {
      const spid = shapeIds.get(name);
      if (!spid) throw new Error(`forme introuvable pour l'animation : ${name}`);
      return spid;
    });
    const outer = ids.next++, inner = ids.next++;
    const first = g.trigger === "click" ? "clickEffect" : "afterEffect";
    const effects = spids.map((spid, k) => effect(ids, spid, g.effect, k === 0 ? first : "withEffect", k * (g.stagger || 0))).join("");
    pars.push(`<p:par><p:cTn id="${outer}" fill="hold"><p:stCondLst><p:cond delay="${g.trigger === "click" ? "indefinite" : "0"}"/>` +
      `</p:stCondLst><p:childTnLst><p:par><p:cTn id="${inner}" fill="hold"><p:stCondLst><p:cond delay="0"/></p:stCondLst>` +
      `<p:childTnLst>${effects}</p:childTnLst></p:cTn></p:par></p:childTnLst></p:cTn></p:par>`);
  }
  const animated = new Set(spec.groups.flatMap((g) => g.items.map((n) => shapeIds.get(n))));
  const bld = [...animated].filter((spid) => textShapes.has(spid)).map((spid) => `<p:bldP spid="${spid}" grpId="0"/>`).join("");
  return `<p:timing><p:tnLst><p:par><p:cTn id="1" dur="indefinite" restart="never" nodeType="tmRoot"><p:childTnLst>` +
    `<p:seq concurrent="1" nextAc="seek"><p:cTn id="2" dur="indefinite" nodeType="mainSeq"><p:childTnLst>${pars.join("")}</p:childTnLst></p:cTn>` +
    `<p:prevCondLst><p:cond evt="onPrev" delay="0"><p:tgtEl><p:sldTgt/></p:tgtEl></p:cond></p:prevCondLst>` +
    `<p:nextCondLst><p:cond evt="onNext" delay="0"><p:tgtEl><p:sldTgt/></p:tgtEl></p:cond></p:nextCondLst></p:seq>` +
    `</p:childTnLst></p:cTn></p:par></p:tnLst>${bld ? `<p:bldLst>${bld}</p:bldLst>` : ""}</p:timing>`;
}

async function addPresentationEffects(presentation, anims, theme) {
  const zip = await JSZip.loadAsync(presentation);
  const slideFiles = zip.file(/^ppt\/slides\/slide\d+\.xml$/);
  if (slideFiles.length !== anims.length) {
    throw new Error("Chaque diapositive doit avoir une configuration d'animation.");
  }
  for (const name of Object.keys(zip.files).filter((f) => /^ppt\/theme\/theme\d+\.xml$/.test(f))) {
    zip.file(name, themeXml(await zip.file(name).async("string"), theme));
  }
  for (let i = 0; i < anims.length; i++) {
    const name = `ppt/slides/slide${i + 1}.xml`;
    let xml = await zip.file(name).async("string");
    const seenIds = new Set();
    for (const [, id] of xml.matchAll(/<p:cNvPr id="(\d+)"/g)) {
      if (seenIds.has(id)) {
        throw new Error(`identifiant de forme en double sur la diapositive ${i + 1} : ${id}`);
      }
      seenIds.add(id);
    }
    const shapeIds = new Map();
    const textShapes = new Set();
    const dupes = new Set();
    for (const m of xml.matchAll(/<p:(sp|pic|graphicFrame)>[\s\S]*?<p:cNvPr id="(\d+)" name="([^"]*)"/g)) {
      const [, kind, spid, shape] = m;
      if (shapeIds.has(shape)) dupes.add(shape);
      shapeIds.set(shape, spid);
      if (kind === "sp") textShapes.add(spid);
    }
    for (const g of anims[i].groups) for (const item of g.items)
      if (dupes.has(item)) throw new Error(`nom de forme en double sur la slide ${i + 1} : ${item}`);
    const extra = TRANSITIONS[anims[i].transition] + timingXml(anims[i], shapeIds, textShapes);
    xml = xml.includes("<p:extLst>") && /<\/p:clrMapOvr>\s*<p:extLst>/.test(xml)
      ? xml.replace(/(<\/p:clrMapOvr>)/, `$1${extra}`)
      : xml.replace("</p:sld>", `${extra}</p:sld>`);
    zip.file(name, xml);
  }
  // Sans entrées de dossier : certains services en ligne refusent d'ouvrir le fichier sinon.
  const clean = new JSZip();
  for (const [name, entry] of Object.entries(zip.files)) {
    if (!entry.dir) clean.file(name, await entry.async("nodebuffer"), { createFolders: false });
  }
  return clean.generateAsync({ type: "nodebuffer", compression: "DEFLATE" });
}

module.exports = { addPresentationEffects };
