#!/usr/bin/env node
// clips-app — ממשק גרפי מקומי לשחזור והכנסת סרטוני קליפס
// הרצה: node clips-app.js
// נפתח בדפדפן בכתובת http://localhost:3939

const fs = require("fs");
const os = require("os");
const path = require("path");
const zlib = require("zlib");
const crypto = require("crypto");
const http = require("http");
const { spawnSync, exec } = require("child_process");

const PORT = 3939;

// --- קבועי הצפנה ---
const ENC_KEY_GENERAL = "C28EA82D";
const MANIFEST_KEY = "55fc05ebf1fe17b4536e5a66c9f5ddf0";
const MANIFEST_IV = "71db96e86220b988";
const dataFile = path.join(process.env.APPDATA || "", "clips", "userdata.json");
const videoRoot = path.join(os.tmpdir(), "Clips", "Video");

// ============================================================
// ליבת קליפס (zip, הצפנה, פיצוח)
// ============================================================

function readZip(file) {
  const buf = fs.readFileSync(file);
  let end = buf.length - 22;
  while (end >= 0 && buf.readUInt32LE(end) !== 0x06054b50) end--;
  if (end < 0) throw new Error("הקובץ אינו zip תקין");
  const entries = [];
  let pos = buf.readUInt32LE(end + 16);
  for (let i = 0; i < buf.readUInt16LE(end + 10); i++) {
    const method = buf.readUInt16LE(pos + 10);
    const size = buf.readUInt32LE(pos + 20);
    const nameLen = buf.readUInt16LE(pos + 28);
    const name = buf.toString("utf8", pos + 46, pos + 46 + nameLen);
    const local = buf.readUInt32LE(pos + 42);
    pos += 46 + nameLen + buf.readUInt16LE(pos + 30) + buf.readUInt16LE(pos + 32);
    entries.push({ name, method, size, local });
  }
  return { buf, entries };
}

function extractEntry(buf, entry) {
  const start = entry.local + 30 + buf.readUInt16LE(entry.local + 26) + buf.readUInt16LE(entry.local + 28);
  const data = buf.subarray(start, start + entry.size);
  if (entry.method === 0) return data;
  if (entry.method === 8) return zlib.inflateRawSync(data);
  throw new Error("שיטת דחיסה לא נתמכת");
}

function extractZip(file, target) {
  const { buf, entries } = readZip(file);
  fs.mkdirSync(target, { recursive: true });
  for (const entry of entries) {
    if (entry.name.endsWith("/")) continue;
    const output = path.resolve(target, entry.name);
    if (!output.startsWith(path.resolve(target) + path.sep)) throw new Error("נתיב לא תקין ב-zip");
    fs.mkdirSync(path.dirname(output), { recursive: true });
    fs.writeFileSync(output, extractEntry(buf, entry));
  }
}

function readFromZip(file, name) {
  const { buf, entries } = readZip(file);
  const entry = entries.find((e) => e.name.replace(/\\/g, "/") === name);
  if (!entry) throw new Error(`חסר ${name} ב-zip`);
  return extractEntry(buf, entry);
}

function decryptManifest(data) {
  const d = crypto.createDecipheriv("aes-256-cbc", Buffer.from(MANIFEST_KEY), Buffer.from(MANIFEST_IV));
  return Buffer.concat([d.update(Buffer.from(data.toString("utf8"), "hex")), d.final()]).toString("utf8");
}

const tagValue = (lines, tag) => { const l = lines.find((x) => x.startsWith(tag)); return l ? l.slice(tag.length) : ""; };

function decryptSegment(data, key, sequence) {
  const iv = Buffer.alloc(16); iv.writeUInt32BE(sequence, 12);
  const d = crypto.createDecipheriv("aes-128-cbc", key, iv);
  return Buffer.concat([d.update(data), d.final()]);
}

function secretFits(segData, hex, seq, secret) {
  try {
    const key = Buffer.from(`${ENC_KEY_GENERAL}${hex}${secret}`);
    if (key.length !== 16) return false;
    const iv = Buffer.alloc(16); iv.writeUInt32BE(seq, 12);
    const d = crypto.createDecipheriv("aes-128-cbc", key, iv);
    const head = d.update(segData.subarray(0, Math.min(segData.length, 188 * 20)));
    return head[0] === 0x47 && head.length >= 189 && head[188] === 0x47;
  } catch { return false; }
}

function codesFromTable(folder) {
  const table = path.join(folder, "locked-files.csv");
  const found = {};
  if (!fs.existsSync(table)) return found;
  for (const [, name, secret] of fs.readFileSync(table, "utf8").matchAll(/^"(.*)\.zip",\d+,[^,]*,(\d{4})\r?$/gm))
    found[name.replace(/""/g, '"')] = secret;
  return found;
}

function findZips(source) {
  if (!fs.existsSync(source)) throw new Error(`לא נמצא: ${source}`);
  if (!fs.statSync(source).isDirectory()) return [source];
  return fs.readdirSync(source).filter((n) => /\.zip$/i.test(n))
    .sort((a, b) => a.localeCompare(b, "he", { numeric: true }))
    .map((n) => path.join(source, n));
}

function freePath(dir, name, ext) {
  let p = path.join(dir, name + ext);
  for (let i = 2; fs.existsSync(p); i++) p = path.join(dir, `${name} (${i})${ext}`);
  return p;
}

function loadUserData() {
  return fs.existsSync(dataFile) ? JSON.parse(fs.readFileSync(dataFile, "utf8")) : { clips: [], recent: [] };
}

function saveUserData(ud) {
  if (fs.existsSync(dataFile)) fs.copyFileSync(dataFile, `${dataFile}.bak`);
  fs.mkdirSync(path.dirname(dataFile), { recursive: true });
  fs.writeFileSync(dataFile, JSON.stringify(ud), "utf8");
}

// ============================================================
// פעולות
// ============================================================

function doRestore(sourcePath, outDir, manualCodes, sharedSecret, log) {
  const zips = findZips(sourcePath);
  if (!zips.length) { log("error", "אין קובצי zip"); return { ok: 0, total: 0 }; }
  const userData = loadUserData();
  let ok = 0;
  for (const zip of zips) {
    const name = path.basename(zip, path.extname(zip));
    const target = outDir || path.dirname(path.resolve(zip));
    try {
      log("info", `מעבד: ${name}...`);
      const isZip = !fs.statSync(zip).isDirectory();
      const sourceDir = isZip ? path.dirname(path.resolve(zip)) : path.resolve(zip);
      const manifestData = isZip ? readFromZip(zip, "hls.m3u8") : fs.readFileSync(path.join(zip, "hls.m3u8"));
      const lines = decryptManifest(manifestData).split("\n").map((l) => l.trim()).filter(Boolean);
      const segments = lines.filter((l) => !l.startsWith("#")).map((l) => l.split("?")[0].replace(/^\.\//, ""));
      if (!segments.length) throw new Error("רשימת ההשמעה ריקה");
      const firstSegData = isZip ? readFromZip(zip, segments[0]) : fs.readFileSync(path.join(zip, segments[0]));
      const fileId = tagValue(lines, "#EXT-X-DATA:").split("-")[0];
      const hex = [...tagValue(lines, "#EXT-X-HEX:")].reverse().join("");
      const seq = Number(tagValue(lines, "#EXT-X-MEDIA-SEQUENCE:")) || 0;
      if (!fileId || !hex) throw new Error("זה לא קובץ של קליפס");
      const number = name.match(/@(\d+)$/)?.[1];
      const candidates = [manualCodes[name], number && manualCodes[number], sharedSecret,
        codesFromTable(sourceDir)[name],
        ...(userData.clips || []).filter((c) => c.f === fileId).map((c) => String(c.s).padStart(4, "0")).reverse()
      ].filter(Boolean);
      let secret = candidates.find((s) => secretFits(firstSegData, hex, seq, s));
      let cracked = false;
      if (!secret) {
        log("info", `  מפצח קוד עבור ${name}...`);
        for (let s = 0; s < 10000; s++) {
          const try_ = String(s).padStart(4, "0");
          if (secretFits(firstSegData, hex, seq, try_)) { secret = try_; cracked = true; break; }
        }
      }
      if (!secret) throw new Error("לא הצלחתי לפצח את הקוד");
      if (cracked) log("success", `  קוד נמצא: ${secret}`);
      if (cracked || !userData.clips.some((c) => c.f === fileId && String(c.s) === secret)) {
        userData.clips = (userData.clips || []).filter((c) => c.f !== fileId);
        userData.clips.push({ f: fileId, s: secret });
        saveUserData(userData);
      }
      let readSeg;
      if (isZip) {
        const { buf, entries } = readZip(zip);
        const entryMap = new Map(entries.map((e) => [e.name.replace(/\\/g, "/"), e]));
        readSeg = (seg) => { const e = entryMap.get(seg); if (!e) throw new Error(`חסר ${seg}`); return extractEntry(buf, e); };
      } else { readSeg = (seg) => fs.readFileSync(path.join(zip, seg)); }
      fs.mkdirSync(target, { recursive: true });
      const tsPath = freePath(target, name, ".ts");
      const key = Buffer.from(`${ENC_KEY_GENERAL}${hex}${secret}`);
      const output = fs.openSync(tsPath, "wx");
      try { segments.forEach((seg, i) => fs.writeSync(output, decryptSegment(readSeg(seg), key, seq + i))); }
      catch (err) { fs.closeSync(output); try { fs.unlinkSync(tsPath); } catch {} throw err; }
      fs.closeSync(output);
      const mp4Path = freePath(target, name, ".mp4");
      const result = spawnSync("ffmpeg", ["-v", "error", "-n", "-i", tsPath, "-c", "copy", "-movflags", "+faststart", mp4Path], { windowsHide: true });
      let finalPath;
      if (result.status === 0) { try { fs.unlinkSync(tsPath); } catch {} finalPath = mp4Path; }
      else { try { fs.rmSync(mp4Path, { force: true }); } catch {} finalPath = tsPath; }
      log("success", `${name} → ${path.basename(finalPath)}${cracked ? " (קוד פוצח)" : ""}`);
      ok++;
    } catch (err) { log("error", `${name}: ${err.message}`); }
  }
  return { ok, total: zips.length };
}

function doImport(sourcePath, manualCodes, sharedSecret, log) {
  const zips = findZips(sourcePath);
  if (!zips.length) { log("error", "אין קובצי zip"); return { ok: 0, total: 0 }; }
  if (!fs.existsSync(dataFile)) { log("error", "לא נמצאו נתוני קליפס. צריך להתקין ולפתוח את התוכנה פעם אחת"); return { ok: 0, total: 0 }; }
  const data = JSON.parse(fs.readFileSync(dataFile, "utf8"));
  data.clips ||= []; data.recent ||= [];
  const added = [];
  for (const zip of zips) {
    const name = path.basename(zip, path.extname(zip));
    const folder = path.join(videoRoot, name);
    try {
      log("info", `מעבד: ${name}...`);
      extractZip(zip, folder);
      const mHex = fs.readFileSync(path.join(folder, "hls.m3u8"), "utf8");
      const d = crypto.createDecipheriv("aes-256-cbc", Buffer.from(MANIFEST_KEY), Buffer.from(MANIFEST_IV));
      const text = Buffer.concat([d.update(Buffer.from(mHex, "hex")), d.final()]).toString("utf8");
      const lines = text.split("\n").map((l) => l.trim()).filter(Boolean);
      const fileId = tagValue(lines, "#EXT-X-DATA:")?.split("-")[0];
      if (!fileId) throw new Error("זה לא קובץ של קליפס");
      const hexKey = [...tagValue(lines, "#EXT-X-HEX:")].reverse().join("");
      const seq = Number(tagValue(lines, "#EXT-X-MEDIA-SEQUENCE:")) || 0;
      const segment = lines.find((l) => !l.startsWith("#")).split("?")[0];
      const segData = fs.readFileSync(path.join(folder, segment));
      const number = name.match(/@(\d+)$/)?.[1];
      const candidates = [manualCodes[name], number && manualCodes[number], sharedSecret,
        codesFromTable(path.dirname(zip))[name],
        ...data.clips.filter((c) => c.f === fileId).map((c) => String(c.s).padStart(4, "0")).reverse()
      ].filter(Boolean);
      let secret = candidates.find((s) => secretFits(segData, hexKey, seq, s));
      if (!secret) {
        log("info", `  מפצח קוד עבור ${name}...`);
        for (let s = 0; s < 10000; s++) {
          const try_ = String(s).padStart(4, "0");
          if (secretFits(segData, hexKey, seq, try_)) { secret = try_; log("success", `  קוד נמצא: ${secret}`); break; }
        }
        if (!secret) { log("error", `${name}: לא הצלחתי לפצח`); continue; }
      }
      data.clips = data.clips.filter((c) => c.f !== fileId);
      data.clips.push({ f: fileId, s: secret });
      data.recent = data.recent.filter((r) => r.id !== fileId);
      if (added.some((item) => item.id === fileId)) { log("warn", `${name}: כפול, דילוג`); continue; }
      added.push({ id: fileId, name, url: `clips://video/${encodeURIComponent(name)}/stream.m3u8?s=${secret}`, validationCode: "" });
      log("success", `${name} — נוסף לרשימה`);
    } catch (error) { log("error", `${name}: ${error.message}`); }
  }
  if (added.length) { data.recent.unshift(...added); fs.copyFileSync(dataFile, `${dataFile}.bak`); fs.writeFileSync(dataFile, JSON.stringify(data), "utf8"); }
  return { ok: added.length, total: zips.length };
}

function doCrack(sourcePath, log) {
  if (!fs.existsSync(sourcePath) || !fs.statSync(sourcePath).isDirectory()) { log("error", "תיקייה לא נמצאה"); return { ok: 0, total: 0 }; }
  const zips = fs.readdirSync(sourcePath).filter((n) => /\.zip$/i.test(n)).sort((a, b) => a.localeCompare(b, "he", { numeric: true }));
  if (!zips.length) { log("error", "אין קובצי zip בתיקייה"); return { ok: 0, total: 0 }; }
  let ok = 0;
  for (const zipName of zips) {
    const name = path.basename(zipName, ".zip");
    const dir = path.join(videoRoot, name);
    try {
      log("info", `מפצח: ${name}...`);
      extractZip(path.join(sourcePath, zipName), dir);
      const mHex = fs.readFileSync(path.join(dir, "hls.m3u8"), "utf8");
      const d = crypto.createDecipheriv("aes-256-cbc", Buffer.from(MANIFEST_KEY), Buffer.from(MANIFEST_IV));
      const text = Buffer.concat([d.update(Buffer.from(mHex, "hex")), d.final()]).toString("utf8");
      const lines = text.split("\n").map((l) => l.trim()).filter(Boolean);
      const hexKey = [...tagValue(lines, "#EXT-X-HEX:")].reverse().join("");
      const seq = Number(tagValue(lines, "#EXT-X-MEDIA-SEQUENCE:")) || 0;
      const segment = lines.find((l) => !l.startsWith("#")).split("?")[0];
      const segData = fs.readFileSync(path.join(dir, segment));
      const iv = Buffer.alloc(16); iv.writeUInt32BE(seq, 12);
      let found = false;
      for (let s = 0; s < 10000; s++) {
        const secret = String(s).padStart(4, "0");
        const key = Buffer.from(`${ENC_KEY_GENERAL}${hexKey}${secret}`);
        if (key.length !== 16) continue;
        try {
          const dc = crypto.createDecipheriv("aes-128-cbc", key, iv);
          const head = dc.update(segData.subarray(0, Math.min(segData.length, 188 * 20)));
          if (head[0] === 0x47 && head.length >= 189 && head[188] === 0x47) {
            log("success", `${name} = ${secret}`);
            ok++; found = true; break;
          }
        } catch {}
      }
      if (!found) log("error", `${name}: לא הצלחתי לפצח`);
    } catch (e) { log("error", `${name}: ${e.message}`); }
  }
  return { ok, total: zips.length };
}

// ============================================================
// דפדוף תיקיות
// ============================================================

function browsePath(reqPath) {
  let target = reqPath || (process.platform === "win32" ? "C:\\" : "/");
  if (!fs.existsSync(target)) return { error: "נתיב לא קיים" };
  const stat = fs.statSync(target);
  if (!stat.isDirectory()) target = path.dirname(target);
  const items = [];
  try {
    for (const name of fs.readdirSync(target)) {
      try {
        const full = path.join(target, name);
        const s = fs.statSync(full);
        items.push({ name, isDir: s.isDirectory(), isZip: /\.zip$/i.test(name), size: s.size });
      } catch {}
    }
  } catch {}
  items.sort((a, b) => {
    if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
    return a.name.localeCompare(b.name, "he", { numeric: true });
  });
  const parent = path.dirname(target);
  return { current: target, parent: parent !== target ? parent : null, items };
}

function getDrives() {
  if (process.platform !== "win32") return [{ name: "/", path: "/" }];
  const drives = [];
  for (let c = 65; c <= 90; c++) {
    const drive = String.fromCharCode(c) + ":\\";
    try { fs.accessSync(drive); drives.push({ name: drive, path: drive }); } catch {}
  }
  return drives;
}

// ============================================================
// HTML ממשק
// ============================================================

const HTML = `<!DOCTYPE html>
<html lang="he" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Clips Tool</title>
<script>try{if(localStorage.getItem("clipsView")==="clean")location.replace("/clean");}catch(e){}</script>
<style>
  :root {
    --bg0: #06070b;
    --win: #0c0e14;
    --side: #0a0c11;
    --panel: #0e1117;
    --raise: #141824;
    --line: #1b2030;
    --line2: #272e42;
    --tx: #d3d9e8;
    --mute: #66708a;
    --dim: #3d4560;
    --kw: #c792ea;
    --fn: #82aaff;
    --str: #c3e88d;
    --num: #f78c6c;
    --cm: #56627f;
    --cy: #89ddff;
    --warn: #ffcb6b;
    --err: #ff757f;
    --ok: #7ee787;
    --mono: 'JetBrains Mono', 'Cascadia Code', 'Cascadia Mono', 'Fira Code', Consolas, 'Courier New', monospace;
    --ui: 'Segoe UI', 'Heebo', Tahoma, sans-serif;
  }
  * { margin: 0; padding: 0; box-sizing: border-box; }
  html, body { height: 100%; }
  body {
    font-family: var(--ui);
    background: var(--bg0);
    color: var(--tx);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 22px;
    overflow: hidden;
  }
  ::selection { background: rgba(130, 170, 255, .28); }
  ::-webkit-scrollbar { width: 10px; height: 10px; }
  ::-webkit-scrollbar-thumb { background: #1d2335; border-radius: 10px; border: 2px solid transparent; background-clip: content-box; }
  ::-webkit-scrollbar-thumb:hover { background: #2b3450; background-clip: content-box; border: 2px solid transparent; }
  ::-webkit-scrollbar-track { background: transparent; }

  /* ---------- רקע ---------- */
  .aurora {
    position: fixed; inset: 0; pointer-events: none; z-index: 0;
    background:
      radial-gradient(900px 500px at 12% 8%, rgba(120, 90, 255, .20), transparent 60%),
      radial-gradient(800px 520px at 92% 92%, rgba(40, 190, 255, .14), transparent 60%),
      radial-gradient(600px 400px at 70% 0%, rgba(255, 120, 170, .07), transparent 60%);
  }
  .dots {
    position: fixed; inset: 0; pointer-events: none; z-index: 0;
    background-image: radial-gradient(rgba(255,255,255,.07) 1px, transparent 1px);
    background-size: 26px 26px;
    -webkit-mask-image: radial-gradient(ellipse at center, #000 20%, transparent 75%);
    mask-image: radial-gradient(ellipse at center, #000 20%, transparent 75%);
  }

  /* ---------- חלון ---------- */
  .ide {
    position: relative; z-index: 1;
    direction: ltr;
    width: 100%; max-width: 1320px;
    height: calc(100vh - 44px); min-height: 620px; max-height: 920px;
    background: linear-gradient(180deg, rgba(16,19,28,.92), rgba(10,12,18,.96));
    border: 1px solid var(--line2);
    border-radius: 16px;
    box-shadow: 0 0 0 1px rgba(0,0,0,.6), 0 40px 120px -20px rgba(0,0,0,.85), 0 0 90px -30px rgba(130, 100, 255, .45);
    display: flex; flex-direction: column;
    overflow: hidden;
    animation: rise .7s cubic-bezier(.2,.8,.2,1) both;
  }
  @keyframes rise { from { opacity: 0; transform: translateY(18px) scale(.985); } to { opacity: 1; transform: none; } }

  .titlebar {
    height: 44px; flex-shrink: 0;
    display: grid; grid-template-columns: 1fr auto 1fr; align-items: center;
    padding: 0 16px;
    background: linear-gradient(180deg, #121622, #0d1019);
    border-bottom: 1px solid var(--line);
  }
  .lights { display: flex; gap: 8px; }
  .lights i { width: 12px; height: 12px; border-radius: 50%; display: block; opacity: .9; }
  .lights i:nth-child(1) { background: #ff5f57; }
  .lights i:nth-child(2) { background: #febc2e; }
  .lights i:nth-child(3) { background: #28c840; }
  .wtitle {
    font-family: var(--mono); font-size: 12px; color: var(--mute);
    display: flex; align-items: center; gap: 9px;
  }
  .wtitle b { color: var(--tx); font-weight: 500; }
  .brandmark { width: 16px; height: 16px; }
  .tb-right { display: flex; justify-content: flex-end; }
  .kbd-btn {
    font-family: var(--mono); font-size: 11px; color: var(--mute);
    background: rgba(255,255,255,.03); border: 1px solid var(--line2);
    border-radius: 7px; padding: 4px 10px; cursor: pointer;
    display: flex; gap: 8px; align-items: center; transition: all .2s;
  }
  .kbd-btn:hover { color: var(--tx); border-color: #3a4465; background: rgba(255,255,255,.06); }
  kbd {
    font-family: var(--mono); font-size: 10.5px; color: var(--mute);
    background: #0a0c12; border: 1px solid var(--line2); border-bottom-width: 2px;
    border-radius: 5px; padding: 1px 6px;
  }

  .body { flex: 1; display: flex; min-height: 0; }

  /* ---------- סרגל פעילות ---------- */
  .activity {
    width: 52px; flex-shrink: 0; background: var(--side);
    border-right: 1px solid var(--line);
    display: flex; flex-direction: column; align-items: center; padding: 10px 0; gap: 4px;
  }
  .act {
    width: 38px; height: 38px; border-radius: 10px; border: none; background: none;
    color: var(--mute); cursor: pointer; display: grid; place-items: center; position: relative; transition: all .2s;
  }
  .act:hover { color: var(--tx); background: rgba(255,255,255,.05); }
  .act.on { color: #fff; }
  .act.on::before { content: ''; position: absolute; left: -7px; top: 8px; bottom: 8px; width: 2px; border-radius: 2px; background: linear-gradient(var(--kw), var(--fn)); }
  .act svg { width: 20px; height: 20px; }
  .act-spacer { flex: 1; }

  /* ---------- סייר ---------- */
  .explorer {
    width: 292px; flex-shrink: 0; background: var(--side);
    border-right: 1px solid var(--line);
    display: flex; flex-direction: column; min-height: 0;
    transition: margin .3s cubic-bezier(.2,.8,.2,1), opacity .25s;
  }
  .explorer.hide { margin-left: -292px; opacity: 0; pointer-events: none; }
  .sec-title {
    font-size: 10.5px; letter-spacing: 1.6px; color: var(--mute); font-weight: 600;
    padding: 14px 16px 10px; font-family: var(--mono); text-transform: uppercase;
    display: flex; justify-content: space-between; align-items: center;
  }
  .crumbs {
    margin: 0 12px 8px; padding: 7px 10px; font-family: var(--mono); font-size: 11px; color: var(--cy);
    background: rgba(137, 221, 255, .05); border: 1px solid rgba(137,221,255,.12); border-radius: 8px;
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis; direction: ltr; text-align: left;
  }
  .drives { display: flex; flex-wrap: wrap; gap: 5px; padding: 0 12px 8px; }
  .drive {
    font-family: var(--mono); font-size: 11px; color: var(--mute); background: var(--raise);
    border: 1px solid var(--line2); border-radius: 6px; padding: 2px 9px; cursor: pointer; transition: all .15s;
  }
  .drive:hover { color: #fff; border-color: var(--kw); }
  .filter {
    margin: 0 12px 8px; display: flex; align-items: center; gap: 8px;
    background: #090b10; border: 1px solid var(--line2); border-radius: 8px; padding: 0 10px;
    transition: border-color .2s;
  }
  .filter:focus-within { border-color: var(--fn); box-shadow: 0 0 0 3px rgba(130,170,255,.12); }
  .filter svg { width: 14px; height: 14px; color: var(--mute); flex-shrink: 0; }
  .filter input {
    flex: 1; background: none; border: none; outline: none; color: var(--tx);
    font-family: var(--mono); font-size: 12px; padding: 8px 0; direction: ltr;
  }
  .tree { flex: 1; overflow-y: auto; padding: 0 6px 8px; }
  .node {
    display: flex; align-items: center; gap: 9px; padding: 5px 10px; border-radius: 7px;
    font-family: var(--mono); font-size: 12.5px; cursor: pointer; color: #9aa4bf;
    transition: background .12s, color .12s; position: relative; user-select: none;
  }
  .node:hover { background: rgba(255,255,255,.045); color: var(--tx); }
  .node svg { width: 15px; height: 15px; flex-shrink: 0; }
  .node .nm { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .node.dir svg { color: var(--fn); }
  .node.zip { color: #d6c8ff; }
  .node.zip svg { color: var(--kw); }
  .node.file { opacity: .35; cursor: default; }
  .node.sel { background: linear-gradient(90deg, rgba(199,146,234,.16), rgba(130,170,255,.08)); color: #fff; }
  .node.sel::after { content: ''; position: absolute; right: 0; top: 6px; bottom: 6px; width: 2px; background: var(--kw); border-radius: 2px; }
  .node .sz { font-size: 10px; color: var(--dim); }
  .ex-foot { padding: 10px 12px; border-top: 1px solid var(--line); }
  .pick {
    width: 100%; font-family: var(--ui); font-size: 12.5px; color: #fff; cursor: pointer;
    background: linear-gradient(135deg, rgba(199,146,234,.22), rgba(130,170,255,.18));
    border: 1px solid rgba(199,146,234,.35); border-radius: 9px; padding: 9px; transition: all .2s;
  }
  .pick:hover { border-color: var(--kw); box-shadow: 0 0 24px -6px rgba(199,146,234,.6); }

  /* ---------- ראשי ---------- */
  .main { flex: 1; display: flex; flex-direction: column; min-width: 0; background: var(--win); }
  .tabs { display: flex; height: 38px; flex-shrink: 0; background: var(--side); border-bottom: 1px solid var(--line); }
  .tab {
    display: flex; align-items: center; gap: 9px; padding: 0 18px; font-family: var(--mono); font-size: 12px;
    color: var(--mute); border-right: 1px solid var(--line); position: relative;
  }
  .tab.on { color: var(--tx); background: var(--win); }
  .tab.on::before { content: ''; position: absolute; top: 0; left: 0; right: 0; height: 2px; background: linear-gradient(90deg, var(--kw), var(--fn)); }
  .tab .js { color: var(--warn); font-weight: 700; font-size: 10px; }
  .progress { height: 2px; background: transparent; position: relative; overflow: hidden; flex-shrink: 0; }
  .progress.on::after {
    content: ''; position: absolute; top: 0; bottom: 0; width: 35%;
    background: linear-gradient(90deg, transparent, var(--kw), var(--cy), transparent);
    animation: slide 1.15s ease-in-out infinite;
  }
  @keyframes slide { from { left: -40%; } to { left: 105%; } }

  .editor { flex: 1; overflow-y: auto; padding: 10px 0 10px; font-family: var(--mono); font-size: 14px; min-height: 0; }
  .row {
    display: grid; grid-template-columns: 64px 1fr; align-items: center; min-height: 31px;
    transition: background .15s; position: relative;
  }
  .row .ln { text-align: right; padding-right: 20px; color: var(--dim); font-size: 12px; user-select: none; }
  .row .code { display: flex; align-items: center; gap: 7px; flex-wrap: wrap; padding-right: 24px; white-space: pre; }
  .row.hl { background: rgba(255,255,255,.022); }
  .row.hl .ln { color: var(--mute); }
  .indent { display: inline-block; width: 28px; }
  .kw { color: var(--kw); } .fn { color: var(--fn); } .str { color: var(--str); } .num { color: var(--num); }
  .cm { color: var(--cm); font-style: italic; } .pn { color: #7f8aa8; } .vr { color: #eeffff; } .pr { color: #f07178; }
  .cm[dir] { font-family: var(--ui); font-size: 13px; }

  .cin {
    background: rgba(195, 232, 141, .045); border: 1px solid transparent; border-bottom: 1px dashed rgba(195,232,141,.3);
    border-radius: 6px; color: var(--str); font-family: var(--mono); font-size: 13.5px; padding: 5px 9px; outline: none;
    direction: ltr; text-align: left; transition: all .2s; min-width: 120px; flex: 1; max-width: 640px;
  }
  .cin::placeholder { color: #4d5a43; }
  .cin:hover { background: rgba(195,232,141,.07); }
  .cin:focus { border-color: rgba(195,232,141,.55); background: rgba(195,232,141,.09); box-shadow: 0 0 0 4px rgba(195,232,141,.07); }
  .field { display: flex; align-items: center; gap: 4px; flex: 1; min-width: 260px; }
  .otps { display: inline-flex; gap: 6px; }
  .otp {
    width: 34px; height: 32px; text-align: center; background: rgba(247,140,108,.06);
    border: 1px solid rgba(247,140,108,.2); border-radius: 8px; color: var(--num);
    font-family: var(--mono); font-size: 18px; font-weight: 600; outline: none; transition: all .2s;
  }
  .otp::placeholder { color: #5a3d36; }
  .otp:focus { border-color: var(--num); box-shadow: 0 0 0 4px rgba(247,140,108,.12), 0 0 22px -4px rgba(247,140,108,.55); transform: translateY(-1px); }
  .otp.filled { background: rgba(247,140,108,.12); }

  .runrow {
    all: unset; box-sizing: border-box; display: grid; grid-template-columns: 64px 1fr; align-items: center;
    min-height: 42px; width: 100%; cursor: pointer; position: relative;
    font-family: var(--mono); font-size: 14.5px; transition: background .18s;
  }
  .runrow .ln { display: flex; justify-content: flex-end; align-items: center; gap: 8px; padding-right: 20px; color: var(--dim); font-size: 12px; }
  .runrow .ln svg { width: 17px; height: 17px; color: var(--ok); filter: drop-shadow(0 0 6px rgba(126,231,135,.55)); transition: transform .2s; }
  .runrow .code { display: flex; align-items: center; gap: 8px; padding-right: 24px; white-space: pre; flex-wrap: wrap; }
  .runrow .spacer { flex: 1; min-width: 20px; }
  .runrow kbd { margin-left: auto; }
  .runrow::before {
    content: ''; position: absolute; left: 0; top: 0; bottom: 0; width: 3px; opacity: 0; transition: opacity .2s;
    background: linear-gradient(var(--kw), var(--fn));
  }
  .runrow:hover { background: linear-gradient(90deg, rgba(130,170,255,.10), rgba(199,146,234,.05) 60%, transparent); }
  .runrow:hover::before { opacity: 1; }
  .runrow:hover .ln svg { transform: scale(1.25); }
  .runrow:active { background: rgba(130,170,255,.14); }
  .runrow:focus-visible { outline: 1px solid var(--fn); outline-offset: -1px; }
  .runrow[disabled] { opacity: .35; pointer-events: none; }
  .runrow .fn { font-weight: 600; }

  /* ---------- טרמינל ---------- */
  .panel { height: clamp(150px, 23vh, 240px); flex-shrink: 0; display: flex; flex-direction: column; background: var(--panel); border-top: 1px solid var(--line2); }
  .panel-head { display: flex; align-items: center; justify-content: space-between; height: 36px; padding: 0 14px; border-bottom: 1px solid var(--line); flex-shrink: 0; }
  .ptabs { display: flex; gap: 20px; height: 100%; }
  .ptab { font-family: var(--mono); font-size: 11px; letter-spacing: 1.4px; color: var(--mute); display: flex; align-items: center; position: relative; text-transform: uppercase; }
  .ptab.on { color: var(--tx); }
  .ptab.on::after { content: ''; position: absolute; left: 0; right: 0; bottom: -1px; height: 1px; background: var(--fn); }
  .chips { display: flex; gap: 8px; align-items: center; }
  .chip { font-family: var(--mono); font-size: 11px; padding: 2px 9px; border-radius: 20px; border: 1px solid var(--line2); color: var(--mute); display: flex; gap: 5px; align-items: center; }
  .chip.ok.has { color: var(--ok); border-color: rgba(126,231,135,.35); background: rgba(126,231,135,.07); }
  .chip.err.has { color: var(--err); border-color: rgba(255,117,127,.35); background: rgba(255,117,127,.07); }
  .ibtn { background: none; border: none; color: var(--mute); cursor: pointer; font-family: var(--mono); font-size: 11px; padding: 4px 8px; border-radius: 6px; transition: all .15s; }
  .ibtn:hover { color: var(--tx); background: rgba(255,255,255,.06); }
  .term { flex: 1; overflow-y: auto; padding: 12px 18px 14px; font-family: var(--mono); font-size: 12.5px; line-height: 1.85; min-height: 0; }
  .ll { display: flex; gap: 12px; align-items: baseline; animation: fadein .25s ease both; }
  @keyframes fadein { from { opacity: 0; transform: translateY(4px); } to { opacity: 1; transform: none; } }
  .ll .t { color: var(--dim); flex-shrink: 0; }
  .ll .tag { flex-shrink: 0; width: 44px; font-weight: 600; font-size: 11px; letter-spacing: .5px; }
  .ll .m { color: #bcc4da; white-space: pre-wrap; word-break: break-word; unicode-bidi: plaintext; }
  .ll.info .tag { color: var(--cy); }
  .ll.success .tag { color: var(--ok); } .ll.success .m { color: #d7f5da; }
  .ll.error .tag { color: var(--err); } .ll.error .m { color: #ffc7cc; }
  .ll.warn .tag { color: var(--warn); }
  .ll.cmd { margin-top: 8px; }
  .ll.cmd .m { color: #fff; }
  .ll.cmd .pm { color: var(--ok); font-weight: 700; }
  .ll.cmd .flag { color: var(--kw); }
  .ll.cmd .qs { color: var(--str); }
  .ll.sum { margin: 4px 0 10px; padding: 8px 12px; border-radius: 9px; border: 1px solid var(--line2); background: rgba(255,255,255,.025); }
  .ll.sum.success { border-color: rgba(126,231,135,.4); background: rgba(126,231,135,.06); }
  .ll.sum.warn { border-color: rgba(255,203,107,.4); background: rgba(255,203,107,.06); }
  .ll.sum.error { border-color: rgba(255,117,127,.4); background: rgba(255,117,127,.06); }
  .ll.sum .m { font-weight: 600; color: #fff; font-family: var(--ui); font-size: 13px; }
  .ll.hint .m { color: var(--warn); font-family: var(--ui); }
  .prompt { display: flex; gap: 8px; align-items: center; margin-top: 4px; }
  .prompt .pm { color: var(--ok); font-weight: 700; }
  .caret { width: 8px; height: 15px; background: var(--fn); display: inline-block; animation: blink 1.1s steps(1) infinite; border-radius: 1px; }
  @keyframes blink { 50% { opacity: 0; } }
  .idle-note { color: var(--dim); font-style: italic; font-family: var(--ui); }

  /* ---------- שורת סטטוס ---------- */
  .status {
    height: 28px; flex-shrink: 0; display: flex; justify-content: space-between; align-items: center;
    padding: 0 14px; font-family: var(--mono); font-size: 11px; color: #cdd5ee;
    background: linear-gradient(90deg, #4a34a8, #2b5bd0 70%, #1d7fb0); transition: background .4s;
  }
  .status.busy { background: linear-gradient(90deg, #a8661a, #c98a1e); }
  .status .grp { display: flex; gap: 16px; align-items: center; }
  .status .si { display: flex; gap: 6px; align-items: center; opacity: .92; }
  .pulse { width: 7px; height: 7px; border-radius: 50%; background: #7ee787; box-shadow: 0 0 8px #7ee787; }
  .status.busy .pulse { background: #fff; animation: pl .8s ease-in-out infinite; }
  @keyframes pl { 50% { opacity: .25; transform: scale(.7); } }

  /* ---------- פלטת פקודות ---------- */
  .palette { position: fixed; inset: 0; z-index: 50; display: none; align-items: flex-start; justify-content: center; padding-top: 14vh; background: rgba(4,5,9,.6); backdrop-filter: blur(6px); direction: ltr; }
  .palette.open { display: flex; animation: fadein .15s ease both; }
  .pbox { width: min(560px, 92vw); background: #0f121b; border: 1px solid var(--line2); border-radius: 14px; box-shadow: 0 30px 90px rgba(0,0,0,.8), 0 0 60px -20px rgba(130,100,255,.5); overflow: hidden; }
  .pbox input { width: 100%; background: none; border: none; outline: none; color: #fff; font-family: var(--mono); font-size: 14px; padding: 16px 18px; border-bottom: 1px solid var(--line); direction: ltr; }
  .plist { list-style: none; padding: 6px; max-height: 320px; overflow-y: auto; }
  .pitem { display: flex; align-items: center; justify-content: space-between; padding: 10px 12px; border-radius: 9px; cursor: pointer; font-size: 13.5px; color: #aab3cc; }
  .pitem .pl { display: flex; gap: 10px; align-items: center; }
  .pitem .pl span.s { font-family: var(--mono); color: var(--kw); }
  .pitem.on { background: linear-gradient(90deg, rgba(199,146,234,.18), rgba(130,170,255,.1)); color: #fff; }
  .pempty { padding: 18px; color: var(--mute); text-align: center; font-size: 13px; }

  /* ---------- רספונסיבי ---------- */
  @media (max-width: 900px) {
    body { padding: 8px; }
    .ide { height: calc(100vh - 16px); border-radius: 12px; }
    .explorer { position: absolute; z-index: 5; left: 52px; top: 44px; bottom: 28px; box-shadow: 20px 0 50px rgba(0,0,0,.6); }
    .explorer.hide { margin-left: -292px; }
    .row .code, .runrow .code { padding-right: 12px; }
    .runrow kbd { display: none; }
    .panel { height: 240px; }
  }
</style>
</head>
<body>
<div class="aurora"></div>
<div class="dots"></div>

<div class="ide" id="ide">

  <header class="titlebar">
    <div class="lights"><i></i><i></i><i></i></div>
    <div class="wtitle">
      <svg class="brandmark" viewBox="0 0 24 24" fill="none"><defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#c792ea"/><stop offset="1" stop-color="#82aaff"/></linearGradient></defs><rect x="2" y="2" width="20" height="20" rx="6" stroke="url(#bg)" stroke-width="1.8"/><path d="M10 8.2v7.6l6-3.8-6-3.8z" fill="url(#bg)"/></svg>
      <span>clips-tool</span><span style="color:var(--dim)">/</span><b>clips.config.js</b>
    </div>
    <div class="tb-right"><button class="kbd-btn" style="margin-left:8px" onclick="switchView()"><span>תצוגה נקייה</span></button><button class="kbd-btn" onclick="openPalette()"><span>פקודות</span><kbd>Ctrl</kbd><kbd>K</kbd></button></div>
  </header>

  <div class="body">

    <nav class="activity">
      <button class="act on" id="actExplorer" title="סייר קבצים (Ctrl+B)" onclick="toggleExplorer()">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7.5A2.5 2.5 0 0 1 5.5 5H9l2 2.5h7.5A2.5 2.5 0 0 1 21 10v7.5a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 17.5v-10z"/></svg>
      </button>
      <button class="act" title="הרצה" onclick="document.getElementById('runRestore').focus()">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M7 4.5v15l12-7.5-12-7.5z"/></svg>
      </button>
      <button class="act" title="פלטת פקודות (Ctrl+K)" onclick="openPalette()">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6l5 5-5 5M12 18h8"/></svg>
      </button>
      <div class="act-spacer"></div>
    </nav>

    <aside class="explorer" id="explorer">
      <div class="sec-title"><span>Explorer</span></div>
      <div class="crumbs" id="crumbs">...</div>
      <div class="drives" id="drives"></div>
      <label class="filter">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>
        <input id="filterInput" placeholder="filter..." autocomplete="off" spellcheck="false">
      </label>
      <div class="tree" id="tree"></div>
      <div class="ex-foot"><button class="pick" onclick="selectCurrent()">בחרו תיקייה זו כמקור</button></div>
    </aside>

    <main class="main">
      <div class="tabs">
        <div class="tab on"><span class="js">JS</span><span>clips.config.js</span></div>
      </div>
      <div class="progress" id="progress"></div>

      <div class="editor">
        <div class="row"><span class="ln">1</span><span class="code"><span class="cm">// ───────────────  Clips Tool  ───────────────</span></span></div>
        <div class="row"><span class="ln">2</span><span class="code"><span class="cm" dir="rtl">// שחזור והכנסת סרטוני קליפס, הכל רץ מקומית אצלכם</span></span></div>
        <div class="row"><span class="ln">3</span><span class="code"><span class="kw">const</span> <span class="vr">config</span> <span class="pn">=</span> <span class="pn">{</span></span></div>
        <div class="row hl"><span class="ln">4</span><span class="code"><span class="indent"></span><span class="pr">source</span><span class="pn">:</span>
          <span class="field"><span class="str">"</span><input class="cin" id="pathInput" placeholder="C:/path/to/clips  או קובץ zip" autocomplete="off" spellcheck="false"><span class="str">"</span><span class="pn">,</span></span></span></div>
        <div class="row"><span class="ln">5</span><span class="code"><span class="indent"></span><span class="pr">output</span><span class="pn">:</span>
          <span class="field"><span class="str">"</span><input class="cin" id="outInput" placeholder="ברירת מחדל: ליד הקבצים" autocomplete="off" spellcheck="false"><span class="str">"</span><span class="pn">,</span></span></span></div>
        <div class="row"><span class="ln">6</span><span class="code"><span class="indent"></span><span class="pr">secret</span><span class="pn">:</span>
          <span class="str">"</span><span class="otps" id="otps"><input class="otp" maxlength="1" inputmode="numeric" placeholder="·"><input class="otp" maxlength="1" inputmode="numeric" placeholder="·"><input class="otp" maxlength="1" inputmode="numeric" placeholder="·"><input class="otp" maxlength="1" inputmode="numeric" placeholder="·"></span><span class="str">"</span><span class="pn">,</span>
          <span class="cm" dir="rtl">// אופציונלי · אם ידוע, חוסך זמן פיצוח</span></span></div>
        <div class="row"><span class="ln">7</span><span class="code"><span class="pn">};</span></span></div>
        <div class="row"><span class="ln">8</span><span class="code"><span class="cm" dir="rtl">// בחרו פעולה · הקליקו על שורה או השתמשו בקיצור</span></span></div>

        <button class="runrow" id="runRestore" onclick="run('restore')">
          <span class="ln"><svg viewBox="0 0 24 24" fill="currentColor"><path d="M7 4.5v15l12-7.5-12-7.5z"/></svg>9</span>
          <span class="code"><span class="kw">await</span> <span class="fn">restore</span><span class="pn">(</span><span class="vr">config</span><span class="pn">);</span> <span class="cm" dir="rtl">// המרה לקובצי mp4 שאפשר לנגן</span><span class="spacer"></span><kbd>Ctrl+1</kbd></span>
        </button>
        <button class="runrow" id="runImport" onclick="run('import')">
          <span class="ln"><svg viewBox="0 0 24 24" fill="currentColor"><path d="M7 4.5v15l12-7.5-12-7.5z"/></svg>10</span>
          <span class="code"><span class="kw">await</span> <span class="fn">importToClips</span><span class="pn">(</span><span class="vr">config</span><span class="pn">);</span> <span class="cm" dir="rtl">// הוספה לרשימת התוכנה</span><span class="spacer"></span><kbd>Ctrl+2</kbd></span>
        </button>
        <button class="runrow" id="runCrack" onclick="run('crack')">
          <span class="ln"><svg viewBox="0 0 24 24" fill="currentColor"><path d="M7 4.5v15l12-7.5-12-7.5z"/></svg>11</span>
          <span class="code"><span class="kw">await</span> <span class="fn">crackCodes</span><span class="pn">(</span><span class="vr">config</span><span class="pn">);</span> <span class="cm" dir="rtl">// מציאת הקוד הסודי בלבד</span><span class="spacer"></span><kbd>Ctrl+3</kbd></span>
        </button>
      </div>

      <section class="panel">
        <div class="panel-head">
          <div class="ptabs"><span class="ptab on">Output</span><span class="ptab">Terminal</span></div>
          <div class="chips">
            <span class="chip ok" id="chipOk">&#10003; <b id="cOk">0</b></span>
            <span class="chip err" id="chipErr">&#10007; <b id="cErr">0</b></span>
            <button class="ibtn" onclick="clearLog()" title="Ctrl+L">clear</button>
          </div>
        </div>
        <div class="term" id="term"></div>
      </section>
    </main>
  </div>

  <footer class="status" id="status">
    <div class="grp">
      <span class="si"><span class="pulse"></span><span id="stText">ready</span></span>
      <span class="si" id="stPath">no source</span>
    </div>
    <div class="grp">
      <span class="si">localhost:3939</span>
      <span class="si">UTF-8</span>
      <span class="si">RTL</span>
    </div>
  </footer>
</div>

<div class="palette" id="palette" onclick="if(event.target===this)closePalette()">
  <div class="pbox">
    <input id="pInput" placeholder="הקלידו פקודה..." autocomplete="off" spellcheck="false">
    <ul class="plist" id="pList"></ul>
  </div>
</div>

<script>
  var $ = function (id) { return document.getElementById(id); };
  var SEP = String.fromCharCode(92);
  var cur = '';
  var running = false;
  var stats = { ok: 0, err: 0 };

  var ICON_DIR = '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M3 7.5A2.5 2.5 0 0 1 5.5 5H9l2 2.5h7.5A2.5 2.5 0 0 1 21 10v7.5a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 17.5v-10z" opacity=".9"/></svg>';
  var ICON_ZIP = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="3"/><path d="M10 9v6l5-3-5-3z" fill="currentColor"/></svg>';
  var ICON_FILE = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5z"/><path d="M14 3v5h5"/></svg>';
  var ICON_UP = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 19V5M5 12l7-7 7 7"/></svg>';

  function escH(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
  function ts() {
    var d = new Date();
    return [d.getHours(), d.getMinutes(), d.getSeconds()].map(function (n) { return String(n).padStart(2, '0'); }).join(':');
  }
  function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
  function fmtSize(n) {
    if (n > 1073741824) return (n / 1073741824).toFixed(1) + 'G';
    if (n > 1048576) return (n / 1048576).toFixed(1) + 'M';
    if (n > 1024) return Math.round(n / 1024) + 'K';
    return n + 'B';
  }

  function switchView() { try { localStorage.setItem("clipsView", "clean"); } catch (e) {} location.href = "/clean"; }

  /* ---------- סייר ---------- */
  function toggleExplorer() {
    var ex = $('explorer');
    ex.classList.toggle('hide');
    $('actExplorer').classList.toggle('on', !ex.classList.contains('hide'));
  }
  function selectCurrent() { if (cur) { $('pathInput').value = cur; updateStatusPath(); flash($('pathInput')); } }
  function flash(el) { el.animate([{ background: 'rgba(195,232,141,.35)' }, { background: 'rgba(195,232,141,.045)' }], { duration: 700 }); }
  function updateStatusPath() { var v = $('pathInput').value.trim(); $('stPath').textContent = v || 'no source'; }

  async function loadDrives() {
    try {
      var drives = await (await fetch('/api/drives')).json();
      var el = $('drives'); el.innerHTML = '';
      drives.forEach(function (d) {
        var b = document.createElement('button');
        b.className = 'drive'; b.textContent = d.name;
        b.addEventListener('click', function () { loadDir(d.path); });
        el.appendChild(b);
      });
    } catch (e) {}
  }

  async function loadDir(p) {
    var data;
    try { data = await (await fetch('/api/browse?path=' + encodeURIComponent(p || ''))).json(); } catch (e) { return; }
    if (data.error) return;
    cur = data.current;
    $('crumbs').textContent = data.current;
    $('crumbs').title = data.current;
    $('filterInput').value = '';
    var tree = $('tree'); tree.innerHTML = '';
    var sel = $('pathInput').value.trim();

    if (data.parent) {
      var up = document.createElement('div');
      up.className = 'node dir';
      up.innerHTML = ICON_UP + '<span class="nm">..</span>';
      up.addEventListener('click', function () { loadDir(data.parent); });
      tree.appendChild(up);
    }
    data.items.forEach(function (item) {
      var full = data.current + ((data.current.endsWith(SEP) || data.current.endsWith('/')) ? '' : (data.current.indexOf(SEP) >= 0 ? SEP : '/')) + item.name;
      var n = document.createElement('div');
      n.className = 'node ' + (item.isDir ? 'dir' : item.isZip ? 'zip' : 'file');
      n.dataset.name = item.name.toLowerCase();
      if (full === sel) n.classList.add('sel');
      n.innerHTML = (item.isDir ? ICON_DIR : item.isZip ? ICON_ZIP : ICON_FILE) +
        '<span class="nm">' + escH(item.name) + '</span>' + (item.isDir ? '' : '<span class="sz">' + fmtSize(item.size) + '</span>');
      if (item.isDir) n.addEventListener('click', function () { loadDir(full); });
      else if (item.isZip) n.addEventListener('click', function () {
        $('pathInput').value = full; updateStatusPath(); flash($('pathInput'));
        tree.querySelectorAll('.node.sel').forEach(function (x) { x.classList.remove('sel'); });
        n.classList.add('sel');
      });
      tree.appendChild(n);
    });
    tree.scrollTop = 0;
  }

  $('filterInput').addEventListener('input', function () {
    var q = this.value.trim().toLowerCase();
    $('tree').querySelectorAll('.node').forEach(function (n) {
      if (!n.dataset.name) return;
      n.style.display = (!q || n.dataset.name.indexOf(q) >= 0) ? '' : 'none';
    });
  });
  $('pathInput').addEventListener('input', updateStatusPath);

  /* ---------- קוד סודי ---------- */
  var otps = Array.prototype.slice.call(document.querySelectorAll('.otp'));
  function getSecret() { return otps.map(function (o) { return o.value; }).join(''); }
  otps.forEach(function (el, i) {
    el.addEventListener('input', function () {
      el.value = el.value.replace(/[^0-9]/g, '').slice(-1);
      el.classList.toggle('filled', !!el.value);
      if (el.value && otps[i + 1]) otps[i + 1].focus();
    });
    el.addEventListener('keydown', function (e) {
      if (e.key === 'Backspace' && !el.value && otps[i - 1]) { otps[i - 1].focus(); otps[i - 1].value = ''; otps[i - 1].classList.remove('filled'); }
      if (e.key === 'ArrowLeft' && otps[i - 1]) otps[i - 1].focus();
      if (e.key === 'ArrowRight' && otps[i + 1]) otps[i + 1].focus();
    });
    el.addEventListener('paste', function (e) {
      var t = (e.clipboardData || window.clipboardData).getData('text').replace(/[^0-9]/g, '').slice(0, 4);
      if (!t) return;
      e.preventDefault();
      otps.forEach(function (o, k) { o.value = t[k] || ''; o.classList.toggle('filled', !!o.value); });
      (otps[Math.min(t.length, 3)]).focus();
    });
  });

  /* ---------- יומן ---------- */
  var term = $('term');
  var promptEl = document.createElement('div');
  promptEl.className = 'prompt';
  promptEl.innerHTML = '<span class="pm">$</span><span class="caret"></span>';

  function emptyNote() {
    if (!term.querySelector('.ll')) {
      var n = term.querySelector('.idle-note');
      if (!n) { n = document.createElement('div'); n.className = 'idle-note'; n.textContent = 'ממתין לפקודה...'; term.insertBefore(n, promptEl); }
    }
  }
  function dropNote() { var n = term.querySelector('.idle-note'); if (n) n.remove(); }

  function pushLine(cls, tag, msg) {
    dropNote();
    var div = document.createElement('div');
    div.className = 'll ' + cls;
    div.innerHTML = '<span class="t">' + ts() + '</span><span class="tag">' + tag + '</span><span class="m">' + escH(msg) + '</span>';
    term.insertBefore(div, promptEl);
    term.scrollTop = term.scrollHeight;
    return div;
  }
  function addLog(type, msg) {
    var tag = { info: 'INFO', success: ' OK ', error: 'ERR ', warn: 'WARN' }[type] || 'INFO';
    pushLine(type, tag.trim(), msg);
    if (type === 'success') stats.ok++;
    if (type === 'error') stats.err++;
    updateChips();
  }
  function addCmd(action, src, out, code) {
    dropNote();
    var div = document.createElement('div');
    div.className = 'll cmd';
    var html = '<span class="t">' + ts() + '</span><span class="tag"></span><span class="m"><span class="pm">$</span> clips ' + escH(action) + ' <span class="qs">"' + escH(src) + '"</span>';
    if (out) html += ' <span class="flag">--out</span> <span class="qs">"' + escH(out) + '"</span>';
    if (code) html += ' <span class="flag">--code</span> <span class="qs">' + escH(code) + '</span>';
    div.innerHTML = html + '</span>';
    term.insertBefore(div, promptEl);
    term.scrollTop = term.scrollHeight;
  }
  function addSummary(type, text) {
    dropNote();
    var div = document.createElement('div');
    div.className = 'll sum ' + type;
    div.innerHTML = '<span class="t">' + ts() + '</span><span class="tag">' + (type === 'success' ? '&#10003;' : type === 'warn' ? '!' : '&#10007;') + '</span><span class="m">' + escH(text) + '</span>';
    term.insertBefore(div, promptEl);
    term.scrollTop = term.scrollHeight;
  }
  function clearLog() {
    term.querySelectorAll('.ll, .idle-note').forEach(function (n) { n.remove(); });
    stats.ok = 0; stats.err = 0; updateChips(); emptyNote();
  }
  function updateChips() {
    $('cOk').textContent = stats.ok; $('cErr').textContent = stats.err;
    $('chipOk').classList.toggle('has', stats.ok > 0);
    $('chipErr').classList.toggle('has', stats.err > 0);
  }

  /* ---------- הרצה ---------- */
  function setRunning(on) {
    running = on;
    $('progress').classList.toggle('on', on);
    $('status').classList.toggle('busy', on);
    $('stText').textContent = on ? 'running...' : 'ready';
    document.querySelectorAll('.runrow').forEach(function (b) { b.disabled = on; });
  }

  async function run(action) {
    if (running) return;
    var sourcePath = $('pathInput').value.trim();
    if (!sourcePath) {
      pushLine('error', 'ERR', 'לא נבחר נתיב. בחרו קובץ או תיקייה בסייר, או הקלידו נתיב בשורה 4');
      stats.err++; updateChips();
      var pi = $('pathInput'); pi.focus();
      pi.animate([{ transform: 'translateX(0)' }, { transform: 'translateX(-6px)' }, { transform: 'translateX(6px)' }, { transform: 'translateX(0)' }], { duration: 300 });
      return;
    }
    var outDir = $('outInput').value.trim();
    var secret = getSecret();
    var names = { restore: 'restore', import: 'import', crack: 'crack' };
    setRunning(true);
    addCmd(names[action], sourcePath, outDir, secret);
    var t0 = performance.now();
    try {
      var r = await fetch('/api/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: action, sourcePath: sourcePath, outDir: outDir, secret: secret })
      });
      var data = await r.json();
      var step = Math.max(12, Math.min(90, Math.floor(2600 / Math.max(1, data.log.length))));
      for (var i = 0; i < data.log.length; i++) { addLog(data.log[i].type, data.log[i].msg); await sleep(step); }
      var ok = data.result.ok, total = data.result.total;
      var sumType = ok === total && total > 0 ? 'success' : ok > 0 ? 'warn' : 'error';
      var word = { restore: 'שוחזרו', import: 'נוספו', crack: 'פוצחו' }[action];
      var secs = ((performance.now() - t0) / 1000).toFixed(1);
      addSummary(sumType, ok + ' מתוך ' + total + ' ' + word + '  ·  ' + secs + 's');
      if (action === 'import' && ok > 0) pushLine('hint', 'TIP', 'סגרו ופתחו מחדש את קליפס כדי לראות את הסרטונים');
    } catch (e) {
      addLog('error', 'שגיאה: ' + e.message);
    }
    setRunning(false);
  }

  /* ---------- פלטת פקודות ---------- */
  var commands = [
    { s: 'f', l: 'שחזור לקובצי mp4', k: 'Ctrl+1', fn: function () { run('restore'); } },
    { s: 'f', l: 'הכנסה לקליפס', k: 'Ctrl+2', fn: function () { run('import'); } },
    { s: 'f', l: 'פיצוח קודים', k: 'Ctrl+3', fn: function () { run('crack'); } },
    { s: '#', l: 'מעבר לתצוגה נקייה', k: '', fn: switchView },
    { s: '#', l: 'הצגה / הסתרה של הסייר', k: 'Ctrl+B', fn: toggleExplorer },
    { s: '#', l: 'ניקוי היומן', k: 'Ctrl+L', fn: clearLog },
    { s: '#', l: 'בחירת התיקייה הנוכחית כמקור', k: '', fn: selectCurrent }
  ];
  var pSel = 0, pShown = commands;
  function renderPalette() {
    var q = $('pInput').value.trim().toLowerCase();
    pShown = commands.filter(function (c) { return !q || c.l.toLowerCase().indexOf(q) >= 0; });
    if (pSel >= pShown.length) pSel = 0;
    var ul = $('pList'); ul.innerHTML = '';
    if (!pShown.length) { ul.innerHTML = '<div class="pempty">אין תוצאות</div>'; return; }
    pShown.forEach(function (c, i) {
      var li = document.createElement('li');
      li.className = 'pitem' + (i === pSel ? ' on' : '');
      li.innerHTML = '<span class="pl"><span class="s">&gt;</span><span>' + escH(c.l) + '</span></span>' + (c.k ? '<kbd>' + c.k + '</kbd>' : '');
      li.addEventListener('click', function () { closePalette(); c.fn(); });
      li.addEventListener('mousemove', function () { pSel = i; renderPalette(); });
      ul.appendChild(li);
    });
  }
  function openPalette() { $('palette').classList.add('open'); $('pInput').value = ''; pSel = 0; renderPalette(); $('pInput').focus(); }
  function closePalette() { $('palette').classList.remove('open'); }
  $('pInput').addEventListener('input', function () { pSel = 0; renderPalette(); });
  $('pInput').addEventListener('keydown', function (e) {
    if (e.key === 'ArrowDown') { pSel = (pSel + 1) % Math.max(1, pShown.length); renderPalette(); e.preventDefault(); }
    else if (e.key === 'ArrowUp') { pSel = (pSel - 1 + pShown.length) % Math.max(1, pShown.length); renderPalette(); e.preventDefault(); }
    else if (e.key === 'Enter') { var c = pShown[pSel]; closePalette(); if (c) c.fn(); }
    else if (e.key === 'Escape') closePalette();
  });

  /* ---------- קיצורים ---------- */
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') closePalette();
    if (!(e.ctrlKey || e.metaKey)) return;
    var k = e.key.toLowerCase();
    if (k === 'k') { e.preventDefault(); openPalette(); }
    else if (k === 'b') { e.preventDefault(); toggleExplorer(); }
    else if (k === 'l') { e.preventDefault(); clearLog(); }
    else if (k === '1') { e.preventDefault(); run('restore'); }
    else if (k === '2') { e.preventDefault(); run('import'); }
    else if (k === '3') { e.preventDefault(); run('crack'); }
  });

  /* ---------- פתיחה ---------- */
  term.appendChild(promptEl);
  emptyNote();
  loadDrives();
  loadDir('');
  if (window.innerWidth <= 900) { $('explorer').classList.add('hide'); $('actExplorer').classList.remove('on'); }
  pushLine('info', 'INFO', 'Clips Tool מוכן. בחרו מקור בסייר ולחצו על פעולה');
</script>
</body>
</html>`;

const HTML_CLEAN = `<!DOCTYPE html>
<html lang="he" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Clips</title>
<style>
  :root {
    --bg: #f2f4f8;
    --card: #ffffff;
    --line: #e2e6ee;
    --line2: #cdd3df;
    --ink: #1b2231;
    --soft: #566074;
    --mute: #8b94a7;
    --acc: #3456e0;
    --acc2: #2845c4;
    --accbg: #eaeffe;
    --ok: #1d9a60;
    --okbg: #e6f6ee;
    --err: #d3433b;
    --errbg: #fdeceb;
    --warn: #b9800f;
    --warnbg: #fdf3dc;
    --ui: 'Segoe UI Variable Text', 'Segoe UI', 'Heebo', Tahoma, sans-serif;
  }
  * { margin: 0; padding: 0; box-sizing: border-box; }
  html, body { height: 100%; }
  body { font-family: var(--ui); font-size: 14px; background: var(--bg); color: var(--ink); display: flex; flex-direction: column; -webkit-font-smoothing: antialiased; }
  button { font-family: inherit; font-size: inherit; color: inherit; }
  ::selection { background: var(--accbg); }
  ::-webkit-scrollbar { width: 10px; }
  ::-webkit-scrollbar-thumb { background: #cfd5e1; border-radius: 10px; border: 3px solid transparent; background-clip: content-box; }

  /* ---------- כותרת ---------- */
  .appbar { height: 56px; flex-shrink: 0; background: var(--card); border-bottom: 1px solid var(--line); display: flex; align-items: center; justify-content: space-between; padding: 0 24px; position: relative; }
  .brand { display: flex; align-items: center; gap: 12px; }
  .logo { width: 32px; height: 32px; border-radius: 9px; background: linear-gradient(145deg, #4a6cf0, #2b45c2); display: grid; place-items: center; box-shadow: 0 2px 6px rgba(52,86,224,.35); }
  .logo svg { width: 16px; height: 16px; color: #fff; }
  .brand b { font-size: 16px; font-weight: 600; letter-spacing: .01em; }
  .brand span { font-size: 12.5px; color: var(--mute); margin-right: 2px; }
  .ghost { background: none; border: 1px solid var(--line); border-radius: 8px; padding: 6px 13px; cursor: pointer; color: var(--soft); font-size: 13px; transition: all .15s; }
  .ghost:hover { background: #f5f7fb; border-color: var(--line2); color: var(--ink); }
  .bar { position: absolute; bottom: -1px; left: 0; right: 0; height: 2px; overflow: hidden; opacity: 0; transition: opacity .2s; }
  .bar.on { opacity: 1; }
  .bar::after { content: ''; position: absolute; top: 0; bottom: 0; width: 30%; background: var(--acc); animation: slide 1.1s ease-in-out infinite; border-radius: 2px; }
  @keyframes slide { from { right: -35%; } to { right: 105%; } }

  /* ---------- תוכן ---------- */
  .content { flex: 1; overflow-y: auto; padding: 24px; }
  .wrap { max-width: 860px; margin: 0 auto; display: grid; gap: 16px; }
  .card { background: var(--card); border: 1px solid var(--line); border-radius: 14px; box-shadow: 0 1px 2px rgba(20,30,60,.04); }
  .card-h { display: flex; align-items: center; justify-content: space-between; padding: 16px 20px 0; }
  .card-h h2 { font-size: 13px; font-weight: 600; color: var(--soft); }
  .card-b { padding: 14px 20px 20px; }

  .field-row { display: flex; gap: 10px; }
  .inp { flex: 1; min-width: 0; height: 42px; border: 1px solid var(--line2); border-radius: 10px; padding: 0 14px; font-family: var(--ui); font-size: 14px; color: var(--ink); background: #fff; outline: none; direction: ltr; text-align: left; transition: border-color .15s, box-shadow .15s; }
  .inp::placeholder { color: #a7afbf; direction: rtl; }
  .inp:focus { border-color: var(--acc); box-shadow: 0 0 0 3px rgba(52,86,224,.14); }
  .inp.bad { border-color: var(--err); box-shadow: 0 0 0 3px rgba(211,67,59,.12); }
  .btn { height: 42px; padding: 0 18px; border-radius: 10px; border: 1px solid var(--line2); background: #fff; cursor: pointer; font-weight: 500; display: inline-flex; align-items: center; gap: 8px; transition: all .15s; white-space: nowrap; }
  .btn svg { width: 16px; height: 16px; color: var(--soft); }
  .btn:hover { background: #f5f7fb; border-color: #b9c1d1; }
  .btn.primary { background: var(--acc); border-color: var(--acc); color: #fff; }
  .btn.primary:hover { background: var(--acc2); }
  .hint { min-height: 18px; margin-top: 8px; font-size: 12.5px; color: var(--err); }

  .adv-toggle { background: none; border: none; cursor: pointer; color: var(--acc); font-size: 13px; padding: 2px 0; display: inline-flex; align-items: center; gap: 6px; margin-top: 4px; }
  .adv-toggle svg { width: 12px; height: 12px; transition: transform .2s; }
  .adv-toggle.open svg { transform: rotate(180deg); }
  .adv { display: none; margin-top: 14px; padding-top: 16px; border-top: 1px dashed var(--line); gap: 16px; grid-template-columns: 1fr auto; align-items: end; }
  .adv.open { display: grid; }
  .adv label { display: block; font-size: 12.5px; color: var(--soft); margin-bottom: 6px; }
  .otps { display: flex; gap: 6px; direction: ltr; }
  .otp { width: 40px; height: 42px; text-align: center; border: 1px solid var(--line2); border-radius: 10px; font-family: var(--ui); font-size: 18px; font-weight: 600; color: var(--ink); outline: none; transition: all .15s; }
  .otp:focus { border-color: var(--acc); box-shadow: 0 0 0 3px rgba(52,86,224,.14); }
  .otp.filled { background: var(--accbg); border-color: #b6c4fa; }
  .adv .sub { grid-column: 1 / -1; font-size: 12px; color: var(--mute); margin-top: -6px; }

  /* ---------- פעולות ---------- */
  .acts { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }
  .act { all: unset; box-sizing: border-box; cursor: pointer; border: 1px solid var(--line); border-radius: 12px; padding: 16px; display: flex; flex-direction: column; gap: 12px; transition: all .18s; background: #fff; position: relative; }
  .act:hover { border-color: var(--acc); box-shadow: 0 6px 18px -8px rgba(52,86,224,.35); transform: translateY(-1px); }
  .act:active { transform: none; }
  .act:focus-visible { outline: 2px solid var(--acc); outline-offset: 2px; }
  .act .ic { width: 38px; height: 38px; border-radius: 10px; background: var(--accbg); color: var(--acc); display: grid; place-items: center; }
  .act .ic svg { width: 19px; height: 19px; }
  .act .t { font-weight: 600; font-size: 14.5px; }
  .act .d { font-size: 12.5px; color: var(--soft); line-height: 1.5; margin-top: 3px; }
  .act[disabled] { opacity: .5; pointer-events: none; }
  .act.busy { opacity: 1; border-color: var(--acc); }
  .act.busy .ic svg { display: none; }
  .act.busy .ic::after { content: ''; width: 18px; height: 18px; border-radius: 50%; border: 2px solid #b6c4fa; border-top-color: var(--acc); animation: spin .8s linear infinite; }
  @keyframes spin { to { transform: rotate(360deg); } }

  /* ---------- יומן ---------- */
  .chips { display: flex; gap: 6px; align-items: center; }
  .chip { font-size: 12px; padding: 2px 10px; border-radius: 20px; background: #f1f3f8; color: var(--mute); font-variant-numeric: tabular-nums; }
  .chip.ok.has { background: var(--okbg); color: var(--ok); }
  .chip.err.has { background: var(--errbg); color: var(--err); }
  .link { background: none; border: none; cursor: pointer; color: var(--mute); font-size: 12.5px; padding: 3px 8px; border-radius: 6px; }
  .link:hover { background: #f1f3f8; color: var(--ink); }
  .log { max-height: 270px; min-height: 130px; overflow-y: auto; padding: 6px 8px 10px; }
  .empty { height: 114px; display: grid; place-items: center; color: var(--mute); font-size: 13px; }
  .res { display: grid; grid-template-columns: 22px 1fr auto; gap: 10px; align-items: center; padding: 8px 12px; border-radius: 8px; font-size: 13.5px; animation: pop .25s both; }
  .res:hover { background: #f7f8fb; }
  @keyframes pop { from { opacity: 0; transform: translateY(4px); } to { opacity: 1; transform: none; } }
  .res .st { width: 18px; height: 18px; border-radius: 50%; display: grid; place-items: center; font-size: 10px; font-weight: 700; background: #eef0f5; color: var(--mute); }
  .res.success .st { background: var(--okbg); color: var(--ok); }
  .res.error .st { background: var(--errbg); color: var(--err); }
  .res.warn .st { background: var(--warnbg); color: var(--warn); }
  .res.info { color: var(--soft); }
  .res .m { unicode-bidi: plaintext; word-break: break-word; }
  .res .tm { font-size: 11.5px; color: var(--mute); font-variant-numeric: tabular-nums; }
  .res.sum { margin: 6px 4px 2px; padding: 11px 14px; font-weight: 600; border: 1px solid var(--line); }
  .res.sum.success { background: var(--okbg); border-color: #bfe6d1; color: #14724a; }
  .res.sum.warn { background: var(--warnbg); border-color: #f0dba4; color: #8a600a; }
  .res.sum.error { background: var(--errbg); border-color: #f4c6c3; color: #a8322b; }
  .res.tip { color: var(--acc); }

  /* ---------- סטטוס ---------- */
  .status { height: 30px; flex-shrink: 0; background: var(--card); border-top: 1px solid var(--line); display: flex; align-items: center; justify-content: space-between; padding: 0 20px; font-size: 12px; color: var(--mute); }
  .st-l { display: flex; align-items: center; gap: 8px; }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--ok); }
  .busy-s .dot { background: var(--warn); animation: pl .9s ease-in-out infinite; }
  @keyframes pl { 50% { opacity: .3; } }
  .st-path { direction: ltr; max-width: 50vw; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

  /* ---------- חלון בחירה ---------- */
  .back { position: fixed; inset: 0; z-index: 50; background: rgba(20,28,48,.38); backdrop-filter: blur(3px); display: none; align-items: center; justify-content: center; padding: 20px; }
  .back.open { display: flex; animation: fade .18s both; }
  @keyframes fade { from { opacity: 0; } to { opacity: 1; } }
  .sheet { width: min(580px, 100%); height: min(560px, 88vh); background: #fff; border-radius: 14px; box-shadow: 0 30px 80px -20px rgba(10,20,50,.5); display: flex; flex-direction: column; overflow: hidden; animation: pop .25s both; }
  .sh-head { display: flex; align-items: center; justify-content: space-between; padding: 16px 20px; border-bottom: 1px solid var(--line); }
  .sh-head h3 { font-size: 15px; font-weight: 600; }
  .x { background: none; border: none; cursor: pointer; width: 30px; height: 30px; border-radius: 8px; color: var(--mute); font-size: 18px; line-height: 1; }
  .x:hover { background: #f1f3f8; color: var(--ink); }
  .sh-bar { padding: 10px 20px; background: #f7f8fb; border-bottom: 1px solid var(--line); display: flex; gap: 10px; align-items: center; }
  .path { flex: 1; direction: ltr; text-align: left; font-size: 12.5px; color: var(--soft); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .drv { display: flex; gap: 6px; }
  .drv button { border: 1px solid var(--line2); background: #fff; border-radius: 6px; padding: 2px 9px; font-size: 12px; cursor: pointer; direction: ltr; color: var(--soft); }
  .drv button:hover { border-color: var(--acc); color: var(--acc); }
  .list { flex: 1; overflow-y: auto; padding: 6px 8px; }
  .it { display: flex; align-items: center; gap: 12px; padding: 8px 12px; border-radius: 8px; cursor: pointer; direction: ltr; text-align: left; font-size: 13.5px; }
  .it:hover { background: #f3f5fa; }
  .it svg { width: 18px; height: 18px; flex-shrink: 0; color: #e0a83a; }
  .it.zip svg { color: var(--acc); }
  .it.file { color: #b3bacb; cursor: default; } .it.file svg { color: #cdd3df; } .it.file:hover { background: none; }
  .it.up svg { color: var(--mute); }
  .it .n { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .sh-foot { padding: 14px 20px; border-top: 1px solid var(--line); display: flex; justify-content: flex-end; gap: 10px; }

  @media (max-width: 680px) {
    .acts { grid-template-columns: 1fr; }
    .act { flex-direction: row; align-items: center; }
    .content { padding: 14px; }
    .adv { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>

<header class="appbar">
  <div class="brand">
    <div class="logo"><svg viewBox="0 0 24 24" fill="currentColor"><path d="M8 5v14l11-7L8 5z"/></svg></div>
    <b>Clips</b><span>שחזור והכנסת סרטונים</span>
  </div>
  <button class="ghost" onclick="switchView()">מצב מפתחים</button>
  <div class="bar" id="bar"></div>
</header>

<main class="content">
  <div class="wrap">

    <section class="card">
      <div class="card-h"><h2>קבצים</h2></div>
      <div class="card-b">
        <div class="field-row">
          <input class="inp" id="pathInput" placeholder="נתיב לתיקייה או לקובץ zip" autocomplete="off" spellcheck="false">
          <button class="btn" onclick="openSheet()">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7.5A2.5 2.5 0 0 1 5.5 5H9l2 2.5h7.5A2.5 2.5 0 0 1 21 10v7.5a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 17.5v-10z"/></svg>
            עיון...
          </button>
        </div>
        <div class="hint" id="hint"></div>
        <button class="adv-toggle" id="advBtn" onclick="toggleAdv()">
          <span>אפשרויות מתקדמות</span>
          <svg viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M2 4.5l4 4 4-4"/></svg>
        </button>
        <div class="adv" id="adv">
          <div>
            <label>תיקיית יעד</label>
            <input class="inp" id="outInput" style="width:100%" placeholder="ברירת מחדל: ליד הקבצים" autocomplete="off" spellcheck="false">
          </div>
          <div>
            <label>קוד סודי</label>
            <div class="otps">
              <input class="otp" maxlength="1" inputmode="numeric"><input class="otp" maxlength="1" inputmode="numeric"><input class="otp" maxlength="1" inputmode="numeric"><input class="otp" maxlength="1" inputmode="numeric">
            </div>
          </div>
          <div class="sub">אם הקוד ידוע, התהליך מהיר יותר. אחרת הוא יימצא אוטומטית.</div>
        </div>
      </div>
    </section>

    <section class="card">
      <div class="card-h"><h2>פעולות</h2></div>
      <div class="card-b">
        <div class="acts">
          <button class="act" id="a-restore" onclick="run('restore')">
            <span class="ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="3"/><path d="M10 9v6l5-3-5-3z" fill="currentColor"/></svg></span>
            <span><span class="t">שחזור</span><span class="d" style="display:block">המרה לקובצי mp4 שאפשר לנגן בכל נגן</span></span>
          </button>
          <button class="act" id="a-import" onclick="run('import')">
            <span class="ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v11M7.5 10.5L12 15l4.5-4.5M5 19h14"/></svg></span>
            <span><span class="t">הכנסה לקליפס</span><span class="d" style="display:block">הוספה לרשימת הסרטונים של התוכנה</span></span>
          </button>
          <button class="act" id="a-crack" onclick="run('crack')">
            <span class="ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"/><path d="M11 12l8-8M16 7l3 3M14 9l2 2"/></svg></span>
            <span><span class="t">פיצוח קודים</span><span class="d" style="display:block">מציאת הקוד הסודי בלבד, בלי המרה</span></span>
          </button>
        </div>
      </div>
    </section>

    <section class="card">
      <div class="card-h">
        <h2>יומן פעולות</h2>
        <div class="chips">
          <span class="chip ok" id="chipOk">הצלחות <b id="cOk">0</b></span>
          <span class="chip err" id="chipErr">שגיאות <b id="cErr">0</b></span>
          <button class="link" onclick="clearLog()">ניקוי</button>
        </div>
      </div>
      <div class="log" id="log"><div class="empty" id="empty">אין פעולות עדיין</div></div>
    </section>

  </div>
</main>

<footer class="status" id="status">
  <div class="st-l"><span class="dot"></span><span id="stText">מוכן</span></div>
  <div class="st-path" id="stPath"></div>
</footer>

<div class="back" id="sheetBack" onclick="if(event.target===this)closeSheet()">
  <div class="sheet">
    <div class="sh-head"><h3>בחירת קובץ או תיקייה</h3><button class="x" onclick="closeSheet()">&times;</button></div>
    <div class="sh-bar"><div class="path" id="shPath"></div><div class="drv" id="drv"></div></div>
    <div class="list" id="list"></div>
    <div class="sh-foot">
      <button class="btn" onclick="closeSheet()">ביטול</button>
      <button class="btn primary" onclick="useFolder()">בחירת התיקייה הנוכחית</button>
    </div>
  </div>
</div>

<script>
  var $ = function (id) { return document.getElementById(id); };
  var SEP = String.fromCharCode(92);
  var cur = '';
  var running = false;
  var stats = { ok: 0, err: 0 };

  var I_DIR = '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M3 7.5A2.5 2.5 0 0 1 5.5 5H9l2 2.5h7.5A2.5 2.5 0 0 1 21 10v7.5a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 17.5v-10z"/></svg>';
  var I_ZIP = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="3"/><path d="M10 9v6l5-3-5-3z" fill="currentColor"/></svg>';
  var I_FILE = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5z"/><path d="M14 3v5h5"/></svg>';
  var I_UP = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 19V5M5 12l7-7 7 7"/></svg>';

  function escH(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
  function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
  function ts() { var d = new Date(); return [d.getHours(), d.getMinutes(), d.getSeconds()].map(function (n) { return String(n).padStart(2, '0'); }).join(':'); }

  function switchView() { try { localStorage.setItem('clipsView', 'dev'); } catch (e) {} location.href = '/'; }
  function toggleAdv() { $('adv').classList.toggle('open'); $('advBtn').classList.toggle('open'); }
  function syncPath() { $('stPath').textContent = $('pathInput').value.trim(); }

  /* ---------- בחירת מקור ---------- */
  function openSheet() { $('sheetBack').classList.add('open'); loadDrives(); loadDir($('pathInput').value.trim()); }
  function closeSheet() { $('sheetBack').classList.remove('open'); }
  function useFolder() { if (cur) { $('pathInput').value = cur; clearBad(); syncPath(); } closeSheet(); }
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') closeSheet(); });

  async function loadDrives() {
    try {
      var drives = await (await fetch('/api/drives')).json();
      var el = $('drv'); el.innerHTML = '';
      drives.forEach(function (d) {
        var b = document.createElement('button'); b.textContent = d.name;
        b.addEventListener('click', function () { loadDir(d.path); });
        el.appendChild(b);
      });
    } catch (e) {}
  }
  async function loadDir(p) {
    var data;
    try { data = await (await fetch('/api/browse?path=' + encodeURIComponent(p || ''))).json(); } catch (e) { return; }
    if (data.error) { if (p) loadDir(''); return; }
    cur = data.current;
    $('shPath').textContent = data.current;
    var list = $('list'); list.innerHTML = '';
    if (data.parent) {
      var up = document.createElement('div'); up.className = 'it up';
      up.innerHTML = I_UP + '<span class="n">..</span>';
      up.addEventListener('click', function () { loadDir(data.parent); });
      list.appendChild(up);
    }
    data.items.forEach(function (item) {
      var full = data.current + ((data.current.endsWith(SEP) || data.current.endsWith('/')) ? '' : (data.current.indexOf(SEP) >= 0 ? SEP : '/')) + item.name;
      var n = document.createElement('div');
      n.className = 'it ' + (item.isDir ? 'dir' : item.isZip ? 'zip' : 'file');
      n.innerHTML = (item.isDir ? I_DIR : item.isZip ? I_ZIP : I_FILE) + '<span class="n">' + escH(item.name) + '</span>';
      if (item.isDir) n.addEventListener('click', function () { loadDir(full); });
      else if (item.isZip) n.addEventListener('click', function () { $('pathInput').value = full; clearBad(); syncPath(); closeSheet(); });
      list.appendChild(n);
    });
    list.scrollTop = 0;
  }

  /* ---------- קוד סודי ---------- */
  var otps = Array.prototype.slice.call(document.querySelectorAll('.otp'));
  function getSecret() { return otps.map(function (o) { return o.value; }).join(''); }
  otps.forEach(function (el, i) {
    el.addEventListener('input', function () {
      el.value = el.value.replace(/[^0-9]/g, '').slice(-1);
      el.classList.toggle('filled', !!el.value);
      if (el.value && otps[i + 1]) otps[i + 1].focus();
    });
    el.addEventListener('keydown', function (e) {
      if (e.key === 'Backspace' && !el.value && otps[i - 1]) { otps[i - 1].focus(); otps[i - 1].value = ''; otps[i - 1].classList.remove('filled'); }
    });
    el.addEventListener('paste', function (e) {
      var t = (e.clipboardData || window.clipboardData).getData('text').replace(/[^0-9]/g, '').slice(0, 4);
      if (!t) return;
      e.preventDefault();
      otps.forEach(function (o, k) { o.value = t[k] || ''; o.classList.toggle('filled', !!o.value); });
      otps[Math.min(t.length, 3)].focus();
    });
  });

  /* ---------- יומן ---------- */
  function clearBad() { $('pathInput').classList.remove('bad'); $('hint').textContent = ''; }
  $('pathInput').addEventListener('input', function () { clearBad(); syncPath(); });

  function dropEmpty() { var e = $('empty'); if (e) e.remove(); }
  function updateChips() {
    $('cOk').textContent = stats.ok; $('cErr').textContent = stats.err;
    $('chipOk').classList.toggle('has', stats.ok > 0);
    $('chipErr').classList.toggle('has', stats.err > 0);
  }
  function addRes(type, msg, extra) {
    dropEmpty();
    var d = document.createElement('div');
    d.className = 'res ' + type + (extra ? ' ' + extra : '');
    var mark = { success: '&#10003;', error: '&#10005;', warn: '!', info: '&#8226;' }[type] || '&#8226;';
    d.innerHTML = '<span class="st">' + mark + '</span><span class="m">' + escH(msg) + '</span><span class="tm">' + ts() + '</span>';
    $('log').appendChild(d);
    $('log').scrollTop = $('log').scrollHeight;
    if (type === 'success' && !extra) stats.ok++;
    if (type === 'error' && !extra) stats.err++;
    updateChips();
  }
  function clearLog() {
    $('log').innerHTML = '<div class="empty" id="empty">אין פעולות עדיין</div>';
    stats.ok = 0; stats.err = 0; updateChips();
  }

  /* ---------- הרצה ---------- */
  function setRunning(on, action) {
    running = on;
    $('bar').classList.toggle('on', on);
    $('status').classList.toggle('busy-s', on);
    $('stText').textContent = on ? 'מעבד...' : 'מוכן';
    ['restore', 'import', 'crack'].forEach(function (a) {
      var b = $('a-' + a);
      b.classList.toggle('busy', on && a === action);
      b.disabled = on && a !== action;
      b.style.pointerEvents = on ? 'none' : '';
    });
  }

  async function run(action) {
    if (running) return;
    var sourcePath = $('pathInput').value.trim();
    if (!sourcePath) {
      $('pathInput').classList.add('bad');
      $('hint').textContent = 'יש לבחור קובץ או תיקייה לפני ההרצה';
      $('pathInput').focus();
      window.scrollTo(0, 0); document.querySelector('.content').scrollTo({ top: 0, behavior: 'smooth' });
      return;
    }
    var outDir = $('outInput').value.trim();
    var secret = getSecret();
    var title = { restore: 'שחזור', import: 'הכנסה לקליפס', crack: 'פיצוח קודים' }[action];
    setRunning(true, action);
    addRes('info', 'מתחיל: ' + title);
    var t0 = performance.now();
    try {
      var r = await fetch('/api/run', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: action, sourcePath: sourcePath, outDir: outDir, secret: secret })
      });
      var data = await r.json();
      var step = Math.max(10, Math.min(80, Math.floor(2200 / Math.max(1, data.log.length))));
      for (var i = 0; i < data.log.length; i++) { addRes(data.log[i].type, data.log[i].msg); await sleep(step); }
      var ok = data.result.ok, total = data.result.total;
      var word = { restore: 'שוחזרו', import: 'נוספו', crack: 'פוצחו' }[action];
      var kind = ok === total && total > 0 ? 'success' : ok > 0 ? 'warn' : 'error';
      var secs = ((performance.now() - t0) / 1000).toFixed(1);
      addRes(kind, ok + ' מתוך ' + total + ' ' + word + ' (' + secs + ' שניות)', 'sum');
      if (action === 'import' && ok > 0) addRes('info', 'סגרו ופתחו מחדש את קליפס כדי לראות את הסרטונים', 'tip');
    } catch (e) {
      addRes('error', 'שגיאה: ' + e.message);
    }
    setRunning(false, action);
  }
</script>
</body>
</html>`;

// ============================================================
// שרת HTTP
// ============================================================

function parseBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString())); } catch { reject(new Error("bad json")); } });
    req.on("error", reject);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);

  // ממשק ראשי
  if (url.pathname === "/" || url.pathname === "/index.html") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(HTML);
    return;
  }

  // תצוגה נקייה
  if (url.pathname === "/clean") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(HTML_CLEAN);
    return;
  }

  // דפדוף תיקיות
  if (url.pathname === "/api/browse") {
    const p = url.searchParams.get("path") || "";
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify(browsePath(p)));
    return;
  }

  // כוננים
  if (url.pathname === "/api/drives") {
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify(getDrives()));
    return;
  }

  // הרצת פעולה
  if (url.pathname === "/api/run" && req.method === "POST") {
    try {
      const body = await parseBody(req);
      const { action, sourcePath, outDir, secret } = body;
      const logEntries = [];
      const log = (type, msg) => logEntries.push({ type, msg });
      const manualCodes = {};
      let result;

      switch (action) {
        case "restore": result = doRestore(sourcePath, outDir || null, manualCodes, secret || null, log); break;
        case "import": result = doImport(sourcePath, manualCodes, secret || null, log); break;
        case "crack": result = doCrack(sourcePath, log); break;
        default: result = { ok: 0, total: 0 }; log("error", "פקודה לא מוכרת");
      }

      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ log: logEntries, result }));
    } catch (e) {
      res.writeHead(500, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ log: [{ type: "error", msg: e.message }], result: { ok: 0, total: 0 } }));
    }
    return;
  }

  res.writeHead(404); res.end("Not Found");
});

server.listen(PORT, () => {
  const url = `http://localhost:${PORT}`;
  console.log(`\n  Clips Tool פועל בכתובת: ${url}\n`);

  // פתיחת דפדפן אוטומטית
  const cmd = process.platform === "win32" ? `start ${url}`
    : process.platform === "darwin" ? `open ${url}` : `xdg-open ${url}`;
  exec(cmd, () => {});
});
