// שחזור מלא של סרטוני קליפס: פיצוח קוד + שמירה + המרה ל-mp4
// שימוש: node full-restore.js <תיקייה או zip> [--out תיקייה] [--code שם=1234] [--secret 1234]
const fs = require("fs");
const os = require("os");
const path = require("path");
const zlib = require("zlib");
const crypto = require("crypto");
const { spawnSync } = require("child_process");

const ENC_KEY_GENERAL = "C28EA82D";
const MANIFEST_KEY = "55fc05ebf1fe17b4536e5a66c9f5ddf0";
const MANIFEST_IV = "71db96e86220b988";

const dataFile = path.join(process.env.APPDATA || "", "clips", "userdata.json");
const videoRoot = path.join(os.tmpdir(), "Clips", "Video");

// --- zip ---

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
  const start =
    entry.local + 30 + buf.readUInt16LE(entry.local + 26) + buf.readUInt16LE(entry.local + 28);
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

// --- crypto ---

function decryptManifest(data) {
  const decipher = crypto.createDecipheriv(
    "aes-256-cbc",
    Buffer.from(MANIFEST_KEY),
    Buffer.from(MANIFEST_IV)
  );
  return Buffer.concat([decipher.update(Buffer.from(data.toString("utf8"), "hex")), decipher.final()]).toString("utf8");
}

const tagValue = (lines, tag) => {
  const line = lines.find((l) => l.startsWith(tag));
  return line ? line.slice(tag.length) : "";
};

function decryptSegment(data, key, sequence) {
  const iv = Buffer.alloc(16);
  iv.writeUInt32BE(sequence, 12);
  const decipher = crypto.createDecipheriv("aes-128-cbc", key, iv);
  return Buffer.concat([decipher.update(data), decipher.final()]);
}

function secretFits(segData, hex, seq, secret) {
  try {
    const key = Buffer.from(`${ENC_KEY_GENERAL}${hex}${secret}`);
    if (key.length !== 16) return false;
    const iv = Buffer.alloc(16);
    iv.writeUInt32BE(seq, 12);
    const decipher = crypto.createDecipheriv("aes-128-cbc", key, iv);
    const head = decipher.update(segData.subarray(0, Math.min(segData.length, 188 * 20)));
    return head[0] === 0x47 && head.length >= 189 && head[188] === 0x47;
  } catch {
    return false;
  }
}

// --- find secret ---

function codesFromTable(folder) {
  const table = path.join(folder, "locked-files.csv");
  const found = {};
  if (!fs.existsSync(table)) return found;
  for (const [, name, secret] of fs
    .readFileSync(table, "utf8")
    .matchAll(/^"(.*)\.zip",\d+,[^,]*,(\d{4})\r?$/gm)) {
    found[name.replace(/""/g, '"')] = secret;
  }
  return found;
}

function findSecret(lines, segData, name, sourceDir, manualCodes, sharedSecret, userData) {
  const fileId = tagValue(lines, "#EXT-X-DATA:").split("-")[0];
  const hex = [...tagValue(lines, "#EXT-X-HEX:")].reverse().join("");
  const seq = Number(tagValue(lines, "#EXT-X-MEDIA-SEQUENCE:")) || 0;
  if (!fileId || !hex) throw new Error("זה לא קובץ של קליפס");

  const number = name.match(/@(\d+)$/)?.[1];
  const candidates = [
    manualCodes[name],
    number && manualCodes[number],
    sharedSecret,
    codesFromTable(sourceDir)[name],
    ...(userData.clips || []).filter((c) => c.f === fileId).map((c) => String(c.s).padStart(4, "0")).reverse(),
  ].filter(Boolean);

  const known = candidates.find((s) => secretFits(segData, hex, seq, s));
  if (known) return { secret: known, fileId, hex, seq, cracked: false };

  // brute-force
  for (let s = 0; s < 10000; s++) {
    const secret = String(s).padStart(4, "0");
    if (secretFits(segData, hex, seq, secret)) return { secret, fileId, hex, seq, cracked: true };
  }
  throw new Error("לא הצלחתי לפצח את הקוד");
}

// --- restore ---

function freePath(dir, name, ext) {
  let p = path.join(dir, name + ext);
  for (let i = 2; fs.existsSync(p); i++) p = path.join(dir, `${name} (${i})${ext}`);
  return p;
}

function restoreVideo(source, outDir, manualCodes, sharedSecret) {
  const isZip = !fs.statSync(source).isDirectory();
  const name = path.basename(source, path.extname(source));
  const sourceDir = isZip ? path.dirname(path.resolve(source)) : path.resolve(source);

  // read manifest from zip or folder
  const manifestData = isZip ? readFromZip(source, "hls.m3u8") : fs.readFileSync(path.join(source, "hls.m3u8"));
  const lines = decryptManifest(manifestData).split("\n").map((l) => l.trim()).filter(Boolean);
  const segments = lines.filter((l) => !l.startsWith("#")).map((l) => l.split("?")[0].replace(/^\.\//, ""));
  if (!segments.length) throw new Error("רשימת ההשמעה ריקה");

  // read first segment for key testing
  const firstSegData = isZip ? readFromZip(source, segments[0]) : fs.readFileSync(path.join(source, segments[0]));

  // read userdata
  const userData = fs.existsSync(dataFile) ? JSON.parse(fs.readFileSync(dataFile, "utf8")) : { clips: [], recent: [] };

  const { secret, fileId, hex, seq, cracked } = findSecret(
    lines, firstSegData, name, sourceDir, manualCodes, sharedSecret, userData
  );

  // save cracked/new code to userdata.json so Clips recognizes it too
  if (cracked || !userData.clips.some((c) => c.f === fileId && String(c.s) === secret)) {
    userData.clips = (userData.clips || []).filter((c) => c.f !== fileId);
    userData.clips.push({ f: fileId, s: secret });
    if (fs.existsSync(dataFile)) fs.copyFileSync(dataFile, `${dataFile}.bak`);
    fs.mkdirSync(path.dirname(dataFile), { recursive: true });
    fs.writeFileSync(dataFile, JSON.stringify(userData), "utf8");
  }

  // extract zip to temp if needed (for segment access)
  let readSeg;
  if (isZip) {
    const { buf, entries } = readZip(source);
    const entryMap = new Map(entries.map((e) => [e.name.replace(/\\/g, "/"), e]));
    readSeg = (seg) => {
      const entry = entryMap.get(seg);
      if (!entry) throw new Error(`חסר ${seg} ב-zip`);
      return extractEntry(buf, entry);
    };
  } else {
    readSeg = (seg) => fs.readFileSync(path.join(source, seg));
  }

  // decrypt all segments to .ts
  fs.mkdirSync(outDir, { recursive: true });
  const tsPath = freePath(outDir, name, ".ts");
  const key = Buffer.from(`${ENC_KEY_GENERAL}${hex}${secret}`);
  const output = fs.openSync(tsPath, "wx");
  try {
    segments.forEach((seg, i) => {
      fs.writeSync(output, decryptSegment(readSeg(seg), key, seq + i));
    });
  } catch (err) {
    fs.closeSync(output);
    fs.unlinkSync(tsPath);
    throw err;
  }
  fs.closeSync(output);

  // convert to mp4 if ffmpeg available
  const mp4Path = freePath(outDir, name, ".mp4");
  const result = spawnSync(
    "ffmpeg",
    ["-v", "error", "-n", "-i", tsPath, "-c", "copy", "-movflags", "+faststart", mp4Path],
    { windowsHide: true }
  );
  if (result.status === 0) {
    fs.unlinkSync(tsPath);
    return { path: mp4Path, secret, cracked };
  }
  fs.rmSync(mp4Path, { force: true });
  return { path: tsPath, secret, cracked };
}

// --- CLI ---

const args = process.argv.slice(2);
const manualCodes = {};
let sharedSecret;
let outDir;
const sources = [];

for (let i = 0; i < args.length; i++) {
  if (args[i] === "--out") outDir = args[++i];
  else if (args[i] === "--secret") sharedSecret = args[++i];
  else if (args[i] === "--code") {
    const [key, value] = String(args[++i]).split(/=(?=\d{4}$)/);
    if (!value) { console.error(`--code צריך להיות בצורה שם=1234`); process.exit(2); }
    manualCodes[key.replace(/\.zip$/i, "")] = value;
  } else sources.push(args[i]);
}

if (!sources.length) { console.error("שימוש: node full-restore.js <תיקייה או zip> [--out תיקייה]"); process.exit(2); }

function findZips(source) {
  if (!fs.existsSync(source)) { console.error(`לא נמצא: ${source}`); process.exit(1); }
  if (!fs.statSync(source).isDirectory()) return [source];
  return fs.readdirSync(source)
    .filter((n) => /\.zip$/i.test(n))
    .sort((a, b) => a.localeCompare(b, "he", { numeric: true }))
    .map((n) => path.join(source, n));
}

const zips = sources.flatMap(findZips);
if (!zips.length) { console.error("אין קובצי zip"); process.exit(1); }

let ok = 0;
for (const zip of zips) {
  const name = path.basename(zip, path.extname(zip));
  const target = outDir || path.dirname(path.resolve(zip));
  try {
    const result = restoreVideo(zip, target, manualCodes, sharedSecret);
    const note = result.cracked ? " (קוד פוצח)" : "";
    console.log(`OK | ${name} | ${result.path}${note}`);
    ok++;
  } catch (err) {
    console.log(`FAIL | ${name} | ${err.message}`);
  }
}
console.log(`שוחזרו ${ok} מתוך ${zips.length}`);
process.exit(ok === zips.length ? 0 : 1);
