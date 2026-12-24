// Builds dist/memocypher-reader.html, a single file that also works offline and from a folder.
// The code is bundled into it, because browsers load no modules from file://. The policy lets
// the page run only the script and the style built here, and connect to nothing.
import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const ICON = "../memocypher/gui/assets/memocypher-256.png";
const PACKAGE = /^node_modules\/((?:@[^/]+\/)?[^/]+)\//;

const { outputFiles, metafile } = await build({
  absWorkingDir: fileURLToPath(new URL(".", import.meta.url)),
  entryPoints: ["src/main.js"],
  bundle: true,
  minify: true,
  target: "es2020",
  legalComments: "none",
  metafile: true,
  write: false,
});
const script = outputFiles[0].text;
if (/<\/script|<!--/i.test(script)) throw new Error("The script would end inside the page.");
const style = await read("src/page.css");
const policy = [
  "default-src 'none'",
  `script-src ${hash(script)}`,
  `style-src ${hash(style)}`,
  "img-src data:",
  "worker-src blob:",
  "base-uri 'none'",
  "form-action 'none'",
];
const parts = {
  policy: policy.join("; "),
  icon: `data:image/png;base64,${await read(ICON, "base64")}`,
  style,
  script,
  licences: escape(await licences(Object.keys(metafile.inputs))),
};
const page = (await read("src/page.html")).replace(/\{\{(\w+)\}\}/g, (_, name) => parts[name]);
await mkdir(new URL("dist", import.meta.url), { recursive: true });
await writeFile(new URL("dist/memocypher-reader.html", import.meta.url), page);

async function licences(paths) {
  const names = new Set(paths.map((path) => PACKAGE.exec(path)?.[1]).filter(Boolean));
  const texts = [`MemoCypher\n\n${await read("../LICENSE")}`];
  for (const name of [...names].sort()) {
    const { version } = JSON.parse(await read(`node_modules/${name}/package.json`));
    texts.push(`${name} ${version}\n\n${await read(`node_modules/${name}/LICENSE`)}`);
  }
  return texts.join("\n\n");
}

// Browsers read a line end of Windows as a plain one, which would change the hashes.
async function read(path, encoding = "utf8") {
  const text = await readFile(new URL(path, import.meta.url), encoding);
  return text.replaceAll("\r\n", "\n");
}

function hash(text) {
  return `'sha256-${createHash("sha256").update(text).digest("base64")}'`;
}

function escape(text) {
  return text.replaceAll("&", "&amp;").replaceAll("<", "&lt;");
}
