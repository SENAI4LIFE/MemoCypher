import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { inflateSync } from "node:zlib";
import { credentialFor, open, outputName } from "../src/open.js";
import { TEXTS } from "../src/texts.js";

const FIXTURES = new URL("fixtures/", import.meta.url);
const VECTORS = new URL("../../tests/vectors/age/", import.meta.url);
const CONTENT = "Written by MemoCypher, opened in a browser.\n";
const PASSPHRASE = "chá com açúcar";
const EXCEPTIONS = {
  empty: "not-age",
  header_crlf: "not-age",
  version_unsupported: "not-age",
  scrypt_work_factor_23: "too-costly",
  scrypt_work_factor_overflow: "too-costly",
};

const fixture = (name) => new Blob([readFileSync(new URL(name, FIXTURES))]);

async function codeOf(promise) {
  const code = await promise.then(
    () => assert.fail("The file was opened."),
    (error) => error.code,
  );
  assert.ok(TEXTS.en[code], `There is no text for ${code}.`);
  return code;
}

describe("open", () => {
  it("opens what the program encrypts with a passphrase", async () => {
    const file = fixture("passphrase.txt.age");
    assert.equal(await credentialFor(file), "passphrase");
    assert.equal(await (await open(file, { passphrase: PASSPHRASE })).text(), CONTENT);
  });

  it("opens what the program encrypts with a key file", async () => {
    const file = fixture("keyfile.txt.age");
    assert.equal(await credentialFor(file), "keyfile");
    const content = await open(file, { keyfile: fixture("reader.mckey") });
    assert.equal(await content.text(), CONTENT);
  });

  it("accepts accents typed on another system", async () => {
    const passphrase = PASSPHRASE.normalize("NFD");
    assert.notEqual(passphrase, PASSPHRASE);
    const content = await open(fixture("passphrase.txt.age"), { passphrase });
    assert.equal(await content.text(), CONTENT);
  });

  it("reports the progress after the credential was accepted", async () => {
    const reports = [];
    const report = (percent) => reports.push(percent);
    const file = fixture("passphrase.txt.age");
    await codeOf(open(file, { passphrase: "wrong" }, { report }));
    assert.deepEqual(reports, []);
    await open(file, { passphrase: PASSPHRASE }, { report });
    assert.deepEqual(reports, [100]);
  });

  it("tells why a key file is of no use", async () => {
    const code = (text) =>
      codeOf(open(fixture("keyfile.txt.age"), { keyfile: new Blob([text]) }));
    assert.equal(await code(""), "no-key");
    assert.equal(await code("memocypher-key/1\nkey: AAAA\n"), "older-key");
    assert.equal(await code("AGE-SECRET-KEY-PQ-1QQQQ\n"), "bad-key");
  });
});

describe("test vectors of the age format", () => {
  for (const name of readdirSync(VECTORS)) {
    const vector = readFileSync(new URL(name, VECTORS));
    const end = vector.indexOf("\n\n");
    const lines = vector.toString("utf8", 0, end).split("\n").map((line) => line.split(": "));
    const values = (field) => lines.filter(([key]) => key === field).map(([, value]) => value);
    if (values("armored").length) continue;

    it(name, async () => {
      const body = vector.subarray(end + 2);
      const file = new Blob([values("compressed").length ? inflateSync(body) : body]);
      const [passphrase] = values("passphrase");
      const keyfile = new Blob([values("identity").join("\n")]);
      const kind = passphrase ? "passphrase" : "keyfile";
      const credential = passphrase ? { passphrase } : { keyfile };
      const [expected] = values("expect");
      if (expected === "success") {
        assert.equal(await credentialFor(file), kind);
        const content = await (await open(file, credential)).arrayBuffer();
        const digest = createHash("sha256").update(new Uint8Array(content)).digest("hex");
        assert.equal(digest, values("payload")[0]);
      } else {
        const code = await codeOf(credentialFor(file).then(() => open(file, credential)));
        const usual = expected === "no match" ? `wrong-${kind}` : "damaged";
        assert.equal(code, EXCEPTIONS[name] ?? usual);
      }
    });
  }
});

describe("credentialFor", () => {
  it("tells which files are of another kind", async () => {
    assert.equal(await codeOf(credentialFor(new Blob(["MCYPHER1\0"]))), "older-format");
    assert.equal(await codeOf(credentialFor(new Blob(["%PDF-1.7"]))), "not-age");
    const armor = new Blob(["-----BEGIN AGE ENCRYPTED FILE-----\n"]);
    assert.equal(await codeOf(credentialFor(armor)), "armor");
  });
});

describe("outputName", () => {
  const names = {
    "report.pdf.age": "report.pdf",
    "Report.PDF.AGE": "Report.PDF",
    "notes.age": "notes",
    "report.pdf (1).age": "report (1).pdf",
    "photos.7z(2).age": "photos (2).7z",
    "version 1.2 (3).age": "version 1.2 (3)",
    "report.pdf": "report.pdf.decrypted",
    ".age": ".age.decrypted",
  };
  for (const [name, expected] of Object.entries(names)) {
    it(`${name} becomes ${expected}`, () => assert.equal(outputName(name), expected));
  }
});

describe("texts", () => {
  it("has the same texts, with the same values, in both languages", () => {
    const shape = (texts) =>
      Object.entries(texts).map(([name, text]) => [name, text.match(/\{\w+\}/g)]);
    assert.deepEqual(shape(TEXTS.pt), shape(TEXTS.en));
  });
});
