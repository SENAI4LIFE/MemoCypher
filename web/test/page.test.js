import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { after, afterEach, before, beforeEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import playwright from "playwright";

const PAGE = new URL("../dist/memocypher-reader.html", import.meta.url).href;
const CONTENT = "Written by MemoCypher, opened in a browser.\n";
const PASSPHRASE = "chá com açúcar";

const fixture = (name) => fileURLToPath(new URL(`fixtures/${name}`, import.meta.url));

describe("page", () => {
  let browser;
  let page;

  before(async () => {
    browser = await playwright[process.env.MEMOCYPHER_BROWSER ?? "chromium"].launch();
  });
  after(() => browser.close());
  beforeEach(() => show("en-US"));
  afterEach(() => page.context().close());

  async function show(locale) {
    page = await browser.newPage({ locale });
    await page.goto(PAGE);
    await page.context().setOffline(true);
  }

  async function openWith(passphrase) {
    await page.getByLabel("Passphrase", { exact: true }).fill(passphrase);
    await page.keyboard.press("Enter");
  }

  async function save(name) {
    const link = page.getByRole("link", { name: `Save ${name}` });
    const [download] = await Promise.all([page.waitForEvent("download"), link.click()]);
    assert.equal(download.suggestedFilename(), name);
    return readFileSync(await download.path(), "utf8");
  }

  it("opens a file with its passphrase, also after a wrong one", async () => {
    await page.locator("#file").setInputFiles(fixture("passphrase.txt.age"));
    await openWith("wrong");
    await page.getByText("Incorrect passphrase.").waitFor();
    await openWith(PASSPHRASE);
    assert.equal(await save("passphrase.txt"), CONTENT);
  });

  it("opens a file with its key file", async () => {
    await page.locator("#file").setInputFiles(fixture("keyfile.txt.age"));
    await page.getByLabel("Key file").setInputFiles(fixture("reader.mckey"));
    await page.getByRole("button", { name: "Open" }).click();
    assert.equal(await save("keyfile.txt"), CONTENT);
  });

  it("offers nothing of a file that was modified", async () => {
    const buffer = readFileSync(fixture("passphrase.txt.age"));
    buffer[buffer.length - 1] ^= 1;
    const file = { name: "modified.txt.age", mimeType: "application/octet-stream", buffer };
    await page.locator("#file").setInputFiles(file);
    await openWith(PASSPHRASE);
    await page.getByText("The file is damaged or was modified.").waitFor();
    assert.equal(await page.locator("#save").isVisible(), false);
  });

  it("speaks the language of the browser, until told otherwise", async () => {
    await page.context().close();
    await show("pt-BR");
    await page.getByRole("heading", { name: "Abrir um arquivo criptografado" }).waitFor();
    await page.getByRole("button", { name: "English" }).click();
    await page.getByRole("heading", { name: "Open an encrypted file" }).waitFor();
  });

  it("cannot connect to anything", async () => {
    const blocked = await page.evaluate(() => new Promise((resolve) => {
      document.addEventListener("securitypolicyviolation", (event) => {
        resolve(event.effectiveDirective);
      });
      fetch("https://example.com/").catch(() => {});
    }));
    assert.equal(blocked, "connect-src");
  });
});
