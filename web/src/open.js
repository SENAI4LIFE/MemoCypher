// Finds out what an age file needs, and opens it. Nothing here touches the page, so the tests
// run the same code in Node.
import { Decrypter } from "age-encryption";

const START = "age-encryption.org/v1\n";
const START_AS_TEXT = "-----BEGIN AGE ENCRYPTED FILE-----";
const START_OF_MCZ = "MCYPHER1";
const PASSPHRASE_HEADER_LIMIT = 4096;
const KEY_FILE_LIMIT = 65536;

// Its code is the name of the text that tells the reader what to do.
export class OpenError extends Error {
  constructor(code, options) {
    super(code, options);
    this.code = code;
  }
}

export function codeOf(error) {
  return error instanceof OpenError ? error.code : "failed";
}

// "passphrase" or "keyfile". A passphrase is always the only way to open its file, so the
// first entry of the header tells.
export async function credentialFor(file) {
  const start = await read(file.slice(0, 64), "text");
  if (start.startsWith(START_OF_MCZ)) throw new OpenError("older-format");
  if (start.startsWith(START_AS_TEXT)) throw new OpenError("armor");
  if (!start.startsWith(START)) throw new OpenError("not-age");
  return start.startsWith("-> scrypt ", START.length) ? "passphrase" : "keyfile";
}

// The content of an age file as a Blob, which exists only once the last segment is verified.
// The options are a function that is told the progress in percent, a signal to give up, and
// where to run unlock().
export async function open(file, { passphrase, keyfile }, options = {}) {
  const { report = () => {}, signal, unlockWith = unlock } = options;
  const decrypter = new Decrypter();
  const start = await read(file.slice(0, PASSPHRASE_HEADER_LIMIT), "arrayBuffer");
  if (keyfile) {
    for (const key of await secretKeys(keyfile)) decrypter.addIdentity(key);
  } else {
    const fileKey = await unlockWith(new Uint8Array(start), passphrase, signal);
    decrypter.addIdentity({ unwrapFileKey: () => fileKey });
  }
  try {
    const content = await decrypter.decrypt(file.stream());
    return await collect(content, content.size(file.size), report, signal);
  } catch (error) {
    throw new OpenError(codeFor(error, "wrong-keyfile"), { cause: error });
  }
}

// The key of the file, from the start of the file, which holds the header, and the passphrase.
// This takes seconds, on purpose.
export async function unlock(start, passphrase) {
  const decrypter = new Decrypter();
  for (const spelling of spellings(passphrase)) decrypter.addPassphrase(spelling);
  try {
    return await decrypter.decryptHeader(start);
  } catch (error) {
    throw new OpenError(codeFor(error, "wrong-passphrase"), { cause: error });
  }
}

// The name without ".age". A browser that finds the name taken puts a number between the two
// endings, as in "report.pdf (1).age"; the number moves, so that the file keeps its type.
export function outputName(name) {
  const plain = name.replace(/\.age$/i, "");
  if (!plain || plain === name) return `${name}.decrypted`;
  return plain.replace(/(\.(?=\d*[a-z])[a-z\d]{1,5}) ?(\(\d+\))$/i, " $2$1");
}

// Chromium and Firefox keep a large Blob on disk, WebKit keeps it in memory. A browser gives a
// failed Blob a reason of its own, so the real reason comes from the pipe.
async function collect(content, size, report, signal) {
  let done = 0;
  let reported = -1;
  const { readable, writable } = new TransformStream({
    transform(chunk, controller) {
      done += chunk.length;
      const percent = Math.floor((100 * done) / Math.max(size, 1));
      if (percent !== reported) report((reported = percent));
      controller.enqueue(chunk);
    },
  });
  const headers = { "content-type": "application/octet-stream" };
  const collected = new Response(readable, { headers }).blob();
  collected.catch(() => {});
  await content.pipeTo(writable, { signal });
  return collected;
}

// An accented letter is one character or two, depending on the system it was typed on.
function spellings(passphrase) {
  return new Set([passphrase.normalize("NFC"), passphrase, passphrase.normalize("NFD")]);
}

async function secretKeys(keyfile) {
  const text = await read(keyfile.slice(0, KEY_FILE_LIMIT), "text");
  const lines = text.split("\n").map((line) => line.trim());
  const keys = lines.filter((line) => line.startsWith("AGE-SECRET-KEY-"));
  if (keys.length === 0) {
    throw new OpenError(text.startsWith("memocypher-key/") ? "older-key" : "no-key");
  }
  try {
    for (const key of keys) new Decrypter().addIdentity(key);
  } catch (error) {
    throw new OpenError("bad-key", { cause: error });
  }
  return keys;
}

async function read(blob, kind) {
  try {
    return await blob[kind]();
  } catch (error) {
    throw new OpenError("unreadable", { cause: error });
  }
}

function codeFor(error, wrongCredential) {
  if (error.message.startsWith("no identity matched")) return wrongCredential;
  if (error.message.endsWith("work factor is too high")) return "too-costly";
  if (["NotReadableError", "NotFoundError"].includes(error.name)) return "unreadable";
  if (error instanceof RangeError) return "no-memory";
  if (error instanceof TypeError || error instanceof ReferenceError) return "failed";
  return "damaged";
}
