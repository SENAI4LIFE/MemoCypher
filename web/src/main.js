// The only script of the page. It runs twice: as the script of the page, and as the worker
// that checks a passphrase, so that the page still answers during the seconds this takes. The
// worker receives the start only: in WebKit, a page opened from a folder cannot share a file.
import { codeOf, OpenError, unlock } from "./open.js";
import { startPage } from "./page.js";

if (typeof document === "undefined") {
  self.onmessage = async ({ data: { start, passphrase } }) => {
    try {
      self.postMessage({ fileKey: await unlock(start, passphrase) });
    } catch (error) {
      self.postMessage({ code: codeOf(error) });
    }
  };
} else {
  const script = new Blob([document.currentScript.textContent], { type: "text/javascript" });
  const url = URL.createObjectURL(script);
  startPage((start, passphrase, signal) => new Promise((resolve, reject) => {
    const worker = new Worker(url);
    signal.addEventListener("abort", () => worker.terminate());
    worker.onerror = () => reject(new OpenError("failed"));
    worker.onmessage = ({ data }) => {
      worker.terminate();
      if (data.fileKey) resolve(data.fileKey);
      else reject(new OpenError(data.code));
    };
    worker.postMessage({ start, passphrase });
  }));
}
