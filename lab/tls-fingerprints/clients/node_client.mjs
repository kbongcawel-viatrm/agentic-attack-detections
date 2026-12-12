// One HTTPS GET from Node. Usage: node node_client.mjs <https|fetch|axios> <url>. Prints one JSON line.
import https from "node:https";

const [mode, url] = process.argv.slice(2);
const info = { node: process.version, tls_library: `OpenSSL ${process.versions.openssl}` };
if (mode === "fetch") {
  info.undici = process.versions.undici;
  await (await fetch(url)).text();
} else if (mode === "axios") {
  const axios = (await import("axios")).default;
  info.axios = axios.VERSION;
  await axios.get(url);
} else {
  await new Promise((resolve, reject) => https.get(url, (res) => res.on("data", () => {}).on("end", resolve)).on("error", reject));
}
console.log(JSON.stringify(info));
