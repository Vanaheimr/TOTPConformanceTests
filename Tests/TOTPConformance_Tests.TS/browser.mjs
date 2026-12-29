// The same production bundle and public generation vectors run in each engine.
import { readFile } from "node:fs/promises";
import { build } from "esbuild";
import { chromium, firefox, webkit } from "playwright";

const vectors = JSON.parse(await readFile(new URL(
    "../../libs/specification/TimeBasedOneTimePasswords/test-vectors/totp-test-vectors.json",
    import.meta.url))).vectors;
const { outputFiles } = await build({
    entryPoints: ["../../libs/TOTP.TS/dist/index.js"],
    format: "iife", globalName: "totp", bundle: true, platform: "browser", write: false
});

for (const name of process.argv.length > 2 ? process.argv.slice(2) : ["chromium", "firefox", "webkit"]) {
    const engine = { chromium, firefox, webkit }[name];
    const browser = await engine.launch(name === "chromium" && process.env.CHROME_BIN
        ? { executablePath: process.env.CHROME_BIN } : {});
    try {
        const page = await browser.newPage();
        await page.addScriptTag({ content: outputFiles[0].text });
        await page.evaluate(rows => {
            for (const { id, input: i, expected: e } of rows) {
                const result = globalThis.totp.generateTOTPs({
                    ...i, timestamp: i.unixTimestampMillis, validityTime: i.validityTimeSeconds,
                    tlsExporterMaterial: i.tlsExporterMaterialHex === undefined ? null
                        : Uint8Array.from(i.tlsExporterMaterialHex.match(/../g) ?? [], b => parseInt(b, 16))
                });
                if (result.current !== e.current || result.previous !== e.previous || result.next !== e.next ||
                    result.remainingTime !== e.remainingTimeSeconds || result.endTime !== e.endTimeUnixSeconds)
                    throw new Error(id);
            }
        }, vectors);
        console.log(name, vectors.length, "generation vectors passed");
    } finally {
        await browser.close();
    }
}
