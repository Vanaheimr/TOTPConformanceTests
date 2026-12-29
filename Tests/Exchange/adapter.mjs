import { readFileSync } from "node:fs";
import { parseTOTPConfig, formatTOTPConfig, generateTOTPs, verifyTOTP, processURLTemplate }
    from "../../libs/TOTP.TS/dist/index.js";

function execute(row) {
    let c;
    try { c = parseTOTPConfig(row.json); }
    catch (error) {
        if (row.timestamp !== undefined) throw error;
        return null;
    }
    if (row.timestamp === undefined) return JSON.stringify(formatTOTPConfig(c));
    const options = { ...c, totpLength: c.length, timestamp: row.timestamp };
    if (row.token !== undefined) return verifyTOTP(row.token, options);
    const token = generateTOTPs(options).current;
    return row.template ? processURLTemplate(row.template, token, row.params) : token;
}

for (const row of JSON.parse(readFileSync(0, "utf8")))
    console.log(JSON.stringify(execute(row)));
