// Run a trusted copy of this file against an extracted review bundle.
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

const [, , directory, trustedPem, flag] = process.argv;
if (!directory || !trustedPem) throw Error("Expected review directory and trusted public key");
const read = name => readFileSync(join(directory, name));
const json = name => JSON.parse(read(name));
const hash = data => createHash("sha256").update(data).digest("hex");
const key = createPublicKey(readFileSync(trustedPem));
if (key.asymmetricKeyType !== "ed25519" ||
    !verify(null, read("checksums.json"), key, read("checksums.sig")))
    throw Error("Signature verification failed");
const checks = json("checksums.json");
const actual = [];
function visit(prefix = "") {
    for (const entry of readdirSync(join(directory, prefix), { withFileTypes: true })) {
        const name = prefix + entry.name;
        if (entry.isDirectory()) visit(name + "/");
        else if (entry.isFile()) actual.push(name);
        else throw Error("Unexpected filesystem entry");
    }
}
visit();
const wanted = [...Object.keys(checks), "checksums.json", "checksums.sig"];
if (actual.length !== wanted.length || actual.some(n => !wanted.includes(n)))
    throw Error("File inventory mismatch");
for (const [file, digest] of Object.entries(checks))
    if (hash(read(file)) !== digest) throw Error("Digest mismatch for " + file);
const test = json("signature-info.json").testOnly;
if (test && flag !== "--allow-test-key") throw Error("Test-only signature");
const report = json("report.json");
const manifest = json("vector-manifest.json");
if (report.version !== 1 || hash(read("vector-manifest.json")) !== report.manifest)
    throw Error("Manifest mismatch");
for (const [file, metadata] of Object.entries(manifest.files))
    if (hash(read("vectors/" + file)) !== metadata.sha256) throw Error(file);
for (const [id, spec] of Object.entries(manifest.cases))
    for (const name of Object.keys(report.harnesses))
        if (report.cases[id][name] !== (spec.notApplicable?.includes(name) ? "notApplicable" : "passed"))
            throw Error("Unexpected outcome for " + id);
console.log(test ? "Test signature verified" : "Signature verified", Object.keys(manifest.cases).length, "cases");
