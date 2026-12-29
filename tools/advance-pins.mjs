// Run from the suite checkout. Only fast-forward the three reviewed base revisions.
// Git preserves local files and refuses to merge overlapping edits.
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const root = fileURLToPath(new URL("../", import.meta.url));
const pins = [
    ["Hermod", "356a7c6fed864f1881080139d662c30f5f51f9cc", "d1afb77209a5a181f943d32015995458f73fba1c"],
    ["Styx", "60fc2215f9097bcfb080029720019400d51fd578", "912fe0bbd95883f02be3c4b3ebd0dd78b890a6d3"],
    ["MetrologicalCBOR.NET", "82cc7c108f2733ddebc15100ed0812ab5b57ce45", "02d0f14b660fdf0ed83e818f96521c7326f0d1ab"]
];
function git(cwd, ...args) {
    return execFileSync("git", args, { cwd, encoding: "utf8" }).trim();
}

const apply = process.argv.includes("--apply");
for (const [name, before, target] of pins) {
    const dir = join(root, "libs", name);
    const head = git(dir, "rev-parse", "HEAD");
    const pin = git(root, "rev-parse", "HEAD:libs/" + name);
    if (![before,target].includes(pin) || ![before,target].includes(head))
        throw Error("Unexpected revision of " + name);
    if (git(root, "rev-parse", ":libs/" + name) !== pin)
        throw Error("Existing staged pin for " + name);
    console.log(name, head, "->", target);
    if (apply && head !== target) {
        git(dir, "fetch", "--no-recurse-submodules", "https://github.com/Vanaheimr/" + name + ".git", target);
        git(dir, "merge-base", "--is-ancestor", before, target);
    }
}
if (apply) {
    for (const [name,,target] of pins)
        git(join(root, "libs", name), "merge", "--ff-only", target);
    git(root, "add", "--", ...pins.map(([name]) => "libs/" + name));
    console.log("Reviewed bases staged. Refresh the Hermod pin after committing its source changes.");
} else {
    console.log("Preview only. Use --apply to fast-forward and stage the reviewed bases.");
}
