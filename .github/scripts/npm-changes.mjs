// Prints which packages have another version in the second package-lock.json than in the
// first: `node npm-changes.mjs before.json after.json`. For .github/workflows/newest.yml.
import { readFileSync } from "node:fs";

const [before, after] = process.argv
  .slice(2)
  .map((file) => JSON.parse(readFileSync(file, "utf8")).packages);
const paths = [...new Set([...Object.keys(before), ...Object.keys(after)])].sort();
const changes = paths
  .filter((path) => path && before[path]?.version !== after[path]?.version)
  .map((path) => {
    const name = path.replace(/^node_modules\//, "");
    return `${name}: ${before[path]?.version ?? "new"} -> ${after[path]?.version ?? "removed"}`;
  });
console.log(changes.join("\n") || "no other versions");
