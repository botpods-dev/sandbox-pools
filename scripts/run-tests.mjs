import { globSync } from "node:fs";
import { spawnSync } from "node:child_process";

const files = [...globSync("packages/*/test/*.test.ts"), ...globSync("providers/*/test/*.test.ts")].sort();
const result = spawnSync(process.execPath, ["--import", "tsx", "--test", ...files], { stdio: "inherit" });
process.exit(result.status ?? 1);
