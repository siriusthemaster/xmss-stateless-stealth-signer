import { runChaos } from "../src/chaos.ts";

const scenarios = Number(process.env.CHAOS_SCENARIOS ?? 250);
const ops = Number(process.env.CHAOS_OPS ?? 24);
const seed = Number(process.env.CHAOS_SEED ?? 0x5eed);
const t = Date.now();
const stats = runChaos({ scenarios, opsPerScenario: ops, seed });
console.log(JSON.stringify({ ...stats, violations: stats.violations.length, ms: Date.now() - t }, null, 2));
if (stats.violations.length > 0) {
  console.error(JSON.stringify(stats.violations.slice(0, 5), null, 2));
  process.exit(1);
}
