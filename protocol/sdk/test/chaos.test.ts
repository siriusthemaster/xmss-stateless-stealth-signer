import { test } from "node:test";
import assert from "node:assert/strict";
import { runChaos } from "../src/chaos.ts";

test("chaos: >= 1000 randomized crash / rollback / multi-device operations, 0 leaf collisions", () => {
  const stats = runChaos({
    scenarios: 60,
    opsPerScenario: 25,
    seed: 0xc0ffee,
    hypertree: { layerHeight: 2, layers: 10 },
  });
  console.log(JSON.stringify({ ...stats, violations: stats.violations.length }));
  assert.ok(stats.operations >= 1000, `operations ${stats.operations}`);
  assert.ok(stats.crashes > 0 && stats.rollbacksSameProcess > 0 && stats.multiDeviceRestores > 0);
  assert.equal(stats.violations.length, 0);
});
