import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { loadOrchestratorConfig } from "../src/config";

describe("instance type config", () => {
  const load = (env: Record<string, string>) => loadOrchestratorConfig({ POOL_IMAGE: "img:1", ...env } as NodeJS.ProcessEnv);

  it("defaults to the built-in six sizes with basic / standard-1 defaults", () => {
    const d = load({}).driver;
    assert.deepEqual(d.instances.map((i) => i.name), ["lite", "basic", "standard-1", "standard-2", "standard-3", "standard-4"]);
    assert.deepEqual(d.instances[0], { name: "lite", cpus: 0.0625, memoryMb: 256, pids: 256 });
    assert.deepEqual(d.instances[1], { name: "basic", cpus: 0.25, memoryMb: 1024, pids: 512 });
    assert.equal(d.defaultInstance, "basic");
    assert.equal(d.defaultBrowserInstance, "standard-1");
  });

  it("parses POOL_INSTANCE_TYPES, defaulting pids to 1024", () => {
    const d = load({
      POOL_INSTANCE_TYPES: JSON.stringify([{ name: "small", cpus: 0.5, memoryMb: 512 }, { name: "big", cpus: 4, memoryMb: 8192, pids: 4096 }]),
      POOL_DEFAULT_INSTANCE: "small",
      POOL_DEFAULT_BROWSER_INSTANCE: "big",
    }).driver;
    assert.deepEqual(d.instances, [{ name: "small", cpus: 0.5, memoryMb: 512, pids: 1024 }, { name: "big", cpus: 4, memoryMb: 8192, pids: 4096 }]);
    assert.equal(d.defaultInstance, "small");
    assert.equal(d.defaultBrowserInstance, "big");
  });

  it("fails startup on invalid configuration", () => {
    const e = { name: "a", cpus: 1, memoryMb: 512 };
    const types = (v: unknown) => ({ POOL_INSTANCE_TYPES: JSON.stringify(v), POOL_DEFAULT_INSTANCE: "a", POOL_DEFAULT_BROWSER_INSTANCE: "a" });
    assert.throws(() => load({ POOL_INSTANCE_TYPES: "{nope" }), /POOL_INSTANCE_TYPES invalid: not valid JSON/);
    assert.throws(() => load(types({})), /must be a JSON array/);
    assert.throws(() => load(types([])), /1 to 32 entries/);
    assert.throws(() => load(types(Array.from({ length: 33 }, (_, i) => ({ ...e, name: `n${i}` })))), /1 to 32 entries/);
    assert.throws(() => load(types([e, e])), /duplicate name "a"/);
    assert.throws(() => load(types([{ ...e, name: "Bad Name" }])), /name must match/);
    assert.throws(() => load(types([{ ...e, cpus: 0 }])), /cpus/);
    assert.throws(() => load(types([{ ...e, memoryMb: 10 }])), /memoryMb/);
    assert.throws(() => load(types([{ ...e, pids: 1 }])), /pids/);
    assert.throws(() => load({ POOL_DEFAULT_INSTANCE: "nope" }), /POOL_DEFAULT_INSTANCE is "nope"/);
    assert.throws(() => load({ POOL_DEFAULT_BROWSER_INSTANCE: "nope" }), /POOL_DEFAULT_BROWSER_INSTANCE is "nope"/);
    assert.throws(() => load({ POOL_INSTANCE_TYPES: JSON.stringify([e]) }), /POOL_DEFAULT_INSTANCE is "basic"/);
  });
});
