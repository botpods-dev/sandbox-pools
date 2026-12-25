import assert from "node:assert/strict";
import test from "node:test";
import { concatBytes, orderedReplacements, replaceAllBytes, scrubPairs, type Replacement } from "../src/policy";

const enc = new TextEncoder();
const dec = new TextDecoder();
const run = (input: string, pairs: Replacement[]) => dec.decode(replaceAllBytes(enc.encode(input), pairs));

/** Plain byte-by-byte reference: the longest pattern matching at each position wins. */
function reference(input: Uint8Array, pairs: Replacement[]): Uint8Array {
  const encoded = orderedReplacements(pairs).map((p) => ({ from: enc.encode(p.from), to: enc.encode(p.to) }));
  const parts: Uint8Array[] = [];
  for (let i = 0; i < input.length; ) {
    const hit = encoded.find((p) => i + p.from.length <= input.length && p.from.every((b, k) => input[i + k] === b));
    parts.push(hit ? hit.to : input.slice(i, i + 1));
    i += hit ? hit.from.length : 1;
  }
  return concatBytes(parts);
}

test("replaces at the start, middle and end, and back to back", () => {
  const pairs = [{ from: "secret", to: "X" }];
  assert.equal(run("secret a secretsecret b secret", pairs), "X a XX b X");
  assert.equal(run("secret", pairs), "X");
  assert.equal(run("", pairs), "");
  assert.equal(run("secre", pairs), "secre");
});

test("the longest match wins, and a failed partial match does not hide the next one", () => {
  assert.equal(run("abcd abc", [{ from: "abc", to: "1" }, { from: "abcd", to: "2" }]), "2 1");
  assert.equal(run("aaab", [{ from: "aab", to: "X" }]), "aX");
});

test("handles an empty replacement and multi-byte text", () => {
  assert.equal(run("a-key-b", [{ from: "-key-", to: "" }]), "ab");
  assert.equal(run("é→ключ→é", [{ from: "ключ", to: "…" }]), "é→…→é");
});

test("returns the input itself when nothing matches", () => {
  const input = enc.encode("nothing here");
  assert.equal(replaceAllBytes(input, [{ from: "secret", to: "X" }]), input);
  assert.equal(replaceAllBytes(input, []), input);
});

test("matches the byte-by-byte reference on generated inputs", () => {
  let state = 42;
  const next = (n: number) => (state = (state * 1103515245 + 12345) & 0x7fffffff) % n;
  const word = (max: number) => Array.from({ length: 1 + next(max) }, () => "abc"[next(3)]).join("");
  for (let i = 0; i < 5000; i++) {
    const pairs = Array.from({ length: 1 + next(4) }, () => ({ from: word(4), to: word(3) }));
    const input = enc.encode(word(40));
    assert.deepEqual([...replaceAllBytes(input, pairs)], [...reference(input, pairs)], JSON.stringify(pairs));
  }
});

test("a body at the scan limit creates a bounded number of views and still scrubs every form", () => {
  const value = "example-value-0123456789";
  const pairs = scrubPairs([{ value, placeholder: "PLACEHOLDER" }]);
  const input = new Uint8Array(10 * 1024 * 1024).fill(0x65); // "e", the first byte of the value
  const forms = [value, btoa(value), Buffer.from(value).toString("hex")];
  forms.forEach((form, i) => input.set(enc.encode(form), (i + 1) * 3_000_000));
  input.set(enc.encode(value), input.length - value.length);

  const original = Uint8Array.prototype.subarray;
  let views = 0;
  Uint8Array.prototype.subarray = function (this: Uint8Array, ...args: [number?, number?]) {
    views += 1;
    return original.apply(this, args);
  } as typeof original;
  let out: Uint8Array;
  try {
    out = replaceAllBytes(input, pairs);
  } finally {
    Uint8Array.prototype.subarray = original;
  }
  assert.ok(views < 20, `${views} views`);
  const text = Buffer.from(out);
  for (const form of forms) assert.equal(text.includes(form), false);
  assert.equal(text.toString("latin1").split("PLACEHOLDER").length - 1, 4);
});
