import assert from "node:assert/strict";
import { test } from "node:test";
import { numOrFallback } from "../src/utils/num.ts";

test("numOrFallback preserves zero", () => {
  assert.equal(numOrFallback("0", 1800), 0);
  assert.equal(numOrFallback(0, 1800), 0);
  assert.equal(numOrFallback(" 0 ", 10), 0);
});

test("numOrFallback parses finite numbers", () => {
  assert.equal(numOrFallback("42", 10), 42);
  assert.equal(numOrFallback(123, 10), 123);
  assert.equal(numOrFallback("3.5", 1), 3.5);
});

test("numOrFallback falls back on empty or invalid input", () => {
  assert.equal(numOrFallback("", 256), 256);
  assert.equal(numOrFallback("   ", 256), 256);
  assert.equal(numOrFallback("abc", 256), 256);
  assert.equal(numOrFallback(Number.NaN, 256), 256);
  assert.equal(numOrFallback(Number.POSITIVE_INFINITY, 256), 256);
});
