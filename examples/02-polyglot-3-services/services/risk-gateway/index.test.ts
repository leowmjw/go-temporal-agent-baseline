import { expect, test } from "bun:test";
import { scoreRisk } from "./index";

test("low total scores low", () => {
  const r = scoreRisk({ cart_id: "c1", total: 10 });
  expect(r.score).toBeLessThan(0.2);
});

test("high total scores high", () => {
  const r = scoreRisk({ cart_id: "c2", total: 1000 });
  expect(r.score).toBeGreaterThan(0.6);
  expect(r.reasons).toContain("high_total");
});
