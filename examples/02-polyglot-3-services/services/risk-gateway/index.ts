// risk-gateway: TypeScript + Bun HTTP gateway. Profile: profile-bun-ts.
export interface RiskRequest { cart_id: string; total: number }
export interface RiskResponse { score: number; reasons: string[] }

export function scoreRisk(req: RiskRequest): RiskResponse {
  const reasons: string[] = [];
  let score = 0.05;
  if (req.total > 500) { score += 0.6; reasons.push("high_total"); }
  if (req.total > 100) { score += 0.2; reasons.push("elevated_total"); }
  return { score: Math.min(score, 0.99), reasons };
}

if (import.meta.main) {
  Bun.serve({
    port: 8091,
    async fetch(req) {
      if (req.url.endsWith("/score") && req.method === "POST") {
        return Response.json(scoreRisk(await req.json()));
      }
      return new Response("not found", { status: 404 });
    },
  });
  console.log("risk-gateway listening on :8091");
}
