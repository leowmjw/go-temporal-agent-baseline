# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""fraud-inference: standalone PEP 723 script run via `uv run`.
Profile: profile-python-uv. Reads a JSON cart on argv or stdin and prints
a heuristic fraud score as JSON."""
import json
import sys


def score(cart: dict) -> dict:
    total = float(cart.get("total", 0))
    items = int(cart.get("items", 1))
    s = min(0.95, 0.05 + (total / 1000.0) + (0.05 * max(0, items - 3)))
    return {"fraud_score": round(s, 3), "cart_id": cart.get("cart_id", "")}


def _self_test() -> int:
    r = score({"cart_id": "t1", "total": 0, "items": 1})
    assert r["fraud_score"] <= 0.1, r
    r = score({"cart_id": "t2", "total": 900, "items": 6})
    assert r["fraud_score"] > 0.5, r
    print("self-test ok")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(_self_test())
    cart = json.loads(sys.argv[1]) if len(sys.argv) > 1 else json.load(sys.stdin)
    print(json.dumps(score(cart)))
