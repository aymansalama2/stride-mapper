"""Generate STRIDE prompts from a small JSON data-flow model."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def map_threats(model: dict) -> list[dict[str, str]]:
    components = {item["id"]: item for item in model.get("components", [])}
    threats: list[dict[str, str]] = []
    for component in components.values():
        name = component.get("name", component["id"])
        kind = str(component.get("type", "")).lower()
        threats.append({"asset": name, "category": "Spoofing", "prompt": "How is caller identity verified?"})
        threats.append({"asset": name, "category": "Tampering", "prompt": "How are configuration and data changes detected?"})
        threats.append({"asset": name, "category": "Repudiation", "prompt": "Which security events are logged with trustworthy time and actor context?"})
        threats.append({"asset": name, "category": "Information Disclosure", "prompt": "What sensitive data can this component expose?"})
        if kind in {"api", "service", "worker", "database"}:
            threats.append({"asset": name, "category": "Denial of Service", "prompt": "What rate limits, quotas, and graceful-degradation controls exist?"})
        if kind in {"api", "service", "worker"}:
            threats.append({"asset": name, "category": "Elevation of Privilege", "prompt": "Can a lower-privilege caller reach an administrative action?"})
    for flow in model.get("flows", []):
        source = components.get(flow.get("from"), {})
        target = components.get(flow.get("to"), {})
        if source.get("trust_zone") != target.get("trust_zone"):
            label = f"{source.get('name', flow.get('from'))} -> {target.get('name', flow.get('to'))}"
            threats.append({"asset": label, "category": "Tampering", "prompt": "How is this trust-boundary crossing authenticated and integrity-protected?"})
            threats.append({"asset": label, "category": "Information Disclosure", "prompt": "Is data minimized and encrypted across the trust boundary?"})
            threats.append({"asset": label, "category": "Denial of Service", "prompt": "What happens if the boundary or dependency becomes unavailable?"})
    return threats


def to_markdown(threats: list[dict[str, str]]) -> str:
    lines = ["# STRIDE Review", "", "| Asset | Category | Review prompt |", "|---|---|---|"]
    lines.extend(f"| {item['asset']} | {item['category']} | {item['prompt']} |" for item in threats)
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--markdown", type=Path)
    args = parser.parse_args()
    threats = map_threats(json.loads(args.path.read_text(encoding="utf-8")))
    print(json.dumps(threats, indent=2))
    if args.markdown:
        args.markdown.write_text(to_markdown(threats), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
