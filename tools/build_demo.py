#!/usr/bin/env python3
"""
Rebuilds the web app's demo from utils/scenario.py:

    python tools/build_demo.py

Run it after changing the engine, so the demo shows what NetScope really finds.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.capture import read_capture          # noqa: E402
from core.dissect import layer_tree            # noqa: E402
from core.engine import analyze                # noqa: E402
from utils.scenario import build_scenario      # noqa: E402


def main():
    out = ROOT / "webapp" / "samples"
    out.mkdir(exist_ok=True)
    pcap = build_scenario()
    result = analyze(pcap, {"kind": "demo", "name": "A bad day at a small office", "size": len(pcap)})
    (out / "office-demo.pcap").write_bytes(pcap)
    (out / "office-demo.json").write_text(json.dumps(result, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
    # Packets that prove a finding can be opened even while the hosted server is asleep
    proof = {i for f in result["findings"] for i in f["evidence"]}
    layers = {i: layer_tree(p.data, p.linktype) for i, p in enumerate(read_capture(pcap), 1) if i in proof}
    (out / "office-demo-layers.json").write_text(json.dumps(layers, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
    print(f"{result['summary']['packets']:,} packets, {len(pcap) / 1e6:.1f} MB")
    for f in result["findings"]:
        print(f"  {f['severity']:8} {f['confidence']:6} {f['type']:20} {f['message']}")


if __name__ == "__main__":
    main()
