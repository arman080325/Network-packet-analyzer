"""
utils/demo.py
-------------
Runs the demo story from utils/scenario.py without a network or special rights.

  • run_demo(...)           prints the story in the terminal
  • demo_packet_stream()    endless decoded packets, paced like live traffic
"""

import time
from datetime import datetime

from core.dissect import dissect
from utils.scenario import build_frames, stream


def _decode(data, ts):
    pkt = dissect(data, 1, ts)
    pkt["timestamp"] = datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")[:-3]
    return pkt


def demo_packet_stream(pps=None, speed=3.0):
    """Endless demo traffic. `pps` is accepted for older callers and ignored."""
    for wait, data in stream(speed):
        if wait > 0.002:
            time.sleep(wait)
        yield _decode(data, time.time())


def run_demo(analyzer, anomaly, crypto, reporter, logger, threat=None):
    from utils.display import Display

    Display.section("Demo: fifteen minutes in a small office")
    start = time.time() - 900
    for i, (t, data) in enumerate(build_frames()):
        pkt = _decode(data, start + t)
        pkt["id"] = i + 1
        analyzer.process(pkt)
        anomaly.check(pkt)
        crypto.inspect(pkt)
        logger.log_packet(pkt)
        if i % 250 == 0:                       # a taste of the traffic, not all of it
            Display.packet_line(pkt)
        for alert in anomaly.get_new_alerts():
            if threat:
                threat.register(alert)
            Display.alert(alert)
            logger.log_alert(alert)
