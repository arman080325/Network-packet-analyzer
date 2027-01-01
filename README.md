# NetScope: network packet analyzer

NetScope shows what happened on a network and explains it in plain language. Open a capture from Wireshark or tcpdump, explore the built-in demo, or watch your own computer's traffic live.

![NetScope showing a port scan on the map, with an explanation beside it](docs/netscope.jpg)

Author: **Arman Ahemad Khan**, [github.com/arman080325](https://github.com/arman080325)

## What you can do

- **Open a capture.** Drop a `.pcap`, `.pcapng` or `.gz` file on the page. The website accepts up to 25 MB and reads up to 300,000 packets; files are analyzed in memory and not kept.
- **Explore the demo.** Fifteen minutes in a small office where nine things go wrong, with a step-by-step walkthrough.
- **Watch live traffic.** Run NetScope on your own computer to see its traffic as it happens. The website itself can only show a simulated network.
- **See it on a 3D map.** Devices stand on your network, the internet surrounds it, and packets travel between them. There is a flat view for small screens.
- **Understand each finding.** What happened, how sure NetScope is, why it matters, what to do and when it is harmless, with the packets that prove it.
- **Look closer.** Search packets, conversations and devices, and open any packet down to its bytes.
- **Save a report** to share or keep.

## Start

You need Python 3.9 or newer.

```bash
python main.py --dashboard
```

Your browser opens at `http://localhost:8080`. Only this computer can reach it. Saved captures and the demo need nothing else installed.

For live capture, also install Scapy:

```bash
pip install -r requirements.txt
```

- **Windows:** install [Npcap](https://npcap.com).
- **macOS and Linux:** start NetScope with `sudo`.

Only capture traffic on networks you own or have permission to monitor. [Usage.md](Usage.md) has step-by-step instructions and help with problems.

## What it detects

| Finding | How it is recognised |
|---|---|
| Port scan (TCP and UDP) | One address tries many ports on a device, and most of them don't answer |
| Host sweep | One address tries the same thing on many devices |
| Xmas, null and FIN scans | Flag combinations that normal connections never use |
| Connection flood | Many connections per second that are never finished |
| Ping flood | Many pings per second from one address |
| Password guessing | Repeated short or refused sign-ins |
| Passwords in readable text | HTTP sign-in, FTP and web forms without encryption. The password itself is never shown |
| Device impersonation (ARP spoofing) | Two devices claim the same address |
| Data hidden in name lookups | Many long, coded names under one domain |
| Random-looking domains | Many failed lookups of names that look generated |
| Regular check-ins | Contact with an outside address at very even intervals |
| Program downloads | A program fetched without encryption |
| Risky ports | Connections to ports that are common for backdoors |
| Smaller notes | Outdated encryption, large uploads, unusually large packets, low time-to-live |

Each finding has a severity and a confidence. Devices are then marked as a likely attacker, suspicious, affected or clean. A device that is attacked counts as affected, not as an attacker.

NetScope judges only the traffic it can see. A clean result doesn't prove that a network is safe, and encrypted content stays unreadable.

## Command line

```bash
python main.py --offline capture.pcap --report     # analyze a file, save an HTML and JSON report
python main.py --demo                              # simulated traffic in the terminal
python main.py -i "Wi-Fi" -t 30 -o capture.pcap    # capture for 30 seconds into a file
```

| Option | Meaning |
|---|---|
| `--dashboard` | Open the web app on this computer |
| `--http-port N` | Port for the web app (default 8080) |
| `--no-browser` | Don't open the browser |
| `--demo` | Use simulated traffic |
| `-i`, `--interface` | Network to capture from |
| `-f`, `--filter` | Capture only matching traffic, such as `"tcp port 443"`. Live capture only |
| `-c`, `-t`, `-o` | Stop after N packets, stop after N seconds, save to a file. Terminal only |
| `--offline FILE` | Analyze a saved capture |
| `--report` | Write an HTML and JSON report to `reports/output/` |
| `--threshold-syn N` | Unfinished connections per second that count as a flood (default 100) |
| `--threshold-port N` | Ports that count as a scan (default 20) |

## Put it online

The website has two parts. Deploy both together, because the page and the server must match.

**Server, on Render.** Create a Blueprint from this repository; `render.yaml` holds the settings. To set it up by hand, leave the root directory empty, use `pip install -r backend/requirements.txt` to build, `python backend/app.py` to start and `/health` as the health check.

If your service was created before this version, change these settings in Render too: the root directory is no longer `backend`.

**Page, on Vercel.** Import the repository, set the root directory to `webapp` and choose the preset **Other**. There is no build step.

**Your own server address** goes in two places: `webapp/js/config.js` and the `Content-Security-Policy` line in `webapp/vercel.json`.

On Render's free plan the server sleeps when unused, and waking it can take up to a minute. The demo doesn't need the server.

| Server setting | Default | Meaning |
|---|---|---|
| `PORT` | `8080` | Set by Render |
| `MAX_UPLOAD_MB` | `25` | Largest capture accepted |
| `SYN_THRESHOLD` | `100` | Same as `--threshold-syn` |
| `PORT_SCAN_THRESHOLD` | `20` | Same as `--threshold-port` |

## How it is built

```
main.py              Command line and local web app
backend/app.py       Web server: uploads, live updates and the page
core/
  capture.py         Reads and writes pcap and pcapng
  dissect.py         Decodes packets
  flows.py           Joins packets into two-way conversations
  anomaly.py         Finds attacks and risky behaviour
  threat.py          Scores devices
  engine.py          Runs an analysis and prepares the result
  live.py            Live and simulated sessions
  sniffer.py         Live capture with Scapy
webapp/              The page: plain JavaScript modules, no build step
reports/reporter.py  Command-line reports
tools/build_demo.py  Rebuilds the demo capture
tests/               Automated tests
```

`frontend/server.py` and `dashboard.html` are the original dashboard. They still work on their own, but the web app replaces them.

Run the tests with `python -m pytest tests/`, or run the files side by side with `sh tests/run_parallel.sh`.

## License

MIT License — free to use, fork, and learn from.

---

*Made with care by Arman Ahemad Khan — armankhan082020@gmail.com*
