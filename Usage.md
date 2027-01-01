# How to run NetScope

On Windows the command is `python`. On macOS and Linux it is usually `python3`. You need version 3.9 or newer; check with `python --version`.

## Open the web app

```powershell
python main.py --dashboard
```

Your browser opens at `http://localhost:8080`. Press Ctrl+C in the terminal to stop NetScope.

From the start page you can:

1. **Open a capture.** Choose a file or drop it on the page. It stays on your computer.
2. **Explore the demo**, then press **Walk me through it** to see each problem in order.
3. **Watch live traffic** from this computer, or a simulated network.

To go straight to a simulated network:

```powershell
python main.py --dashboard --demo
```

## Get a capture to open

- **Wireshark:** record, then choose File, Save As. Both pcapng and pcap work.
- **tcpdump:** `sudo tcpdump -i eth0 -w capture.pcap`
- **NetScope:** watch live traffic, press **Stop**, then **Save capture**.

## Watch live traffic

Install Scapy once:

```powershell
pip install -r requirements.txt
```

**Windows:** install [Npcap](https://npcap.com). If NetScope sees no networks, open the terminal as administrator.

**macOS and Linux:** start with `sudo python3 main.py --dashboard`.

Open the web app, choose **Watch live traffic**, pick your network and press **Start watching**. Going back to the start page or opening a file stops the capture.

Two things appear only in a live capture of your own computer:

- **Programs.** Conversations show the program they belong to, such as `chrome.exe`, and **Programs on this PC** lists the busiest. A very short connection can stay without a name.
- **Quiet devices.** Devices your computer has met on the network that send nothing. Find them under Devices with **Quiet**.

Only capture on networks you own or have permission to monitor.

## Find things

Search in Packets, Conversations or Devices. Plain words work everywhere, and Packets also understands these:

| Type | To find |
|---|---|
| `ip:192.168.1.20` | One address |
| `port:443` | One port |
| `app:dns` | One kind of traffic |
| `flag:syn` | Packets with a TCP flag |
| `-app:tls` | Everything except this |

In Conversations you can also search for a program, such as `chrome`.

## Use the terminal

```powershell
python main.py --offline capture.pcap --report
```

```powershell
python main.py -i "Wi-Fi" -f "tcp port 443" -t 30
```

Reports are saved in `reports/output/`. The [README](README.md#command-line) lists every option. `--filter` works only while capturing, and `--count`, `--timeout` and `--output` don't work with `--dashboard`.

## Run the tests

```powershell
python -m pytest tests/
```

## If something goes wrong

| Problem | What to do |
|---|---|
| Typing `python3` on Windows opens the Store | Use `python` |
| The browser doesn't open | Go to `http://localhost:8080` yourself |
| The port is already in use | Add `--http-port 8090` |
| No networks are listed on Windows | Install Npcap, then open the terminal as administrator |
| "Operation not permitted" on macOS or Linux | Start with `sudo` |
| Live capture stays empty | Pick the network you are using now, and check the filter |
| A `.gz` file is refused | Unzip it first and open the file inside |
| The website is slow to start | The free server is waking up, which can take a minute |
