"""
core/knowledge.py
-----------------
Plain-English background for every kind of finding: what to call it, why it
matters, when it is harmless, and what to do next. `attack` is the matching
MITRE ATT&CK technique, for readers who want to look further.
"""

KNOWLEDGE = {
    "PORT SCAN": {
        "title": "Port scan", "attack": "T1046",
        "why": "Trying many ports is how an attacker finds out which services a device runs before picking one to attack.",
        "harmless": "Security tools and network inventory software scan on purpose. Check whether someone on your side ran one.",
        "next": ["Ask whether anyone ran a scan from this address at this time.",
                 "Close or firewall any port that answered and isn't needed.",
                 "Block the scanning address if it is outside your network."]},
    "UDP SCAN": {
        "title": "UDP port scan", "attack": "T1046",
        "why": "The target kept answering that nothing listens on the requested ports, which happens when someone probes them one by one.",
        "harmless": "Security tools scan on purpose, and misconfigured software can retry a closed port.",
        "next": ["Ask whether anyone ran a scan from this address.", "Block the address if it is outside your network."]},
    "HOST SWEEP": {
        "title": "Search for devices", "attack": "T1018",
        "why": "One device contacted many others on the same port and got no answer. Worms and intruders do this to find their next target.",
        "harmless": "Printer discovery, backup tools and network monitors can behave this way.",
        "next": ["Identify the device doing this and what runs on it.", "Scan that device for malware if nobody can explain it."]},
    "NULL SCAN": {
        "title": "Stealth scan (null)", "attack": "T1046",
        "why": "Packets without any flags never occur in normal connections. Scanners send them to slip past simple firewalls.",
        "harmless": "A single one can be a damaged packet.",
        "next": ["Look for other activity from the same address.", "Make sure your firewall drops invalid packets."]},
    "XMAS SCAN": {
        "title": "Stealth scan (Xmas)", "attack": "T1046",
        "why": "This mix of flags never occurs in normal connections. Scanners use it to slip past simple firewalls.",
        "harmless": "A single one can be a damaged packet.",
        "next": ["Look for other activity from the same address.", "Make sure your firewall drops invalid packets."]},
    "FIN SCAN": {
        "title": "Stealth scan (FIN)", "attack": "T1046",
        "why": "These packets close connections that were never opened, a trick to find open ports quietly.",
        "harmless": "A few can be leftovers of connections that started before the capture.",
        "next": ["Look for other activity from the same address.", "Make sure your firewall drops invalid packets."]},
    "SYN FLOOD": {
        "title": "Connection flood", "attack": "T1499.001",
        "why": "Opening connections and never finishing them fills the server's waiting list until real visitors can't get in.",
        "harmless": "A load test, or a server that went down while many clients were retrying.",
        "next": ["Check whether the service is still reachable.", "Turn on SYN cookies on the server.",
                 "Ask your provider to filter the traffic if it continues."]},
    "ICMP FLOOD": {
        "title": "Ping flood", "attack": "T1498.001",
        "why": "Pings at this rate are meant to use up a device's bandwidth or attention.",
        "harmless": "Somebody may be running a speed or stress test.",
        "next": ["Limit ping traffic on your firewall.", "Block the sender if it is outside your network."]},
    "ARP SPOOFING": {
        "title": "Possible impersonation on the local network", "attack": "T1557.002",
        "why": "Two devices claim the same address. An attacker does this to have other people's traffic sent through their machine.",
        "harmless": "It also happens when an address is handed to a new device, or a laptop switches between cable and Wi-Fi.",
        "next": ["Compare the hardware addresses with the label on your router.",
                 "Disconnect the device you can't identify.",
                 "Avoid signing in to anything on this network until it is explained."]},
    "SCRIPT CONNECTION": {
        "title": "Script tool contacted the internet", "attack": "T1059",
        "why": "Attackers often use tools that come with the system, because they are already there and look trustworthy.",
        "harmless": "Administrators, developers and installers use these tools every day.",
        "next": ["Ask whoever uses this computer whether they started a script or an update.",
                 "Look up the outside address, and check what else this computer contacted at that time."]},
    "DNS TUNNELING": {
        "title": "Data hidden in name lookups", "attack": "T1071.004",
        "why": "Name lookups are rarely blocked, so malware smuggles data out inside long, random-looking names.",
        "harmless": "Some antivirus, anti-spam and content-delivery services also use long coded names.",
        "next": ["Look up who owns the domain.", "Find the program making the lookups on that device.",
                 "Block the domain if you don't recognise it."]},
    "RANDOM DOMAINS": {
        "title": "Lookups for random names", "attack": "T1568.002",
        "why": "Malware often tries long lists of generated names until one leads to its controller.",
        "harmless": "A wrong DNS setting or a mistyped search suffix can also cause many failed lookups.",
        "next": ["Check the device for malware.", "Check its DNS settings."]},
    "CREDENTIAL EXPOSURE": {
        "title": "Password sent without encryption", "attack": "T1040",
        "why": "Anyone on the path between these two devices can read this password.",
        "harmless": "It may be a test account, or a device page on your own network. The password is still readable.",
        "next": ["Change this password, and anywhere else it is used.",
                 "Switch the service to an encrypted version (HTTPS, SFTP, IMAPS)."]},
    "BRUTE FORCE": {
        "title": "Repeated sign-in attempts", "attack": "T1110",
        "why": "Many short sign-in attempts in a row usually mean someone is guessing passwords.",
        "harmless": "Backup jobs and admin scripts can reconnect often, and a saved wrong password can retry endlessly.",
        "next": ["Check the server's sign-in log for successes after the failures.",
                 "Limit sign-in attempts and turn on keys or two-step sign-in.",
                 "Don't expose this service to the internet."]},
    "C2 BEACONING": {
        "title": "Regular check-ins with an outside server", "attack": "T1071",
        "why": "Infected devices phone home on a timer to ask for instructions. Traffic caused by people is never this regular.",
        "harmless": "Update checkers, chat apps and smart-home devices also call home on a schedule.",
        "next": ["Look up who owns the outside address.", "Find the program making the connection on that device.",
                 "Disconnect the device if you can't explain it."]},
    "SUSPICIOUS PORT": {
        "title": "Connection to a port favoured by malware", "attack": "T1571",
        "why": "This port is a known default for remote-control tools and backdoors.",
        "harmless": "Any program may use any port, so this alone proves nothing.",
        "next": ["Find out which program opened the connection.", "Look at what was exchanged."]},
    "EXECUTABLE DOWNLOAD": {
        "title": "Program downloaded without encryption", "attack": "T1105",
        "why": "Nothing proves the file arrived unmodified, and malware is often fetched this way.",
        "harmless": "Some older installers and update services still use plain HTTP.",
        "next": ["Check that someone meant to download it.", "Scan the file before running it."]},
    "LARGE UPLOAD": {
        "title": "Large amount of data sent out", "attack": "T1048",
        "why": "Far more went out than came back. That is what stolen data looks like.",
        "harmless": "Cloud backups, photo sync and video calls look the same.",
        "next": ["Check whether a backup or sync was running.", "Confirm who owns the destination."]},
    "WEAK TLS": {
        "title": "Outdated encryption", "attack": "",
        "why": "This version of TLS has known weaknesses and was retired in 2021.",
        "harmless": "Usually just an old device or server.",
        "next": ["Update the server so it uses TLS 1.2 or newer."]},
    "LOW TTL": {
        "title": "Route tracing", "attack": "T1016",
        "why": "These packets were set to expire after a few hops, which is how people map the route to a target.",
        "harmless": "Usually someone running traceroute to solve a connection problem.",
        "next": ["No action needed unless other findings involve the same address."]},
    "LARGE PACKET": {
        "title": "Oversized ping", "attack": "T1095",
        "why": "Pings are normally tiny. Large ones can carry hidden data.",
        "harmless": "Often a network size (MTU) test.",
        "next": ["Look at what the pings contain."]},
}

# MITRE ATT&CK: number -> (name, the attacker's goal), as listed on attack.mitre.org
TECHNIQUES = {
    "T1016": ("System Network Configuration Discovery", "Discovery"),
    "T1018": ("Remote System Discovery", "Discovery"),
    "T1040": ("Network Sniffing", "Credential Access"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltration"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1071.004": ("Application Layer Protocol: DNS", "Command and Control"),
    "T1095": ("Non-Application Layer Protocol", "Command and Control"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1498.001": ("Direct Network Flood", "Impact"),
    "T1499.001": ("OS Exhaustion Flood", "Impact"),
    "T1557.002": ("ARP Cache Poisoning", "Credential Access"),
    "T1568.002": ("Domain Generation Algorithms", "Command and Control"),
    "T1571": ("Non-Standard Port", "Command and Control"),
    "T1595": ("Active Scanning", "Reconnaissance"),
}


def technique(number):
    """The ATT&CK technique as the page and reports show it, or None."""
    if number not in TECHNIQUES:
        return None
    name, tactic = TECHNIQUES[number]
    return {"id": number, "name": name, "tactic": tactic,
            "url": f"https://attack.mitre.org/techniques/{number.replace('.', '/')}/"}


def explain(kind: str) -> dict:
    return KNOWLEDGE.get(kind, {"title": kind.capitalize(), "attack": "", "why": "", "harmless": "", "next": []})
