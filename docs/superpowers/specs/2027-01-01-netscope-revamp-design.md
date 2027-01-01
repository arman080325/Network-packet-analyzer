# NetScope revamp: design

Approved in conversation on 2027-01-01 ("Uploads and live").

## Why
NetScope's public site only replays simulated packets, its detection raises false alarms on
ordinary traffic and misses slow attacks, and its page is hard to read. The goal is a tool a
stranger can open and use on their own traffic, and that an analyst would still respect.

## Goals
- Three ways in: upload a capture, explore a guided attack demo, go live on your own PC.
- Full-screen 3D network map with packet motion and a replayable timeline; 2D view for phones and slow PCs.
- Plain-English findings: what happened, why it matters, confidence, evidence packets, next steps.
- Packet inspector: layers, raw bytes, whole conversations, simple search.
- Detection judged on packet time and both directions, with attacker and victim told apart.
- Backend with batched updates, bounded memory, upload limits, and no stored uploads.

## Non-goals
Accounts, saved history, decrypting traffic, blocking traffic, capturing on the hosted server.

## Anti-goals
Alarming people about normal traffic; implying certainty the evidence lacks; a pretty map that cannot be read.

## Constraints
- Frontend: static files on Vercel, no build step. Backend: Python standard library on Render's free plan.
- Scapy is used only to capture live packets. Reading captures must not need it.
- Keep the logo, palette, fonts, dark and light modes, and the CLI.
- Local server listens on 127.0.0.1 only. Other websites must not be able to start a capture or read packets.

## Approaches considered
| For | Options | Chosen |
|---|---|---|
| Packet decoding | Scapy everywhere (slow, heavy on a free host) / own decoder | Own decoder, shared by uploads and live |
| Where uploads are analyzed | In the browser (a second engine to keep in step) / Python backend | Python backend, in memory, discarded after the reply |
| Raw bytes in the inspector | Send every byte back / read them from the user's own file | The browser reads them from the file it already has |
| 3D map | 3D library (large download) / small renderer of our own | Own renderer on canvas, which also gives the 2D view |
| Demo | Wait for the sleeping server / ship a ready-made analysis | Ready-made, produced by the same engine |

## Limits (my calls)
25 MB per upload, 300,000 packets analyzed, 20,000 packet rows returned (evidence packets always
included), 2 analyses at once, 60 s per analysis. Live keeps the last 5,000 packets for the view.
Secrets found in traffic are masked in findings.
