# Honeypot Network Defender

> **AI Pathfinding Visualizer** — Dijkstra / BFS / DFS with Honeypot Deception  
> Artificial Intelligence in Action — Applied Programming Project

---

## What is this?

A web-based network security simulator that models a corporate network as a **directed weighted graph** and demonstrates how three AI search algorithms find the optimal attack path from `INTERNET` to `DATABASE`.

The core concept: a **honeypot** is a decoy server. By activating it on a node, we lower the edge cost toward the trap to 1 (very attractive) while raising real paths in cost. Only **Dijkstra** — which is cost-aware — gets lured. BFS and DFS, being hop-count based, are unaffected. This makes the algorithm comparison highly educational.

---

## Screenshots

| No Honeypot | Honeypot Active |
|:-----------:|:---------------:|
| ![State 1](screenshots/state1_no_honeypot.png) | ![State 2](screenshots/state2_one_honeypot.png) |
| Dijkstra finds path to DATABASE (cost = 10) | Attacker trapped in HONEYPOT (cost = 7) |

| Two Honeypots | BFS Comparison |
|:-------------:|:--------------:|
| ![State 3](screenshots/state3_two_honeypots.png) | ![State 4](screenshots/state4_bfs_comparison.png) |
| Trapped even earlier (cost = 4) | BFS ignores weights — not lured |

---

## Features

- **3 algorithms** — Dijkstra (weighted), BFS (hop-count), DFS (depth-first)
- **Animated step-by-step execution** — watch each node visit and edge relaxation in real time
- **Live distance table** — Dijkstra's dist[] array updates as the algorithm runs
- **Honeypot toggle** — click any trigger node to activate/deactivate the lure
- **Algorithm comparison** — side-by-side table of all three results
- **Dark / Light mode** — Aegis Network colour theme in both modes
- **Adjustable speed** — from very fast to very slow

---

## Network Topology

```
INTERNET → FIREWALL → DMZ_SERVER → EMAIL_SERVER
                    ↘              ↘
                     WEB_SERVER → FILE_SERVER → ADMIN_PC → DOMAIN_CTRL → DATABASE
                          ↘              ↘              ↗
                        DATABASE    BACKUP_SERVER ────┘
                        
Each node can be connected to HONEYPOT (lure edge, inactive by default)
```

| Node | Type | Role |
|------|------|------|
| INTERNET | Attacker | Entry point |
| FIREWALL | Infrastructure | Perimeter defence |
| DMZ_SERVER | Server | Semi-public zone |
| WEB_SERVER | Server | Public-facing app |
| EMAIL_SERVER | Server | Phishing pivot |
| FILE_SERVER | Server | Credential theft |
| ADMIN_PC | Endpoint | High-privilege workstation |
| BACKUP_SERVER | Server | Often overlooked |
| DOMAIN_CTRL | Critical | Active Directory |
| DATABASE | **Target** | Primary goal |
| HONEYPOT | Decoy | Trap server |

---

## Setup & Run

**Requirements:** Python 3.8+

```bash
# 1. Install dependency
pip3 install flask

# 2. Run
python3 app.py

# 3. Open browser
http://127.0.0.1:5000
```

---

## How to Use

| Action | How |
|--------|-----|
| Run algorithm | Click **▶ Run** |
| Pause / resume | Click **⏸ Pause** / **▶ Resume** |
| Change algorithm | Click **Dijkstra** / **BFS** / **DFS** tab |
| Activate honeypot | Click a node button at the bottom (DMZ / WEB / FILE / EMAIL / ADMIN) |
| Compare all algorithms | Click **Compare All** |
| Toggle dark/light mode | Click **☀ / ☾** icon top-right |
| Adjust animation speed | Move the speed slider |

---

## Algorithm Comparison

| Algorithm | Finds optimal cost path? | Lured by honeypot? | Complexity |
|-----------|:------------------------:|:------------------:|-----------|
| Dijkstra  | ✅ Yes (weighted)        | ✅ Yes             | O((V+E) log V) |
| BFS       | ✅ Yes (hops only)       | ❌ No              | O(V+E) |
| DFS       | ❌ No (first found)      | ❌ No              | O(V+E) |

---

## Project Structure

```
honeypot-network-defender/
├── app.py                  # Flask server + algorithms + frontend (single file)
├── README.md               # This file
├── .gitignore              # Python / OS ignores
├── docs/
│   └── project_report.pdf  # Full academic report
└── screenshots/
    ├── state1_no_honeypot.png
    ├── state2_one_honeypot.png
    ├── state3_two_honeypots.png
    └── state4_bfs_comparison.png
```

---

## Technical Notes

- **Directed graph**: Edges are intentionally one-directional. Attackers perform lateral movement and cannot backtrack — consistent with real-world kill-chain models.
- **Thread-safe state**: `threading.Lock()` protects the shared honeypot state for concurrent requests.
- **Constants**: `HONEYPOT_WEIGHT = 999`, `BLOCK_THRESHOLD = 900` — no magic numbers.
- **Early stop**: Dijkstra breaks as soon as a target node is dequeued.
- **No external JS libraries**: Pure vanilla JS + SVG for the frontend.

---

## License

MIT — free to use for educational purposes.
