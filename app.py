#!/usr/bin/env python3
"""
Honeypot Network Defender
Dijkstra + BFS + DFS Animated Pathfinding Visualizer

SETUP:    pip3 install flask
RUN:      python3 app.py
BROWSER:  http://127.0.0.1:5000
"""

from flask import Flask, jsonify, request
from collections import deque
from threading import Lock
import heapq

app = Flask(__name__)

# ── Constants ─────────────────────────────────────────────────────────────────
HONEYPOT_WEIGHT = 999   # edge weight when honeypot lure is inactive
BLOCK_THRESHOLD = 900   # edges >= this value are treated as blocked
SOURCE  = 'INTERNET'
TARGET  = 'DATABASE'
TARGETS = {TARGET, 'HONEYPOT'}

# ── Network Definition ────────────────────────────────────────────────────────
NODE_TYPES = {
    'INTERNET':      'attacker',
    'FIREWALL':      'infra',
    'DMZ_SERVER':    'server',
    'WEB_SERVER':    'server',
    'EMAIL_SERVER':  'server',
    'FILE_SERVER':   'server',
    'ADMIN_PC':      'endpoint',
    'BACKUP_SERVER': 'server',
    'DOMAIN_CTRL':   'critical',
    'DATABASE':      'target',
    'HONEYPOT':      'honeypot',
}

NODE_POSITIONS = {
    'INTERNET':      {'x': 72,  'y': 265},
    'FIREWALL':      {'x': 215, 'y': 265},
    'DMZ_SERVER':    {'x': 365, 'y': 118},
    'WEB_SERVER':    {'x': 365, 'y': 412},
    'EMAIL_SERVER':  {'x': 505, 'y': 42},
    'FILE_SERVER':   {'x': 505, 'y': 488},
    'ADMIN_PC':      {'x': 628, 'y': 265},
    'BACKUP_SERVER': {'x': 645, 'y': 458},
    'DOMAIN_CTRL':   {'x': 775, 'y': 118},
    'DATABASE':      {'x': 910, 'y': 265},
    'HONEYPOT':      {'x': 785, 'y': 475},
}

# Directed edges model one-way attack vectors (intentional: attacker moves laterally,
# not backwards — bidirectional would allow unrealistic backtracking).
# (source, destination, attack_cost)  — lower cost = easier path for attacker
BASE_EDGES = [
    ('INTERNET',     'FIREWALL',      1),
    ('FIREWALL',     'DMZ_SERVER',    2),
    ('FIREWALL',     'WEB_SERVER',    4),
    ('DMZ_SERVER',   'EMAIL_SERVER',  2),
    ('DMZ_SERVER',   'WEB_SERVER',    1),
    ('WEB_SERVER',   'FILE_SERVER',   2),
    ('WEB_SERVER',   'DATABASE',      8),
    ('EMAIL_SERVER', 'ADMIN_PC',      3),
    ('FILE_SERVER',  'ADMIN_PC',      1),
    ('FILE_SERVER',  'BACKUP_SERVER', 2),
    ('ADMIN_PC',     'DOMAIN_CTRL',   2),
    ('ADMIN_PC',     'DATABASE',      5),
    ('BACKUP_SERVER','DATABASE',      3),
    ('DOMAIN_CTRL',  'DATABASE',      1),
    # Honeypot lure edges — inactive by default (HONEYPOT_WEIGHT)
    ('DMZ_SERVER',   'HONEYPOT', HONEYPOT_WEIGHT),
    ('WEB_SERVER',   'HONEYPOT', HONEYPOT_WEIGHT),
    ('EMAIL_SERVER', 'HONEYPOT', HONEYPOT_WEIGHT),
    ('FILE_SERVER',  'HONEYPOT', HONEYPOT_WEIGHT),
    ('ADMIN_PC',     'HONEYPOT', HONEYPOT_WEIGHT),
]

HONEYPOT_TRIGGERS = ['DMZ_SERVER', 'WEB_SERVER', 'EMAIL_SERVER', 'FILE_SERVER', 'ADMIN_PC']

# ── Thread-safe state ─────────────────────────────────────────────────────────
active_honeypots: set = set()
hp_lock = Lock()

# ── Graph builder ─────────────────────────────────────────────────────────────
def build_adj(honeypots: set) -> dict:
    adj = {n: {} for n in NODE_TYPES}
    for src, dst, w in BASE_EDGES:
        if dst == 'HONEYPOT' and src in honeypots:
            ew = 1                  # lure path becomes very cheap
        elif src in honeypots and dst != 'HONEYPOT':
            ew = w * 4              # real paths become expensive
        else:
            ew = w
        adj[src][dst] = ew
    return adj

# ── Path reconstruction helper (fix #7: no duplication) ──────────────────────
def build_path(prev: dict, target: str) -> list:
    path = []
    node = target
    while node is not None:
        path.insert(0, node)
        node = prev[node]
    return path

# ── Dijkstra ──────────────────────────────────────────────────────────────────
def dijkstra_steps(adj: dict) -> list:
    INF  = float('inf')
    dist = {n: INF for n in adj}
    prev = {n: None for n in adj}
    dist[SOURCE] = 0
    heap = [(0, SOURCE)]
    visited: set = set()

    steps = [{'type': 'init',
               'message': f'Initialize: dist[{SOURCE}] = 0,  all others = Infinity'}]

    while heap:
        d, u = heapq.heappop(heap)
        if u in visited:
            continue
        visited.add(u)

        relaxed = []
        for v, w in adj[u].items():
            alt = dist[u] + w
            if alt < dist[v]:
                old = dist[v]
                dist[v] = alt
                prev[v] = u
                heapq.heappush(heap, (alt, v))
                relaxed.append({'from': u, 'to': v,
                                 'old': old if old != INF else 'INF',
                                 'new': alt, 'w': w})

        dist_out = {k: (v if v != INF else 'INF') for k, v in dist.items()}
        steps.append({'type': 'visit', 'node': u, 'dist': dist_out,
                      'relaxed': relaxed, 'visited': list(visited),
                      'message': f'Visit {u}  (cost={dist[u]})  →  {len(relaxed)} edge(s) relaxed'})

        # Fix #6: early stop when a target is reached
        if u in TARGETS:
            break

    best = min(TARGETS, key=lambda t: dist.get(t, INF))
    cost = dist.get(best, INF)
    if cost != INF:
        path = build_path(prev, best)
        steps.append({'type': 'found', 'path': path, 'cost': cost,
                      'target': best, 'trapped': best == 'HONEYPOT',
                      'message': (f'PATH FOUND  cost={cost}  →  '
                                  f'{"ATTACKER TRAPPED IN HONEYPOT" if best == "HONEYPOT" else "DATABASE REACHED"}')})
    else:
        steps.append({'type': 'not_found', 'message': 'No path found'})
    return steps

# ── BFS ───────────────────────────────────────────────────────────────────────
# Fix #2: BFS is hop-count based, not cost-aware.
# It does NOT route through HONEYPOT so the comparison with Dijkstra is meaningful:
# only Dijkstra (cost-aware) gets lured by the honeypot trap.
def bfs_steps(adj: dict) -> list:
    visited = {SOURCE}
    prev    = {n: None for n in adj}
    queue   = deque([SOURCE])

    steps = [{'type': 'init',
               'message': f'BFS Initialize: queue = [{SOURCE}]',
               'queue': [SOURCE]}]

    while queue:
        u = queue.popleft()
        disc = []
        for v, w in adj[u].items():
            # Fix #2: BFS ignores honeypot node (not cost-aware → realistic contrast)
            if v not in visited and v != 'HONEYPOT':
                visited.add(v)
                prev[v] = u
                queue.append(v)
                disc.append(v)

        steps.append({'type': 'visit', 'node': u, 'visited': list(visited),
                      'discovered': disc, 'queue': list(queue),
                      'message': f'Dequeue {u}  →  discovered: {disc if disc else "none"}'})

        if u == TARGET:
            path = build_path(prev, u)
            steps.append({'type': 'found', 'path': path, 'cost': len(path) - 1,
                          'target': u, 'trapped': False,
                          'message': f'BFS PATH FOUND  hops={len(path)-1}  →  DATABASE REACHED'})
            return steps

    steps.append({'type': 'not_found', 'message': 'No path found'})
    return steps

# ── DFS ───────────────────────────────────────────────────────────────────────
# Fix #2: same rationale as BFS — DFS skips HONEYPOT node.
def dfs_steps(adj: dict) -> list:
    visited: set = set()
    prev    = {n: None for n in adj}
    stack   = [SOURCE]

    steps = [{'type': 'init',
               'message': f'DFS Initialize: stack = [{SOURCE}]',
               'stack': [SOURCE]}]

    while stack:
        u = stack.pop()
        if u in visited:
            continue
        visited.add(u)

        for v in reversed([v for v, w in adj[u].items()
                            if v not in visited and v != 'HONEYPOT']):
            if prev[v] is None:
                prev[v] = u
            stack.append(v)

        steps.append({'type': 'visit', 'node': u, 'visited': list(visited),
                      'stack': list(stack),
                      'message': f'Pop {u}  →  stack size = {len(stack)}'})

        if u == TARGET:
            path = build_path(prev, u)
            steps.append({'type': 'found', 'path': path, 'cost': len(path) - 1,
                          'target': u, 'trapped': False,
                          'message': f'DFS PATH FOUND  hops={len(path)-1}  →  DATABASE REACHED'})
            return steps

    steps.append({'type': 'not_found', 'message': 'No path found'})
    return steps

# ── API Routes ────────────────────────────────────────────────────────────────
@app.route('/')
def index():
    return HTML

@app.route('/api/graph')
def get_graph():
    with hp_lock:
        hp = set(active_honeypots)
    adj = build_adj(hp)
    edges = [{'from': s, 'to': d,
               'weight': adj[s].get(d, w),
               'visible': adj[s].get(d, w) < BLOCK_THRESHOLD}
             for s, d, w in BASE_EDGES]
    return jsonify({
        'nodes': [{'id': n, 'type': t, 'pos': NODE_POSITIONS[n],
                   'trigger': n in HONEYPOT_TRIGGERS,
                   'active_hp': n in hp}
                  for n, t in NODE_TYPES.items()],
        'edges': edges,
        'honeypots': list(hp)
    })

@app.route('/api/toggle', methods=['POST'])
def toggle():
    # Fix #5: safe JSON parsing
    data = request.get_json(silent=True) or {}
    node = data.get('node', '')
    # Fix #9: input validation
    if not node or node not in NODE_TYPES or node not in HONEYPOT_TRIGGERS:
        return jsonify({'error': 'invalid node'}), 400
    # Fix #4: thread-safe state mutation
    with hp_lock:
        if node in active_honeypots:
            active_honeypots.remove(node)
        else:
            active_honeypots.add(node)
        hp = list(active_honeypots)
    return jsonify({'honeypots': hp})

@app.route('/api/run', methods=['POST'])
def run():
    # Fix #5: safe JSON parsing
    data = request.get_json(silent=True) or {}
    algo = data.get('algorithm', 'dijkstra')
    with hp_lock:
        hp = set(active_honeypots)
    adj  = build_adj(hp)
    fns  = {'dijkstra': dijkstra_steps, 'bfs': bfs_steps, 'dfs': dfs_steps}
    if algo not in fns:
        return jsonify({'error': 'unknown algorithm'}), 400
    return jsonify({'steps': fns[algo](adj), 'algorithm': algo})

@app.route('/api/compare')
def compare():
    with hp_lock:
        hp = set(active_honeypots)
    adj = build_adj(hp)
    out = {}
    for algo, fn in [('dijkstra', dijkstra_steps),
                     ('bfs',      bfs_steps),
                     ('dfs',      dfs_steps)]:
        st   = fn(adj)
        last = st[-1]
        out[algo] = {
            'path':    last.get('path', []),
            'cost':    last.get('cost', '?'),
            'trapped': last.get('trapped', False),
            'steps':   len(st) - 1,
        }
    return jsonify(out)

# ── Frontend ──────────────────────────────────────────────────────────────────
HTML = """<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8">
<title>Honeypot Network Defender</title>
<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;700&family=Inter:wght@400;500&display=swap" rel="stylesheet">
<style>
/* ── Theme tokens ── */
[data-theme="dark"]{
  --bg:#0e1015;--pan:#161920;--pan2:#1e2230;--pan3:#252a38;
  --brd:#2a3040;--brd2:#333a50;
  --tx:#e8eaf0;--mt:#8892a4;--ft:#4a5268;
  --p:#049DAA;--pl:#2dc4d2;--s:#567E83;--t:#AB7CC6;--n:#727879;
  --gr:#3dba6f;--rd:#e05555;--hn:#d4924a;
  --nc-att:#2a0e0e;--ns-att:#e05555;--nt-att:#e05555;
  --nc-tgt:#062a2a;--ns-tgt:#049DAA;--nt-tgt:#049DAA;
  --nc-inf:#0d2020;--ns-inf:#567E83;--nt-inf:#7aacb0;
  --nc-srv:#0d1a20;--ns-srv:#3a6a72;--nt-srv:#5a9aa2;
  --nc-ep :#1a1030;--ns-ep :#AB7CC6;--nt-ep :#AB7CC6;
  --nc-crt:#1a0a2a;--ns-crt:#8a5ca0;--nt-crt:#b880d0;
  --nc-hp :#1e140a;--ns-hp :#d4924a;--nt-hp :#d4924a;
  --nc-off:#161920;--ns-off:#2a3040;--nt-off:#4a5268;
  --na-vis:#062030;--sa-vis:#049DAA;
  --na-cur:#0a2838;--sa-cur:#5dd8e8;
  --na-pth:#062018;--sa-pth:#3dba6f;
  --na-trp:#201808;--sa-trp:#d4924a;
}
[data-theme="light"]{
  --bg:#f0f4f8;--pan:#ffffff;--pan2:#f6f8fb;--pan3:#edf0f5;
  --brd:#d4dae8;--brd2:#b8c2d8;
  --tx:#1a1f2e;--mt:#5a6480;--ft:#a0aabf;
  --p:#037580;--pl:#049DAA;--s:#3a6065;--t:#7a4ea0;--n:#5a6060;
  --gr:#2a9a50;--rd:#c03838;--hn:#b06020;
  --nc-att:#fde8e8;--ns-att:#c03838;--nt-att:#c03838;
  --nc-tgt:#e0f5f5;--ns-tgt:#037580;--nt-tgt:#037580;
  --nc-inf:#e0f0f0;--ns-inf:#3a6065;--nt-inf:#2a5560;
  --nc-srv:#e8f0f5;--ns-srv:#2a5870;--nt-srv:#2a5870;
  --nc-ep :#ede8f8;--ns-ep :#7a4ea0;--nt-ep :#7a4ea0;
  --nc-crt:#ece0f5;--ns-crt:#603a80;--nt-crt:#603a80;
  --nc-hp :#fdf0e0;--ns-hp :#b06020;--nt-hp :#b06020;
  --nc-off:#f0f2f5;--ns-off:#c0c8d8;--nt-off:#909ab0;
  --na-vis:#d0eaf5;--sa-vis:#049DAA;
  --na-cur:#b8dff5;--sa-cur:#037090;
  --na-pth:#d0f5e0;--sa-pth:#2a9a50;
  --na-trp:#fae8c8;--sa-trp:#b06020;
}
*{box-sizing:border-box;margin:0;padding:0;}
body{background:var(--bg);color:var(--tx);font-family:'Inter',sans-serif;height:100vh;display:flex;flex-direction:column;overflow:hidden;font-size:13px;transition:background .2s,color .2s;}
/* Header */
header{background:var(--pan);border-bottom:1px solid var(--brd);padding:10px 20px;display:flex;align-items:center;justify-content:space-between;flex-shrink:0;gap:12px;}
.logo{display:flex;align-items:center;gap:10px;}
.logo-ico{width:28px;height:28px;background:var(--p);border-radius:6px;display:flex;align-items:center;justify-content:center;font-size:15px;color:#fff;flex-shrink:0;}
h1{font-family:'Space Grotesk',sans-serif;font-size:14px;font-weight:700;color:var(--tx);}
h1 span{color:var(--p);}
.hdr-right{display:flex;align-items:center;gap:10px;}
.tabs{display:flex;gap:6px;}
.tabs button{background:var(--pan2);border:1px solid var(--brd2);color:var(--mt);padding:5px 18px;cursor:pointer;font-family:'Space Grotesk',sans-serif;font-size:12px;font-weight:500;border-radius:6px;transition:.15s;}
.tabs button.on{background:var(--p);border-color:var(--p);color:#fff;}
.tabs button:hover:not(.on){border-color:var(--p);color:var(--p);}
.theme-btn{background:var(--pan2);border:1px solid var(--brd2);color:var(--mt);padding:5px 10px;cursor:pointer;border-radius:6px;font-size:13px;transition:.15s;}
.theme-btn:hover{border-color:var(--p);color:var(--p);}
/* Main layout */
.main{display:flex;flex:1;overflow:hidden;}
.gw{flex:1;display:flex;flex-direction:column;overflow:hidden;}
.gbar{padding:6px 16px;font-size:11px;color:var(--mt);border-bottom:1px solid var(--brd);background:var(--pan);flex-shrink:0;font-family:'Courier New',monospace;}
#gs{flex:1;width:100%;height:100%;}
/* Right panel */
.right{width:310px;min-width:310px;border-left:1px solid var(--brd);display:flex;flex-direction:column;background:var(--pan);overflow:hidden;}
.rh{font-family:'Space Grotesk',sans-serif;font-size:10px;font-weight:700;color:var(--mt);padding:7px 14px;text-transform:uppercase;letter-spacing:1.5px;background:var(--pan2);border-bottom:1px solid var(--brd);}
#sb{padding:14px;}
.sr{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;}
.sl{color:var(--mt);font-family:'Space Grotesk',sans-serif;font-size:11px;}
.sv{font-family:'Space Grotesk',sans-serif;font-weight:700;font-size:12px;}
.pc{margin-top:10px;padding:10px 12px;background:var(--pan2);border-radius:8px;font-size:11px;line-height:1.9;border:1px solid var(--brd);font-family:'Courier New',monospace;word-break:break-all;color:var(--mt);}
#dw{border-top:1px solid var(--brd);flex-shrink:0;max-height:160px;overflow:hidden;}
#dt{padding:4px 0;overflow-y:auto;max-height:140px;}
.dr{display:flex;justify-content:space-between;padding:3px 14px;font-size:11px;font-family:'Courier New',monospace;}
.dr:nth-child(odd){background:var(--pan2);}
.dk{color:var(--mt);}
.dv{color:var(--p);font-weight:bold;}
.dv.inf{color:var(--ft);}
#lw{flex:1;display:flex;flex-direction:column;overflow:hidden;border-top:1px solid var(--brd);}
#lb{flex:1;overflow-y:auto;padding:8px 10px;font-size:11px;line-height:1.8;font-family:'Courier New',monospace;}
.li{color:var(--mt);}
.lv{color:var(--p);}
.lr{color:var(--gr);padding-left:18px;}
.lf{color:var(--gr);font-weight:bold;}
.lt{color:var(--hn);font-weight:bold;}
/* Controls */
.ctrl{background:var(--pan);border-top:1px solid var(--brd);padding:9px 18px;display:flex;align-items:center;gap:14px;flex-shrink:0;flex-wrap:wrap;}
.cg{display:flex;align-items:center;gap:8px;}
.cl{font-size:11px;color:var(--mt);font-family:'Space Grotesk',sans-serif;font-weight:500;}
.btn{background:var(--pan2);border:1px solid var(--brd2);color:var(--tx);padding:5px 16px;cursor:pointer;font-family:'Space Grotesk',sans-serif;font-size:12px;font-weight:500;border-radius:6px;transition:.15s;}
.btn:hover{border-color:var(--p);color:var(--p);}
.btn.pr{background:var(--p);border-color:var(--p);color:#fff;}
.btn.pr:hover{background:var(--pl);}
.hb{background:var(--pan2);border:1px solid var(--brd2);color:var(--mt);padding:4px 12px;cursor:pointer;font-family:'Space Grotesk',sans-serif;font-size:11px;font-weight:500;border-radius:6px;transition:.15s;margin-left:5px;}
.hb.on{background:rgba(171,124,198,.15);border-color:var(--t);color:var(--t);}
.hb:hover:not(.on){border-color:var(--t);color:var(--t);}
input[type=range]{width:90px;accent-color:var(--p);}
.sep{width:1px;height:22px;background:var(--brd);}
/* Compare overlay */
#co{display:none;position:absolute;inset:0;background:rgba(0,0,0,.7);align-items:center;justify-content:center;z-index:100;}
#co.show{display:flex;}
.cb{background:var(--pan);border:1px solid var(--brd2);border-radius:12px;padding:28px;min-width:600px;}
.cb h2{font-family:'Space Grotesk',sans-serif;color:var(--p);margin-bottom:18px;font-size:15px;}
.cb table{width:100%;border-collapse:collapse;font-size:12px;}
.cb th{color:var(--mt);padding:7px 14px;text-align:left;border-bottom:1px solid var(--brd);font-family:'Space Grotesk',sans-serif;font-size:11px;text-transform:uppercase;letter-spacing:.8px;}
.cb td{padding:8px 14px;border-bottom:1px solid var(--brd);font-family:'Courier New',monospace;font-size:11px;color:var(--tx);}
.cb tr:last-child td{border:none;}
.tag{display:inline-block;padding:3px 10px;border-radius:4px;font-size:11px;font-family:'Space Grotesk',sans-serif;font-weight:500;}
.tok{background:rgba(61,186,111,.15);color:var(--gr);}
.tbd{background:rgba(224,85,85,.15);color:var(--rd);}
.ttr{background:rgba(212,146,74,.15);color:var(--hn);}
.note{font-size:10px;color:var(--mt);margin-top:12px;font-style:italic;}
</style>
</head>
<body>
<header>
  <div class="logo">
    <div class="logo-ico">&#9670;</div>
    <h1><span>Honeypot</span> Network Defender &mdash; Dijkstra / BFS / DFS Visualizer</h1>
  </div>
  <div class="hdr-right">
    <div class="tabs">
      <button class="on" onclick="selA('dijkstra')">Dijkstra</button>
      <button onclick="selA('bfs')">BFS</button>
      <button onclick="selA('dfs')">DFS</button>
    </div>
    <button class="theme-btn" id="thbtn" onclick="toggleTheme()">&#9788;</button>
  </div>
</header>

<div class="main">
  <div class="gw">
    <div class="gbar" id="gbar">Loading network...</div>
    <svg id="gs" viewBox="0 0 990 545" preserveAspectRatio="xMidYMid meet">
      <defs>
        <marker id="a0" markerWidth="9" markerHeight="7" refX="9" refY="3.5" orient="auto"><polygon points="0 0,9 3.5,0 7" fill="var(--brd)"/></marker>
        <marker id="ap" markerWidth="9" markerHeight="7" refX="9" refY="3.5" orient="auto"><polygon points="0 0,9 3.5,0 7" fill="#049DAA"/></marker>
        <marker id="ag" markerWidth="9" markerHeight="7" refX="9" refY="3.5" orient="auto"><polygon points="0 0,9 3.5,0 7" fill="#3dba6f"/></marker>
        <marker id="at" markerWidth="9" markerHeight="7" refX="9" refY="3.5" orient="auto"><polygon points="0 0,9 3.5,0 7" fill="#d4924a"/></marker>
      </defs>
      <g id="eg"></g>
      <g id="ng"></g>
    </svg>
  </div>

  <div class="right">
    <div class="rh">Attack Analysis</div>
    <div id="sb">
      <div class="sr"><span class="sl">Status</span><span class="sv" id="ss" style="color:var(--mt)">Idle</span></div>
      <div class="sr"><span class="sl">Path Cost</span><span class="sv" id="sc" style="color:var(--mt)">—</span></div>
      <div class="sr"><span class="sl">Step</span><span class="sv" id="sst" style="color:var(--mt)">0 / 0</span></div>
      <div class="pc" id="sp">Run an algorithm to see the attack path</div>
    </div>
    <div id="dw">
      <div class="rh">Distance Table (Dijkstra)</div>
      <div id="dt"></div>
    </div>
    <div id="lw">
      <div class="rh">Algorithm Log</div>
      <div id="lb"><span style="color:var(--ft)">Waiting...</span></div>
    </div>
  </div>
</div>

<div class="ctrl">
  <div class="cg">
    <button class="btn pr" id="rb" onclick="runC()">&#9654; Run</button>
    <button class="btn" onclick="rst()">&#9632; Reset</button>
    <button class="btn" onclick="showCmp()">Compare All</button>
  </div>
  <div class="sep"></div>
  <div class="cg">
    <span class="cl">Fast</span>
    <input type="range" id="spdr" min="100" max="1500" value="700" step="100"
           oninput="spd=parseInt(this.value);updSpd(this.value)">
    <span class="cl">Slow</span>
    <span class="cl" id="spdl" style="min-width:60px;color:var(--p)">&nbsp;Medium</span>
  </div>
  <div class="sep"></div>
  <div class="cg">
    <span class="cl">Honeypots</span>
    <span id="hb"></span>
  </div>
</div>

<div id="co">
  <div class="cb">
    <h2>Algorithm Comparison</h2>
    <div id="cc"></div>
    <p class="note">* Dijkstra uses weighted cost. BFS and DFS use hop count and do not route through the HONEYPOT node — only Dijkstra is cost-aware and can be lured by the trap.</p>
    <button class="btn" style="margin-top:14px;float:right"
            onclick="document.getElementById('co').classList.remove('show')">Close</button>
  </div>
</div>

<script>
// ── State ─────────────────────────────────────────────────────────────────────
let G=null, algo='dijkstra', steps=[], idx=0, tmr=null, spd=700, running=false;

// ── Theme ─────────────────────────────────────────────────────────────────────
function toggleTheme(){
  const t=document.documentElement.getAttribute('data-theme')==='dark'?'light':'dark';
  document.documentElement.setAttribute('data-theme',t);
  document.getElementById('thbtn').textContent=t==='dark'?'☀':'☾';
  G&&draw();
}

// ── Node colours (reads CSS vars) ─────────────────────────────────────────────
const TYPE_VAR={attacker:'att',target:'tgt',infra:'inf',server:'srv',endpoint:'ep',critical:'crt',honeypot:'hp'};
function getCSS(v){return getComputedStyle(document.documentElement).getPropertyValue(v).trim();}
function nodeCol(n){
  const k=n.active_hp?'hp':n.id==='HONEYPOT'?'off':TYPE_VAR[n.type]||'srv';
  return{f:getCSS(`--nc-${k}`),s:getCSS(`--ns-${k}`),t:getCSS(`--nt-${k}`)};
}

// ── SVG helper ────────────────────────────────────────────────────────────────
function sv(tag){return document.createElementNS('http://www.w3.org/2000/svg',tag);}

// ── Init ──────────────────────────────────────────────────────────────────────
async function init(){
  const r=await fetch('/api/graph');
  G=await r.json();
  draw(); buildHb();
}

// ── Draw graph ────────────────────────────────────────────────────────────────
function draw(){
  if(!G)return;
  const EL=document.getElementById('eg'),NL=document.getElementById('ng');
  EL.innerHTML=''; NL.innerHTML='';

  G.edges.forEach(e=>{
    if(!e.visible)return;
    const n1=G.nodes.find(n=>n.id===e.from), n2=G.nodes.find(n=>n.id===e.to);
    if(!n1||!n2)return;
    const R=33,dx=n2.pos.x-n1.pos.x,dy=n2.pos.y-n1.pos.y,d=Math.sqrt(dx*dx+dy*dy)||1;
    const x1=n1.pos.x+dx/d*R, y1=n1.pos.y+dy/d*R;
    const x2=n2.pos.x-dx/d*R, y2=n2.pos.y-dy/d*R;
    const cpx=(x1+x2)/2-dy*.15, cpy=(y1+y2)/2+dx*.15;

    const p=sv('path');
    p.setAttribute('d',`M${x1} ${y1} Q${cpx} ${cpy} ${x2} ${y2}`);
    p.setAttribute('stroke',getCSS('--pan3')); p.setAttribute('stroke-width','2');
    p.setAttribute('fill','none'); p.setAttribute('marker-end','url(#a0)');
    p.setAttribute('id',`ep-${e.from}-${e.to}`);
    EL.appendChild(p);

    // Weight badge
    const mx=(x1+2*cpx+x2)/4, my=(y1+2*cpy+y2)/4;
    const bg=sv('rect');
    bg.setAttribute('x',mx-10); bg.setAttribute('y',my-8);
    bg.setAttribute('width','20'); bg.setAttribute('height','14');
    bg.setAttribute('rx','3'); bg.setAttribute('fill',getCSS('--pan'));
    EL.appendChild(bg);
    const t=sv('text');
    t.setAttribute('x',mx); t.setAttribute('y',my+4);
    t.setAttribute('text-anchor','middle'); t.setAttribute('font-size','10');
    t.setAttribute('font-family',"'Space Grotesk',sans-serif");
    t.setAttribute('fill',getCSS('--ft'));
    t.setAttribute('id',`et-${e.from}-${e.to}`);
    t.textContent=e.weight;
    EL.appendChild(t);
  });

  G.nodes.forEach(n=>{
    const c=nodeCol(n), g=sv('g');
    g.setAttribute('id','nd-'+n.id);
    if(n.trigger){g.style.cursor='pointer'; g.addEventListener('click',()=>togHp(n.id));}

    if(n.active_hp){
      const r=sv('circle');
      r.setAttribute('cx',n.pos.x); r.setAttribute('cy',n.pos.y); r.setAttribute('r','42');
      r.setAttribute('fill','none'); r.setAttribute('stroke',getCSS('--hn'));
      r.setAttribute('stroke-width','1.2'); r.setAttribute('stroke-dasharray','5 4');
      r.setAttribute('opacity','.5');
      g.appendChild(r);
    }

    const ci=sv('circle');
    ci.setAttribute('cx',n.pos.x); ci.setAttribute('cy',n.pos.y); ci.setAttribute('r','33');
    ci.setAttribute('fill',c.f); ci.setAttribute('stroke',c.s);
    ci.setAttribute('stroke-width',n.active_hp?'2.5':'1.8');
    ci.setAttribute('id','nc-'+n.id);
    g.appendChild(ci);

    const parts=n.id.split('_'), lh=14, sy=n.pos.y-(parts.length-1)*lh/2+4;
    parts.forEach((p,i)=>{
      const t=sv('text');
      t.setAttribute('x',n.pos.x); t.setAttribute('y',sy+i*lh);
      t.setAttribute('text-anchor','middle'); t.setAttribute('dominant-baseline','middle');
      t.setAttribute('font-size','9.5'); t.setAttribute('font-weight','700');
      t.setAttribute('font-family',"'Space Grotesk',sans-serif");
      t.setAttribute('fill',c.t); t.setAttribute('pointer-events','none');
      t.textContent=p; g.appendChild(t);
    });

    if(n.trigger){
      const dot=sv('circle');
      dot.setAttribute('cx',n.pos.x+22); dot.setAttribute('cy',n.pos.y-22); dot.setAttribute('r','6');
      dot.setAttribute('fill',n.active_hp?getCSS('--hn'):getCSS('--pan3'));
      dot.setAttribute('stroke',n.active_hp?getCSS('--p'):getCSS('--brd2'));
      dot.setAttribute('stroke-width','1.2');
      g.appendChild(dot);
    }
    NL.appendChild(g);
  });

  const hpList=G.honeypots.length?G.honeypots.join(', '):'none';
  document.getElementById('gbar').textContent=
    `Active honeypots: ${hpList}   |   Nodes: ${G.nodes.length}   |   Edges: ${G.edges.filter(e=>e.visible).length}   |   Source: INTERNET   |   Target: DATABASE`;
}

// ── Animate node / edge ───────────────────────────────────────────────────────
function setN(id,th){
  const c=document.getElementById('nc-'+id);
  if(!c)return;
  if(th==='rst'){const n=G.nodes.find(x=>x.id===id);const col=nodeCol(n);c.setAttribute('fill',col.f);c.setAttribute('stroke',col.s);return;}
  const fills={visited:'--na-vis',current:'--na-cur',path:'--na-pth',trapped:'--na-trp'};
  const strks={visited:'--sa-vis',current:'--sa-cur',path:'--sa-pth',trapped:'--sa-trp'};
  c.setAttribute('fill',getCSS(fills[th]||fills.visited));
  c.setAttribute('stroke',getCSS(strks[th]||strks.visited));
}

function setE(f,t,th){
  const p=document.getElementById(`ep-${f}-${t}`);
  const lb=document.getElementById(`et-${f}-${t}`);
  if(!p)return;
  const M={visited:'ap',path:'ag',trapped:'at',rst:'a0'};
  const clr={visited:getCSS('--p'),path:getCSS('--gr'),trapped:getCSS('--hn'),rst:getCSS('--pan3')};
  p.setAttribute('stroke',clr[th]||clr.rst);
  p.setAttribute('stroke-width',th==='rst'?'2':'3');
  p.setAttribute('marker-end',`url(#${M[th]||'a0'})`);
  if(lb)lb.setAttribute('fill',th==='rst'?getCSS('--ft'):clr[th]);
}

// ── Reset ─────────────────────────────────────────────────────────────────────
function rst(){
  if(tmr){clearInterval(tmr);tmr=null;}
  running=false; steps=[]; idx=0;
  document.getElementById('rb').textContent='▶ Run';
  document.getElementById('ss').textContent='Idle'; document.getElementById('ss').style.color='var(--mt)';
  document.getElementById('sc').textContent='—';    document.getElementById('sc').style.color='var(--mt)';
  document.getElementById('sst').textContent='0 / 0';
  document.getElementById('sp').textContent='Run an algorithm to see the attack path';
  document.getElementById('sp').style.color='var(--mt)';
  document.getElementById('lb').innerHTML='<span style="color:var(--ft)">Waiting...</span>';
  document.getElementById('dt').innerHTML='';
  G&&draw();
}

// ── Run ───────────────────────────────────────────────────────────────────────
async function runC(){
  if(running){clearInterval(tmr);tmr=null;running=false;document.getElementById('rb').textContent='▶ Resume';return;}
  if(steps.length&&idx<steps.length){running=true;document.getElementById('rb').textContent='⏸ Pause';loop();return;}
  rst();
  const r=await fetch('/api/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({algorithm:algo})});
  const d=await r.json();
  steps=d.steps; idx=0; running=true;
  document.getElementById('rb').textContent='⏸ Pause';
  document.getElementById('sst').textContent=`0 / ${steps.length}`;
  loop();
}

function loop(){
  tmr=setInterval(()=>{
    if(idx>=steps.length){clearInterval(tmr);tmr=null;running=false;document.getElementById('rb').textContent='▶ Restart';return;}
    doStep(steps[idx]); idx++;
    document.getElementById('sst').textContent=`${idx} / ${steps.length}`;
  }, spd);
}

function doStep(s){
  const lb=document.getElementById('lb');
  if(s.type==='init'){log(s.message,'i');}
  else if(s.type==='visit'){
    (s.visited||[]).forEach(v=>{if(v!==s.node)setN(v,'visited');});
    setN(s.node,'current');
    (s.relaxed||[]).forEach(r=>{
      setE(r.from,r.to,'visited');
      log(`  RELAX: ${r.from} → ${r.to}   ${r.old} → ${r.new}  (w=${r.w})`,'r');
    });
    log(s.message,'v');
    if(s.dist&&algo==='dijkstra'){
      document.getElementById('dt').innerHTML=Object.entries(s.dist).map(([k,v])=>
        `<div class="dr"><span class="dk">${k}</span><span class="dv ${v==='INF'?'inf':''}">${v}</span></div>`
      ).join('');
    }
  }
  else if(s.type==='found'){
    const th=s.trapped?'trapped':'path';
    s.path.forEach(n=>setN(n,th));
    for(let i=0;i<s.path.length-1;i++)setE(s.path[i],s.path[i+1],th);
    document.getElementById('ss').textContent=s.trapped?'HONEYPOT TRAP':'DATABASE REACHED';
    document.getElementById('ss').style.color=s.trapped?'var(--hn)':'var(--gr)';
    document.getElementById('sc').textContent=s.cost;
    document.getElementById('sc').style.color=s.trapped?'var(--hn)':'var(--p)';
    document.getElementById('sp').textContent=s.path.join(' → ');
    document.getElementById('sp').style.color=s.trapped?'var(--hn)':'var(--gr)';
    log(s.message,s.trapped?'t':'f');
  }
  lb.scrollTop=lb.scrollHeight;
}

function log(msg,c){
  const d=document.createElement('div');
  const m={i:'li',v:'lv',r:'lr',f:'lf',t:'lt'};
  d.className=m[c]||'lv'; d.textContent='> '+msg;
  document.getElementById('lb').appendChild(d);
}

// ── Algo tab ──────────────────────────────────────────────────────────────────
function selA(a){
  algo=a;
  document.querySelectorAll('.tabs button').forEach((b,i)=>{b.classList.toggle('on',['dijkstra','bfs','dfs'][i]===a);});
  document.getElementById('dw').style.display=a==='dijkstra'?'':'none';
  rst();
}

// ── Honeypot ──────────────────────────────────────────────────────────────────
async function togHp(node){
  await fetch('/api/toggle',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({node})});
  const r=await fetch('/api/graph'); G=await r.json();
  rst(); buildHb();
}
function buildHb(){
  const c=document.getElementById('hb'); c.innerHTML='';
  if(!G)return;
  G.nodes.filter(n=>n.trigger).forEach(n=>{
    const b=document.createElement('button');
    b.className='hb'+(n.active_hp?' on':'');
    b.textContent=n.id.replace('_SERVER','').replace('_',' ');
    b.onclick=()=>togHp(n.id);
    c.appendChild(b);
  });
}

// ── Compare ───────────────────────────────────────────────────────────────────
async function showCmp(){
  const r=await fetch('/api/compare'); const d=await r.json();
  const rows=Object.entries(d).map(([a,x])=>{
    const tag=x.trapped
      ?'<span class="tag ttr">HONEYPOT TRAP</span>'
      :x.path.includes('DATABASE')
        ?'<span class="tag tbd">DATABASE BREACHED</span>'
        :'<span class="tag tok">SECURE</span>';
    const costLabel=a==='dijkstra'?x.cost:`${x.cost} hops`;
    return`<tr><td style="color:var(--p);font-family:'Space Grotesk',sans-serif;font-weight:700">${a.toUpperCase()}</td><td style="color:var(--mt);font-size:10px">${x.path.join(' → ')}</td><td>${costLabel}</td><td>${x.steps}</td><td>${tag}</td></tr>`;
  }).join('');
  document.getElementById('cc').innerHTML=
    `<table><tr><th>Algorithm</th><th>Path</th><th>Cost</th><th>Steps</th><th>Result</th></tr>${rows}</table>`;
  document.getElementById('co').classList.add('show');
}

// Fix #8: spd = this.value (higher value = slower, labeled accordingly)
function updSpd(v){
  const lbl={100:'Very fast',500:'Fast',700:'Medium',1100:'Slow',1500:'Very slow'};
  const k=Object.keys(lbl).reduce((a,b)=>Math.abs(b-v)<Math.abs(a-v)?b:a);
  document.getElementById('spdl').textContent=lbl[k]||'Medium';
}

init();
</script>
</body>
</html>"""

if __name__ == '__main__':
    print("\n" + "=" * 48)
    print("  Honeypot Network Defender - Web Edition")
    print("=" * 48)
    print("\n  Open:  http://127.0.0.1:5000")
    print("  Stop:  CTRL + C\n")
    app.run(debug=False, port=5000)
