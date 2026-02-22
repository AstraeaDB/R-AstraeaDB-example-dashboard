# AstraeaDB Dashboard

An interactive R/Shiny dashboard for real-time network traffic analysis, powered by [AstraeaDB](https://github.com/AstraeaDB). Together with [pcap-to-graph](https://github.com/AstraeaDB/pcap-to-graph) and the AstraeaDB graph database, this dashboard demonstrates a model SIEM (Security Information and Event Management) pipeline built entirely on graph-native infrastructure.

## A Model SIEM with AstraeaDB

Traditional SIEM platforms rely on log aggregation, flat indexing, and rule-based correlation. AstraeaDB takes a fundamentally different approach: network activity is captured, stored, and analyzed as a **property graph**, making entity relationships first-class citizens of the data model rather than something reconstructed at query time.

The three projects in this ecosystem form a complete capture-to-dashboard pipeline:

```
 Live Network Traffic
        │
        ▼
┌──────────────────┐
│  pcap-to-graph   │   Capture & ingest: sniffs packets from a live
│  (Rust)          │   interface, aggregates flows, and streams them
│                  │   into AstraeaDB as IP nodes and flow edges
└────────┬─────────┘
         │ gRPC
         ▼
┌──────────────────┐
│   AstraeaDB      │   Storage & query: a graph database with temporal
│   (Rust)         │   edges, vector indexing, community detection,
│                  │   and PageRank — built for this workload
└────────┬─────────┘
         │ JSON/TCP or Arrow Flight
         ▼
┌──────────────────┐
│  AstraeaDB       │   Analysis & visualization: this Shiny dashboard
│  Dashboard       │   queries the database, computes analytics, and
│  (R/Shiny)       │   renders real-time views of network behavior
└──────────────────┘
```

### Why a graph database for SIEM?

In a graph model, IPs are nodes and network flows are edges. This means questions that are expensive or awkward in traditional SIEMs become natural graph queries:

- **Lateral movement detection** — multi-hop path traversals between compromised hosts
- **Community detection** — automatic clustering of hosts that communicate frequently, surfacing C2 infrastructure or shadow IT
- **Centrality analysis** — PageRank and degree centrality identify the most influential or most-contacted hosts on the network
- **Temporal correlation** — edges carry time validity windows, enabling queries like "what changed in the last 5 minutes?" without scanning logs
- **Anomaly detection** — fan-out analysis, port reconnaissance patterns, and traffic asymmetry fall directly out of the graph structure

### 1. pcap-to-graph — Capture & Ingest

[pcap-to-graph](https://github.com/AstraeaDB/pcap-to-graph) is a Rust-based packet capture agent that sniffs live network traffic and transforms it into a graph representation:

- Captures packets via `pnet` without requiring full root privileges (macOS, Linux)
- Batches packets by count or time window, then aggregates them into network flows using Polars DataFrames
- Classifies destination ports using a heuristic that prioritizes well-known services
- Streams the resulting IP nodes and flow edges to AstraeaDB over gRPC

Each flow edge carries protocol type, service classification, byte counts, packet counts, and temporal validity — everything the dashboard needs for analysis.

### 2. AstraeaDB — Storage & Query Engine

AstraeaDB is a Rust-based graph database designed for workloads like this:

- **Vector-property graph model** with temporal edge validity
- **Three transport protocols**: JSON/TCP (port 7687), gRPC (port 7688), Arrow Flight (port 7689)
- **Built-in graph algorithms**: PageRank, Louvain community detection, shortest path
- **GQL/Cypher query language** with support for MATCH, WHERE, ORDER BY, LIMIT, SKIP, DISTINCT
- **MVCC transactions** with WAL for durability

The R client package ([R-AstraeaDB](https://github.com/AstraeaDB/R-AstraeaDB)) provides full access to AstraeaDB from R, supporting both JSON/TCP and Arrow Flight transports.

### 3. AstraeaDB Dashboard — Analysis & Visualization

This dashboard connects to AstraeaDB via the R client, fetches network traffic data, and provides seven interactive analysis views:

| Tab | What it shows |
|-----|---------------|
| **Overview** | Unique IPs, total packets, protocol distribution, byte counts |
| **Top Talkers** | Highest-volume source IPs by packets and bytes; busiest conversations |
| **Port Analysis** | Most-targeted destination ports with service names; port-protocol heatmap |
| **Temporal** | Packet rate over time, protocol volume trends, flow duration distribution |
| **Network Graph** | Interactive graph visualization with community detection and PageRank centrality |
| **Anomalies** | Port scan detection, reconnaissance patterns, traffic asymmetry indicators |
| **Payload** | Flow size distribution, per-protocol packet size profiles |

The dashboard auto-refreshes every 60 seconds and supports manual refresh, providing a near-real-time operational view of network activity.

## Screenshots

### Overview
![Overview dashboard showing protocol distribution, packet counts, and traffic summary](img/overview.png)

### Temporal Analysis
![Temporal view showing packet rate over time and protocol volume trends](img/temporal.png)

### Network Graph
![Interactive network graph with community detection and PageRank centrality](img/network-graph.png)

### Payload Analysis
![Payload view showing flow size distribution and per-protocol packet size profiles](img/payload.png)

## Getting Started

### Prerequisites

- A running AstraeaDB instance (default: `localhost:7687`)
- R (>= 4.0) with the following packages: `shiny`, `shinydashboard`, `shinyWidgets`, `dplyr`, `data.table`, `ggplot2`, `DT`, `igraph`, `visNetwork`, `scales`
- The [R-AstraeaDB](https://github.com/AstraeaDB/R-AstraeaDB) client package

### Running the full pipeline

1. **Start AstraeaDB**

   ```bash
   cd /path/to/astraeadb
   cargo run --release
   ```

2. **Start capturing traffic with pcap-to-graph**

   ```bash
   cd /path/to/pcap-to-graph
   cargo run --release -- --interface en0
   ```

   This begins sniffing packets on the specified interface and streaming flow data into AstraeaDB.

3. **Launch the dashboard**

   ```r
   shiny::runApp("app.R")
   ```

   The dashboard connects to AstraeaDB, loads existing traffic data, and begins auto-refreshing every 60 seconds.

### What you'll see

Within a few minutes of capturing traffic, the dashboard will populate with:

- A protocol breakdown of your network activity
- The most active hosts on your network and who they talk to
- Which ports and services are being accessed
- A network graph showing community structure among communicating hosts
- Anomaly indicators flagging potential port scans or unusual traffic patterns

This is a functional SIEM built on three focused components — a packet capture agent, a graph database, and an analytical dashboard — demonstrating that graph-native infrastructure can replace the log-centric architectures of traditional SIEM platforms.

## Contact

Jim Harris — jimeharrisjr@gmail.com
