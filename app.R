## app.R — AstraeaDB IP Traffic Analysis Dashboard
library(shiny)
library(shinydashboard)
library(shinyWidgets)
library(dplyr)
library(data.table)
library(ggplot2)
library(DT)
library(AstraeaDB)
library(igraph)
library(visNetwork)
library(scales)

# Fix namespace conflict: jsonlite::validate masks shiny::validate when
# jsonlite is loaded (directly or by a dependency like RStudio).
# jsonlite::validate(txt) expects a character string and throws
# "is.character(txt) is not TRUE" when shiny's need() returns NULL.
validate <- shiny::validate

# ── Helper: flatten list columns from query results (NULL -> NA) ──────────────
unbox_col <- function(x) {
  sapply(x, function(el) if (is.null(el) || length(el) == 0) NA else el[[1]])
}

# ── UI ────────────────────────────────────────────────────────────────────────
ui <- dashboardPage(
  title = "AstraeaDB Traffic Monitor", skin = "blue",

  dashboardHeader(title = "AstraeaDB Traffic Monitor"),

  dashboardSidebar(
    sidebarMenu(
      id = "tabs",
      menuItem("Overview",      tabName = "overview",   icon = icon("dashboard")),
      menuItem("Top Talkers",   tabName = "talkers",    icon = icon("ranking-star")),
      menuItem("Port Analysis", tabName = "ports",      icon = icon("plug")),
      menuItem("Temporal",      tabName = "temporal",    icon = icon("clock")),
      menuItem("Network Graph", tabName = "graph",      icon = icon("project-diagram")),
      menuItem("Anomalies",     tabName = "anomalies",  icon = icon("triangle-exclamation")),
      menuItem("Payload",       tabName = "payload",    icon = icon("weight-hanging"))
    ),
    tags$hr(),
    actionButton("refresh_btn", "Refresh Data", icon = icon("sync"),
                 style = "margin: 10px 15px; width: calc(100% - 30px);"),
    tags$hr(),
    uiOutput("connection_status"),
    width = 220
  ),

  dashboardBody(
    tags$head(tags$script(src = "message-handler.js")),
    tabItems(

      # ── Overview tab ──────────────────────────────────────────
      tabItem(tabName = "overview",
        fluidRow(
          valueBoxOutput("vb_unique_ips",  width = 3),
          valueBoxOutput("vb_total_pkts",  width = 3),
          valueBoxOutput("vb_protocols",   width = 3),
          valueBoxOutput("vb_total_bytes", width = 3)
        ),
        fluidRow(
          box(title = "Protocol Distribution", status = "primary",
              solidHeader = TRUE, width = 6, plotOutput("proto_bar")),
          box(title = "Protocol Summary", status = "primary",
              solidHeader = TRUE, width = 6, DT::dataTableOutput("proto_table"))
        )
      ),

      # ── Top Talkers tab ───────────────────────────────────────
      tabItem(tabName = "talkers",
        fluidRow(
          box(title = "Top 20 Source IPs by Packet Count", status = "info",
              solidHeader = TRUE, width = 6, plotOutput("top_senders_pkts")),
          box(title = "Top 20 Source IPs by Bytes Sent", status = "info",
              solidHeader = TRUE, width = 6, plotOutput("top_senders_bytes"))
        ),
        fluidRow(
          box(title = "Busiest IP-Pair Conversations", status = "info",
              solidHeader = TRUE, width = 12, DT::dataTableOutput("top_pairs"))
        )
      ),

      # ── Port Analysis tab ─────────────────────────────────────
      tabItem(tabName = "ports",
        fluidRow(
          box(title = "Top 20 Destination Ports", status = "warning",
              solidHeader = TRUE, width = 6, plotOutput("top_ports_bar")),
          box(title = "Port-Protocol Heatmap", status = "warning",
              solidHeader = TRUE, width = 6, plotOutput("port_proto_heatmap"))
        )
      ),

      # ── Temporal tab ──────────────────────────────────────────
      tabItem(tabName = "temporal",
        fluidRow(
          box(title = "Packet Rate Over Time", status = "success",
              solidHeader = TRUE, width = 12, plotOutput("time_series"))
        ),
        fluidRow(
          box(title = "Traffic Volume by Protocol Over Time", status = "success",
              solidHeader = TRUE, width = 12, plotOutput("time_proto_area"))
        ),
        fluidRow(
          box(title = "Flow Duration Distribution", status = "success",
              solidHeader = TRUE, width = 12, plotOutput("flow_duration_hist"))
        )
      ),

      # ── Network Graph tab ─────────────────────────────────────
      tabItem(tabName = "graph",
        fluidRow(
          box(title = "Interactive Network Graph (top 100 nodes by degree)",
              status = "primary", solidHeader = TRUE, width = 12,
              visNetworkOutput("vis_network", height = "500px"))
        ),
        fluidRow(
          box(title = "Degree Distribution", status = "primary",
              solidHeader = TRUE, width = 6, plotOutput("degree_hist")),
          box(title = "Community Sizes", status = "primary",
              solidHeader = TRUE, width = 6, DT::dataTableOutput("community_table"))
        ),
        fluidRow(
          box(title = "Top 20 IPs by PageRank", status = "primary",
              solidHeader = TRUE, width = 12, DT::dataTableOutput("centrality_table"))
        )
      ),

      # ── Anomalies tab ─────────────────────────────────────────
      tabItem(tabName = "anomalies",
        fluidRow(
          box(title = "High Destination Fan-Out (Potential Scanners)",
              status = "danger", solidHeader = TRUE, width = 6,
              plotOutput("scanner_bar")),
          box(title = "Port Reconnaissance (Many Distinct Ports)",
              status = "danger", solidHeader = TRUE, width = 6,
              plotOutput("recon_bar"))
        ),
        fluidRow(
          box(title = "Send/Receive Asymmetry", status = "danger",
              solidHeader = TRUE, width = 6, plotOutput("asymmetry_scatter")),
          box(title = "Anomaly Indicators", status = "danger",
              solidHeader = TRUE, width = 6, DT::dataTableOutput("anomaly_table"))
        )
      ),

      # ── Payload tab ───────────────────────────────────────────
      tabItem(tabName = "payload",
        fluidRow(
          box(title = "Flow Size Distribution", status = "info",
              solidHeader = TRUE, width = 6, plotOutput("payload_hist")),
          box(title = "Avg Packet Size by Protocol", status = "info",
              solidHeader = TRUE, width = 6, plotOutput("payload_violin"))
        ),
        fluidRow(
          box(title = "Packets per Flow Distribution", status = "info",
              solidHeader = TRUE, width = 12, plotOutput("payload_ratio_hist"))
        )
      )
    ) # end tabItems
  ) # end dashboardBody
) # end dashboardPage


# ── SERVER ────────────────────────────────────────────────────────────────────
server <- function(input, output, session) {

  # Reactive storage for connection and data.
  # edges_dt stores pre-aggregated flow edges directly from the DB.
  db <- reactiveValues(
    client        = NULL,
    connected     = FALSE,
    nodes_dt      = data.table(),
    edges_dt      = data.table(),   # pre-aggregated flows from DB
    edges_fully_loaded = FALSE,
    last_refresh  = NULL,
    error_msg     = NULL
  )

  # Non-reactive environment for background work.
  bg_env <- new.env(parent = emptyenv())
  bg_env$ts_client   <- NULL
  bg_env$edge_client <- NULL

  # ── Connect to AstraeaDB ──────────────────────────────────────────────────
  # Helper: open a connection with a longer socket timeout than the default
  # 5 seconds in AstraeaClient$connect(). Needed because large GQL responses
 # (65k+ edges) can take longer than 5s for the server to serialize and send.
  connect_with_timeout <- function(host = "127.0.0.1", port = 7687L,
                                   timeout = 120) {
    client <- AstraeaClient$new(host = host, port = port)
    # Replace the default 5-second socket with a longer timeout
    client$con <- socketConnection(
      host = host, port = port, open = "r+b",
      blocking = TRUE, timeout = timeout
    )
    client
  }

  try_connect <- function() {
    # Cleanly close any existing dead connection before opening a new one
    if (!is.null(db$client)) {
      message("[AstraeaDB] Disconnecting old client...")
      tryCatch(db$client$disconnect(), error = function(e) NULL)
      db$client <- NULL
    }
    tryCatch({
      message("[AstraeaDB] Connecting...")
      client <- connect_with_timeout()
      client$ping()
      db$client    <- client
      db$connected <- TRUE
      db$error_msg <- NULL
      message("[AstraeaDB] Connected successfully")
    }, error = function(e) {
      db$client    <- NULL
      db$connected <- FALSE
      db$error_msg <- conditionMessage(e)
      message("[AstraeaDB] Connection failed: ", conditionMessage(e))
    })
  }

  # ── Parse flow edges from a GQL result (new pre-aggregated schema) ───────
  parse_edges <- function(edge_result) {
    edges_list <- lapply(edge_result$rows, function(row) {
      list(
        edge_id      = row[[1]],
        src_ip       = row[[2]],
        dst_ip       = row[[3]],
        protocol     = row[[4]] %||% "IP",
        service_port = row[[5]] %||% NA_integer_,
        service_name = row[[6]] %||% NA_character_,
        flow_count   = row[[7]] %||% 1L,
        total_bytes  = row[[8]] %||% NA_integer_
      )
    })
    dt <- rbindlist(edges_list, fill = TRUE)
    if (nrow(dt) == 0) return(dt)

    # Flatten any list columns from query results
    for (col in names(dt)) {
      if (is.list(dt[[col]])) {
        set(dt, j = col, value = unbox_col(dt[[col]]))
      }
    }

    # Coerce types
    dt[, edge_id      := as.character(edge_id)]
    dt[, src_ip       := as.character(src_ip)]
    dt[, dst_ip       := as.character(dst_ip)]
    dt[, protocol     := as.character(protocol)]
    dt[, service_port_int := suppressWarnings(as.integer(service_port))]
    dt[, service_name := as.character(service_name)]
    dt[, flow_count   := as.integer(flow_count)]
    dt[, total_bytes  := as.numeric(total_bytes)]

    # Fill missing service_name using package lookup
    dt[is.na(service_name) & !is.na(service_port_int),
       service_name := AstraeaDB::port_service_name(service_port_int)]

    # Initialize timestamp placeholders (populated by background fetcher)
    dt[, valid_from_ms := NA_real_]
    dt[, valid_to_ms   := NA_real_]

    dt
  }

  # ── Load data from AstraeaDB ──────────────────────────────────────────────
  load_data <- function() {
    if (!db$connected || is.null(db$client)) try_connect()
    if (!db$connected) return(invisible(NULL))

    tryCatch({
      client <- db$client

      # Fetch nodes (always full refresh — small and fast)
      message("[AstraeaDB] Querying nodes...")
      node_result <- client$query("MATCH (n:IPAddress) RETURN n")
      nodes_list <- lapply(node_result$rows, function(row) {
        n <- row[[1]]
        list(node_id = n$id, ip = n$properties$ip %||% NA_character_)
      })
      db$nodes_dt <- rbindlist(nodes_list)
      message("[AstraeaDB] Got ", nrow(db$nodes_dt), " nodes")

      # Only fetch edges on initial load (empty table) or manual refresh.
      # Background edge loader handles progressive loading after this.
      if (nrow(db$edges_dt) == 0) {
        edge_limit <- 5000L
        message("[AstraeaDB] Querying flow edges (limit ", edge_limit, ")...")
        edge_result <- client$query(paste0(
          "MATCH (s:IPAddress)-[e]->(d:IPAddress)
           RETURN id(e), s.ip, d.ip, type(e), e.service_port, e.service_name,
                  e.flow_count, e.total_bytes
           LIMIT ", edge_limit
        ))
        parsed <- parse_edges(edge_result)
        message("[AstraeaDB] Got ", nrow(parsed), " flow edges")

        if (nrow(parsed) > 0) {
          db$edges_dt <- parsed
        }
      }

      db$last_refresh <- Sys.time()
      db$error_msg    <- NULL
      message("[AstraeaDB] Data load complete")

    }, error = function(e) {
      message("[AstraeaDB] load_data ERROR: ", conditionMessage(e))
      db$error_msg <- conditionMessage(e)
      db$connected <- FALSE
    })
  }

  # ── Auto-refresh timer (60 seconds) ──────────────────────────────────────
  autoRefresh <- reactiveTimer(60000)

  observe({
    autoRefresh()
    load_data()
  })

  # Manual refresh — reset everything and re-fetch from scratch
  observeEvent(input$refresh_btn, {
    db$edges_dt <- data.table()
    db$edges_fully_loaded <- FALSE
    load_data()
  })

  # ── Background edge loader (fetches additional batches via SKIP/LIMIT) ────
  observe({
    invalidateLater(3000)
    isolate({
      if (db$edges_fully_loaded) return()
      if (nrow(db$edges_dt) == 0) return()

      if (is.null(bg_env$edge_client)) {
        bg_env$edge_client <- tryCatch(connect_with_timeout(timeout = 60),
                                       error = function(e) NULL)
        if (is.null(bg_env$edge_client)) return()
      }

      current_count <- nrow(db$edges_dt)
      batch_size <- 5000L
      message("[AstraeaDB] Background: loading edges SKIP ", current_count,
              " LIMIT ", batch_size, "...")

      res <- tryCatch({
        bg_env$edge_client$query(paste0(
          "MATCH (s:IPAddress)-[e]->(d:IPAddress)
           RETURN id(e), s.ip, d.ip, type(e), e.service_port, e.service_name,
                  e.flow_count, e.total_bytes
           SKIP ", current_count, " LIMIT ", batch_size
        ))
      }, error = function(e) e)

      if (inherits(res, "error")) {
        message("[AstraeaDB] Background edge load error: ", conditionMessage(res))
        tryCatch(bg_env$edge_client$disconnect(), error = function(e) NULL)
        bg_env$edge_client <- NULL
        return()
      }

      if (length(res$rows) == 0) {
        db$edges_fully_loaded <- TRUE
        message("[AstraeaDB] All edges loaded (", current_count, " flows)")
        return()
      }

      batch_dt <- parse_edges(res)
      db$edges_dt <- rbindlist(list(db$edges_dt, batch_dt),
                               use.names = TRUE, fill = TRUE)
      message("[AstraeaDB] Background: now ", nrow(db$edges_dt), " flows")
    })
  })

  # ── Background timestamp fetcher (own connection, updates edges_dt in-place)
  observe({
    invalidateLater(5000)
    isolate({
      if (nrow(db$edges_dt) == 0) return()

      missing_idx <- which(is.na(db$edges_dt$valid_from_ms))
      if (length(missing_idx) == 0) return()

      if (is.null(bg_env$ts_client)) {
        bg_env$ts_client <- tryCatch(connect_with_timeout(timeout = 30),
                                     error = function(e) NULL)
        if (is.null(bg_env$ts_client)) return()
      }

      # Process up to 50 edges per tick (get_edge is cheap)
      batch_idx <- head(missing_idx, 50)
      batch_eids <- db$edges_dt$edge_id[batch_idx]
      any_updated <- FALSE

      for (i in seq_along(batch_eids)) {
        res <- tryCatch(bg_env$ts_client$get_edge(batch_eids[i]),
                        error = function(e) e)
        if (inherits(res, "error")) {
          tryCatch(bg_env$ts_client$disconnect(), error = function(e) NULL)
          bg_env$ts_client <- NULL
          break
        }
        vf <- if (!is.null(res$valid_from)) res$valid_from else NA_real_
        vt <- if (!is.null(res$valid_to))   res$valid_to   else NA_real_
        set(db$edges_dt, i = batch_idx[i], j = "valid_from_ms", value = vf)
        set(db$edges_dt, i = batch_idx[i], j = "valid_to_ms",   value = vt)
        any_updated <- TRUE
      }

      # Derive POSIXct timestamps and flow duration for all rows with data
      if (any_updated) {
        if (!("timestamp" %in% names(db$edges_dt))) {
          db$edges_dt[, timestamp       := as.POSIXct(NA_real_, origin = "1970-01-01")]
          db$edges_dt[, timestamp_end   := as.POSIXct(NA_real_, origin = "1970-01-01")]
          db$edges_dt[, flow_duration_s := NA_real_]
        }
        db$edges_dt[!is.na(valid_from_ms) & is.na(timestamp),
          `:=`(
            timestamp       = as.POSIXct(valid_from_ms / 1000, origin = "1970-01-01"),
            timestamp_end   = as.POSIXct(valid_to_ms / 1000, origin = "1970-01-01"),
            flow_duration_s = (valid_to_ms - valid_from_ms) / 1000
          )]
        # Touch reactive to trigger downstream updates
        db$edges_dt <- db$edges_dt
      }
    })
  })

  # ── Connection status indicator ────────────────────────────────────────────
  output$connection_status <- renderUI({
    if (db$connected) {
      tags$div(style = "padding: 5px 15px; color: #00a65a;",
        icon("circle", style = "color: #00a65a;"),
        "Connected",
        if (!is.null(db$last_refresh))
          tags$br(tags$small(paste("Last:", format(db$last_refresh, "%H:%M:%S"))))
      )
    } else {
      tags$div(style = "padding: 5px 15px; color: #dd4b39;",
        icon("circle", style = "color: #dd4b39;"),
        "Disconnected",
        if (!is.null(db$error_msg))
          tags$br(tags$small(db$error_msg))
      )
    }
  })

  # Cleanup on session end
  session$onSessionEnded(function() {
    isolate({
      if (!is.null(db$client))
        tryCatch(db$client$disconnect(), error = function(e) NULL)
      if (!is.null(bg_env$ts_client))
        tryCatch(bg_env$ts_client$disconnect(), error = function(e) NULL)
      if (!is.null(bg_env$edge_client))
        tryCatch(bg_env$edge_client$disconnect(), error = function(e) NULL)
    })
  })

  # ══════════════════════════════════════════════════════════════════════════
  # DERIVED REACTIVE EXPRESSIONS
  # ══════════════════════════════════════════════════════════════════════════

  edges_valid <- reactive({
    req(nrow(db$edges_dt) > 0)
    db$edges_dt
  })

  nodes_valid <- reactive({
    req(nrow(db$nodes_dt) > 0)
    db$nodes_dt
  })

  # ── Protocol stats ──────────────────────────────────────────────────────
  proto_stats <- reactive({
    ed <- edges_valid()
    list(
      counts = ed[, .(N = sum(flow_count, na.rm = TRUE)),
                  by = protocol][order(-N)],
      bytes  = ed[, .(total_bytes  = sum(total_bytes, na.rm = TRUE),
                       mean_bytes   = round(sum(total_bytes, na.rm = TRUE) /
                                            sum(flow_count, na.rm = TRUE)),
                       packet_count = sum(flow_count, na.rm = TRUE),
                       flows        = .N),
                  by = protocol][order(-total_bytes)]
    )
  })

  # ── Top talkers ─────────────────────────────────────────────────────────
  top_talkers <- reactive({
    ed <- edges_valid()
    list(
      by_pkts  = ed[, .(N = sum(flow_count, na.rm = TRUE)),
                     by = src_ip][order(-N)][1:min(.N, 20)],
      by_bytes = ed[, .(total_bytes = sum(total_bytes, na.rm = TRUE)),
                     by = src_ip][order(-total_bytes)][1:min(.N, 20)],
      pairs    = ed[, .(packets = sum(flow_count, na.rm = TRUE),
                         bytes = sum(total_bytes, na.rm = TRUE),
                         flows = .N),
                    by = .(src_ip, dst_ip)][order(-packets)][1:min(.N, 20)]
    )
  })

  # ── Port stats ──────────────────────────────────────────────────────────
  port_stats <- reactive({
    ed <- edges_valid()
    port_counts <- ed[!is.na(service_port_int),
                      .(N = sum(flow_count, na.rm = TRUE),
                        service_name = first(service_name)),
                      by = service_port_int][order(-N)]
    port_counts[, label := fifelse(
      !is.na(service_name) & service_name != "",
      paste0(service_port_int, " (", service_name, ")"),
      as.character(service_port_int))]

    pp <- ed[!is.na(service_port_int),
             .(N = sum(flow_count, na.rm = TRUE)),
             by = .(protocol, service_port_int)][order(-N)]
    pp_top <- pp[service_port_int %in%
                   port_counts$service_port_int[1:min(nrow(port_counts), 15)]]

    list(top_ports = port_counts[1:min(.N, 20)], heatmap = pp_top)
  })

  # ── Temporal stats ──────────────────────────────────────────────────────
  temporal_stats <- reactive({
    ed <- edges_valid()
    ts_dt <- ed[!is.na(valid_from_ms)]
    req(nrow(ts_dt) > 0)
    ts_dt[, second := as.POSIXct(
      floor(valid_from_ms / 1000), origin = "1970-01-01")]
    list(
      rate  = ts_dt[, .(packets = sum(flow_count, na.rm = TRUE),
                         bytes = sum(total_bytes, na.rm = TRUE),
                         flows = .N),
                    by = second][order(second)],
      proto = ts_dt[, .(N = sum(flow_count, na.rm = TRUE)),
                    by = .(second, protocol)][order(second)],
      durations = ed[!is.na(flow_duration_s) & flow_duration_s > 0]
    )
  })

  # ── Graph / centrality ─────────────────────────────────────────────────
  graph_data <- reactive({
    ed <- edges_valid()
    nd <- nodes_valid()

    agg <- ed[, .(weight      = sum(flow_count, na.rm = TRUE),
                   total_bytes = sum(total_bytes, na.rm = TRUE),
                   num_flows   = .N),
              by = .(src_ip, dst_ip, protocol)]
    all_ips <- unique(c(ed$src_ip, ed$dst_ip, nd$ip))
    g <- graph_from_data_frame(
      d = agg[, .(from = src_ip, to = dst_ip, weight = weight,
                   protocol = protocol, total_bytes = total_bytes,
                   num_flows = num_flows)],
      directed = TRUE,
      vertices = data.frame(name = all_ips, stringsAsFactors = FALSE))

    gs <- simplify(g, edge.attr.comb = list(weight = "sum",
                                             total_bytes = "sum",
                                             num_flows = "sum",
                                             protocol = "first"))
    deg <- degree(gs, mode = "all")

    centrality_dt <- data.table(
      ip         = V(gs)$name,
      degree     = deg,
      in_degree  = degree(gs, mode = "in"),
      out_degree = degree(gs, mode = "out"),
      strength   = round(strength(gs, mode = "all"), 1),
      betweenness = round(betweenness(gs, directed = TRUE, normalized = TRUE), 6),
      pagerank   = round(page_rank(gs, directed = TRUE)$vector, 6)
    )
    setorder(centrality_dt, -pagerank)

    # Community detection
    g_undir <- as.undirected(gs, mode = "collapse",
                              edge.attr.comb = list(weight = "sum",
                                                    total_bytes = "sum",
                                                    num_flows = "sum",
                                                    protocol = "first"))
    comm <- NULL
    comm_sizes <- data.table()
    if (vcount(g_undir) >= 3) {
      comm <- cluster_louvain(g_undir, weights = E(g_undir)$weight)
      comm_dt <- data.table(ip = V(g_undir)$name, community = membership(comm))
      comm_sizes <- comm_dt[, .N, by = community][order(-N)]
      setnames(comm_sizes, "N", "members")
      V(g_undir)$community <- membership(comm)
    }

    list(gs = gs, g_undir = g_undir, deg = deg,
         centrality = centrality_dt, comm = comm,
         comm_sizes = comm_sizes)
  })

  # ── Anomaly stats ──────────────────────────────────────────────────────
  anomaly_data <- reactive({
    ed <- edges_valid()
    anomaly_dt <- ed[, .(
      unique_dst_ips   = uniqueN(dst_ip),
      unique_dst_ports = uniqueN(service_port_int, na.rm = TRUE),
      packets_sent     = sum(flow_count, na.rm = TRUE),
      bytes_sent       = sum(total_bytes, na.rm = TRUE)
    ), by = src_ip]

    incoming <- ed[, .(packets_received = sum(flow_count, na.rm = TRUE),
                        bytes_received = sum(total_bytes, na.rm = TRUE)),
                   by = .(dst_ip)]
    anomaly_dt <- merge(anomaly_dt, incoming,
                        by.x = "src_ip", by.y = "dst_ip", all.x = TRUE)
    anomaly_dt[is.na(packets_received), packets_received := 0L]
    anomaly_dt[is.na(bytes_received), bytes_received := 0L]
    anomaly_dt[, send_recv_ratio := fifelse(
      packets_received > 0,
      round(packets_sent / packets_received, 2), Inf)]

    scanner_thresh <- quantile(anomaly_dt$unique_dst_ips, 0.9, na.rm = TRUE)
    scanners <- anomaly_dt[unique_dst_ips >= max(scanner_thresh, 3)][order(-unique_dst_ips)]

    recon_thresh <- quantile(anomaly_dt$unique_dst_ports, 0.9, na.rm = TRUE)
    recon <- anomaly_dt[unique_dst_ports >= max(recon_thresh, 5)][order(-unique_dst_ports)]

    asym <- anomaly_dt[is.finite(send_recv_ratio)][order(-send_recv_ratio)]

    list(all = anomaly_dt, scanners = scanners, recon = recon, asym = asym)
  })

  # ══════════════════════════════════════════════════════════════════════════
  # OVERVIEW TAB OUTPUTS
  # ══════════════════════════════════════════════════════════════════════════

  output$vb_unique_ips <- renderValueBox({
    n <- if (nrow(db$nodes_dt) > 0) nrow(db$nodes_dt) else 0
    valueBox(format(n, big.mark = ","), "Unique IPs",
             icon = icon("server"), color = "aqua")
  })

  output$vb_total_pkts <- renderValueBox({
    n <- if (nrow(db$edges_dt) > 0) sum(db$edges_dt$flow_count, na.rm = TRUE) else 0
    valueBox(format(n, big.mark = ","), "Total Packets",
             icon = icon("envelope"), color = "green")
  })

  output$vb_protocols <- renderValueBox({
    n <- if (nrow(db$edges_dt) > 0) length(unique(db$edges_dt$protocol)) else 0
    valueBox(n, "Protocols", icon = icon("layer-group"), color = "yellow")
  })

  output$vb_total_bytes <- renderValueBox({
    b <- if (nrow(db$edges_dt) > 0) sum(db$edges_dt$total_bytes, na.rm = TRUE) else 0
    lbl <- if (b > 1e9) paste0(round(b / 1e9, 1), " GB")
           else if (b > 1e6) paste0(round(b / 1e6, 1), " MB")
           else if (b > 1e3) paste0(round(b / 1e3, 1), " KB")
           else paste(b, "B")
    valueBox(lbl, "Total Bytes", icon = icon("hard-drive"), color = "red")
  })

  output$proto_bar <- renderPlot({
    ps <- proto_stats()
    validate(need(nrow(ps$counts) > 0, "No protocol data available"))
    ggplot(ps$counts, aes(x = reorder(protocol, N), y = N, fill = protocol)) +
      geom_col(show.legend = FALSE) +
      coord_flip() +
      labs(x = "Protocol", y = "Packet count") +
      theme_minimal(base_size = 14)
  })

  output$proto_table <- DT::renderDataTable({
    ps <- proto_stats()
    validate(need(nrow(ps$bytes) > 0, "No data"))
    DT::datatable(ps$bytes, options = list(pageLength = 10, scrollX = TRUE),
                  rownames = FALSE)
  })

  # ══════════════════════════════════════════════════════════════════════════
  # TOP TALKERS TAB
  # ══════════════════════════════════════════════════════════════════════════

  output$top_senders_pkts <- renderPlot({
    tt <- top_talkers()
    dt <- copy(tt$by_pkts)
    setnames(dt, "N", "packets_sent", skip_absent = TRUE)
    validate(need(nrow(dt) > 0, "No data"))
    ggplot(dt, aes(x = reorder(src_ip, packets_sent), y = packets_sent)) +
      geom_col(fill = "#3498db") + coord_flip() +
      labs(x = NULL, y = "Packets sent") +
      theme_minimal(base_size = 13)
  })

  output$top_senders_bytes <- renderPlot({
    tt <- top_talkers()
    validate(need(nrow(tt$by_bytes) > 0, "No data"))
    ggplot(tt$by_bytes, aes(x = reorder(src_ip, total_bytes), y = total_bytes)) +
      geom_col(fill = "#2ecc71") + coord_flip() +
      labs(x = NULL, y = "Bytes") +
      scale_y_continuous(labels = label_bytes()) +
      theme_minimal(base_size = 13)
  })

  output$top_pairs <- DT::renderDataTable({
    tt <- top_talkers()
    validate(need(nrow(tt$pairs) > 0, "No data"))
    DT::datatable(tt$pairs, options = list(pageLength = 20, scrollX = TRUE),
                  rownames = FALSE)
  })

  # ══════════════════════════════════════════════════════════════════════════
  # PORT ANALYSIS TAB
  # ══════════════════════════════════════════════════════════════════════════

  output$top_ports_bar <- renderPlot({
    ps <- port_stats()
    validate(need(nrow(ps$top_ports) > 0, "No port data"))
    ggplot(ps$top_ports, aes(x = reorder(label, N), y = N)) +
      geom_col(fill = "#9b59b6") + coord_flip() +
      labs(x = NULL, y = "Packet count") +
      theme_minimal(base_size = 13)
  })

  output$port_proto_heatmap <- renderPlot({
    ps <- port_stats()
    validate(need(nrow(ps$heatmap) > 0, "No data for heatmap"))
    ggplot(ps$heatmap, aes(x = protocol, y = factor(service_port_int),
                            fill = log10(N + 1))) +
      geom_tile(color = "white") +
      scale_fill_viridis_c(name = "log10(packets)") +
      labs(x = "Protocol", y = "Service port") +
      theme_minimal(base_size = 13)
  })

  # ══════════════════════════════════════════════════════════════════════════
  # TEMPORAL TAB
  # ══════════════════════════════════════════════════════════════════════════

  output$time_series <- renderPlot({
    ts <- tryCatch(temporal_stats(), error = function(e) NULL)
    validate(need(!is.null(ts) && nrow(ts$rate) > 0, "No timestamp data available"))
    ggplot(ts$rate, aes(x = second, y = packets)) +
      geom_line(color = "#2c3e50", linewidth = 0.5) +
      geom_smooth(method = "loess", se = TRUE, color = "#e74c3c", span = 0.3) +
      labs(x = "Time", y = "Packets per second") +
      theme_minimal(base_size = 13)
  })

  output$time_proto_area <- renderPlot({
    ts <- tryCatch(temporal_stats(), error = function(e) NULL)
    validate(need(!is.null(ts) && nrow(ts$proto) > 0, "No timestamp data available"))
    ggplot(ts$proto, aes(x = second, y = N, fill = protocol)) +
      geom_area(alpha = 0.7, position = "stack") +
      labs(x = "Time", y = "Packets per second", fill = "Protocol") +
      theme_minimal(base_size = 13)
  })

  output$flow_duration_hist <- renderPlot({
    ts <- tryCatch(temporal_stats(), error = function(e) NULL)
    validate(need(!is.null(ts) && nrow(ts$durations) > 0,
                  "No flow duration data available yet"))
    ggplot(ts$durations, aes(x = flow_duration_s)) +
      geom_histogram(fill = "#2c3e50", color = "white", bins = 50) +
      scale_x_log10() +
      labs(x = "Duration (seconds, log scale)", y = "Number of flows") +
      theme_minimal(base_size = 13)
  })

  # ══════════════════════════════════════════════════════════════════════════
  # NETWORK GRAPH TAB
  # ══════════════════════════════════════════════════════════════════════════

  output$vis_network <- renderVisNetwork({
    gd <- graph_data()
    gs <- gd$gs
    g_undir <- gd$g_undir

    # Cap at top 100 nodes by degree for performance
    top_ips <- names(sort(gd$deg, decreasing = TRUE))[1:min(length(gd$deg), 100)]
    gs_sub <- induced_subgraph(gs, top_ips)

    vis_nodes <- data.frame(
      id    = V(gs_sub)$name,
      label = V(gs_sub)$name,
      value = as.numeric(strength(gs_sub, mode = "all")),
      stringsAsFactors = FALSE)

    if (!is.null(V(g_undir)$community)) {
      comm_map <- setNames(V(g_undir)$community, V(g_undir)$name)
      vis_nodes$group <- as.character(comm_map[vis_nodes$id])
    }

    if (ecount(gs_sub) > 0) {
      vis_edges <- data.frame(
        from   = ends(gs_sub, E(gs_sub))[, 1],
        to     = ends(gs_sub, E(gs_sub))[, 2],
        value  = E(gs_sub)$weight,
        title  = paste0(E(gs_sub)$protocol, " — ",
                        format(E(gs_sub)$weight, big.mark = ","), " pkts"),
        arrows = "to",
        stringsAsFactors = FALSE)
    } else {
      vis_edges <- data.frame(from = character(), to = character(),
                               stringsAsFactors = FALSE)
    }

    visNetwork(vis_nodes, vis_edges,
               main = paste(nrow(vis_nodes), "hosts,",
                            nrow(vis_edges), "connections")) %>%
      visOptions(highlightNearest = list(enabled = TRUE, degree = 1),
                 nodesIdSelection = TRUE) %>%
      visPhysics(solver = "forceAtlas2Based",
                 forceAtlas2Based = list(gravitationalConstant = -50)) %>%
      visInteraction(navigationButtons = TRUE)
  })

  output$degree_hist <- renderPlot({
    gd <- graph_data()
    validate(need(length(gd$deg) > 0, "No graph data"))
    ggplot(data.frame(degree = gd$deg), aes(x = degree)) +
      geom_histogram(fill = "#1abc9c", color = "white", bins = 30) +
      labs(x = "Degree", y = "Number of IPs") +
      theme_minimal(base_size = 13)
  })

  output$centrality_table <- DT::renderDataTable({
    gd <- graph_data()
    validate(need(nrow(gd$centrality) > 0, "No centrality data"))
    DT::datatable(head(gd$centrality, 20),
                  options = list(pageLength = 20, scrollX = TRUE),
                  rownames = FALSE)
  })

  output$community_table <- DT::renderDataTable({
    gd <- graph_data()
    validate(need(nrow(gd$comm_sizes) > 0, "No community data (need >= 3 nodes)"))
    DT::datatable(gd$comm_sizes,
                  options = list(pageLength = 10, scrollX = TRUE),
                  rownames = FALSE)
  })

  # ══════════════════════════════════════════════════════════════════════════
  # ANOMALIES TAB
  # ══════════════════════════════════════════════════════════════════════════

  output$scanner_bar <- renderPlot({
    ad <- anomaly_data()
    validate(need(nrow(ad$scanners) > 0, "No scanners detected"))
    ggplot(ad$scanners, aes(x = reorder(src_ip, unique_dst_ips),
                             y = unique_dst_ips)) +
      geom_col(fill = "#e74c3c") + coord_flip() +
      labs(x = NULL, y = "Unique destination IPs") +
      theme_minimal(base_size = 13)
  })

  output$recon_bar <- renderPlot({
    ad <- anomaly_data()
    validate(need(nrow(ad$recon) > 0, "No port reconnaissance detected"))
    ggplot(ad$recon, aes(x = reorder(src_ip, unique_dst_ports),
                          y = unique_dst_ports)) +
      geom_col(fill = "#f39c12") + coord_flip() +
      labs(x = NULL, y = "Unique destination ports") +
      theme_minimal(base_size = 13)
  })

  output$asymmetry_scatter <- renderPlot({
    ad <- anomaly_data()
    validate(need(nrow(ad$asym) > 0, "No asymmetry data"))
    ggplot(ad$asym, aes(x = packets_sent, y = packets_received,
                         color = send_recv_ratio)) +
      geom_point(size = 3, alpha = 0.8) +
      geom_abline(slope = 1, intercept = 0, linetype = "dashed", color = "grey50") +
      scale_color_viridis_c(name = "Send/Recv\nratio", trans = "log1p") +
      labs(x = "Packets sent", y = "Packets received") +
      theme_minimal(base_size = 13)
  })

  output$anomaly_table <- DT::renderDataTable({
    ad <- anomaly_data()
    validate(need(nrow(ad$all) > 0, "No data"))
    display <- ad$all[order(-unique_dst_ips)]
    DT::datatable(head(display, 50),
                  options = list(pageLength = 15, scrollX = TRUE),
                  rownames = FALSE)
  })

  # ══════════════════════════════════════════════════════════════════════════
  # PAYLOAD TAB
  # ══════════════════════════════════════════════════════════════════════════

  output$payload_hist <- renderPlot({
    ed <- edges_valid()
    validate(need(sum(!is.na(ed$total_bytes)) > 0, "No flow size data"))
    ggplot(ed[!is.na(total_bytes) & total_bytes > 0],
           aes(x = total_bytes)) +
      geom_histogram(fill = "#2c3e50", color = "white", bins = 50) +
      scale_x_log10(labels = label_bytes()) +
      labs(x = "Total bytes per flow (log scale)", y = "Number of flows") +
      theme_minimal(base_size = 13)
  })

  output$payload_violin <- renderPlot({
    ed <- edges_valid()
    ed <- copy(ed)
    ed[, avg_pkt_size := fifelse(flow_count > 0,
                                  total_bytes / flow_count, NA_real_)]
    validate(need(sum(!is.na(ed$avg_pkt_size)) > 0 &&
                    uniqueN(ed$protocol) > 1,
                  "Need multiple protocols with packet size data"))
    ggplot(ed[!is.na(avg_pkt_size)],
           aes(x = protocol, y = avg_pkt_size, fill = protocol)) +
      geom_violin(show.legend = FALSE, alpha = 0.7) +
      geom_boxplot(width = 0.15, outlier.size = 0.5, show.legend = FALSE) +
      labs(x = "Protocol", y = "Avg packet size (bytes)") +
      theme_minimal(base_size = 13)
  })

  output$payload_ratio_hist <- renderPlot({
    ed <- edges_valid()
    validate(need(sum(ed$flow_count > 0, na.rm = TRUE) > 0,
                  "No flow count data"))
    ggplot(ed[flow_count > 0], aes(x = flow_count)) +
      geom_histogram(fill = "#3498db", color = "white", bins = 50) +
      scale_x_log10() +
      labs(x = "Packets per flow (log scale)", y = "Number of flows") +
      theme_minimal(base_size = 13)
  })

} # END SERVER

# Run the application
shinyApp(ui = ui, server = server)
