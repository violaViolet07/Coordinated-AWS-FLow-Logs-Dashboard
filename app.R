library(shiny)
library(shinydashboard)
library(tidyverse)
library(lubridate)
library(plotly)
library(GGally)
library(leaflet)
library(DT)
library(scales)
library(viridis)

# ---- Load and prepare data ----
traffic <- read_csv("CloudWatch_Traffic_Web_Attack.csv") %>%
  mutate(
    time = ymd_hms(time, tz = "UTC", quiet = TRUE),
    creation_time = ymd_hms(creation_time, tz = "UTC", quiet = TRUE),
    end_time = ymd_hms(end_time, tz = "UTC", quiet = TRUE)
  ) %>%
  mutate(
    time_effective = if_else(!is.na(time), time, creation_time)
  )

# Country coordinates for map (approx centroids)
country_coords <- tibble(
  src_ip_country_code = c("US", "CA", "DE", "AT", "AE", "IL", "NL"),
  lat = c(39.0, 56.0, 51.0, 47.5, 24.5, 31.0, 52.3),
  lng = c(-98.0, -96.0, 9.0, 14.5, 54.4, 35.0, 5.3)
)

# ---- UI ----
ui <- dashboardPage(
  skin = "black",
  
  dashboardHeader(title = "Cyber Threat Analytics"),
  
  dashboardSidebar(
    width = 250,
    collapsed = TRUE,   # start collapsed on narrow screens
    
    sliderInput(
      "time_range",
      "Time range",
      min = min(traffic$time_effective, na.rm = TRUE),
      max = max(traffic$time_effective, na.rm = TRUE),
      value = c(
        min(traffic$time_effective, na.rm = TRUE),
        max(traffic$time_effective, na.rm = TRUE)
      ),
      timeFormat = "%Y-%m-%d %H:%M",
      step = 60 * 10
    ),
    
    selectInput(
      "country_filter",
      "Source country",
      choices = c("All", sort(unique(traffic$src_ip_country_code))),
      selected = "All",
      multiple = TRUE
    ),
    
    uiOutput("ip_filter_ui"),
    
    actionButton("reset_filters", "Reset filters")
  ),
  
  dashboardBody(
    
    # Dark theme + mobile tweaks
    tags$head(
      tags$meta(name = "viewport",
                content = "width=device-width, initial-scale=1"),
      tags$style(HTML("
        body, .content-wrapper, .right-side {
          background-color: #101722;
        }
        .content {
          background-color: #131c28;
        }
        .skin-black .main-header .logo,
        .skin-black .main-header .navbar {
          background-color: #1976D2;
        }
        .skin-black .sidebar {
          background-color: #0b1018;
        }
        .skin-black .sidebar a {
          color: #cfd8dc;
        }
        .skin-black .sidebar a:hover {
          background-color: #182332;
        }
        .skin-black .sidebar-menu > li.active > a {
          background-color: #182332;
          border-left-color: #42a5f5;
        }
        .box {
          background-color: #182335;
          color: #eceff4;
          border: 1px solid #1f2933;
        }
        .box-header {
          background-color: #1f2d3d;
          color: #eceff4;
          border-bottom: 1px solid #0e1622;
        }
        .box-title {
          font-weight: 600;
        }
        .small-box {
          border-radius: 8px;
        }
        table.dataTable thead th,
        table.dataTable tbody td,
        table.dataTable tbody tr {
          color: #ECEFF4 !important;
        }
        .dataTables_wrapper .dataTables_info,
        .dataTables_wrapper .dataTables_paginate,
        .dataTables_wrapper .dataTables_filter label,
        .dataTables_wrapper .dataTables_length label {
          color: #ECEFF4 !important;
        }
        .dataTables_wrapper .dataTables_paginate .paginate_button {
          color: #ECEFF4 !important;
        }

        /* -------- Mobile layout tweaks -------- */
        @media (max-width: 767px) {
          .content-wrapper,
          .right-side {
            margin-left: 0 !important;
          }
          .content {
            padding: 5px 5px 40px 5px;
          }
          .box {
            margin-bottom: 10px;
          }
          .box-title {
            font-size: 14px;
          }
          .main-header .logo {
            width: 100%;
            text-align: center;
            font-size: 16px;
          }
          .main-header .navbar {
            margin-left: 0;
          }
          .sidebar-toggle {
            padding: 10px 15px;
          }
          .shiny-input-container {
            width: 100% !important;
          }
          .dataTables_wrapper .dataTables_length,
          .dataTables_wrapper .dataTables_filter {
            float: none;
            text-align: left;
          }
        }
                /* DataTable horizontal scroll for small screens */
        .dataTables_wrapper .dataTables_scrollBody {
          overflow-x: auto !important;
        }
        table.dataTable {
          width: 100% !important;
          white-space: nowrap;
        }

      "))
    ),
    
    fluidRow(
      valueBoxOutput("total_conn", width = 4),
      valueBoxOutput("top_country", width = 4),
      valueBoxOutput("top_ip", width = 4)
    ),
    
    fluidRow(
      box(
        title = "Traffic Volume Over Time",
        width = 6,
        status = "primary",
        solidHeader = TRUE,
        collapsible = TRUE,
        plotlyOutput("timeline_plot", height = "260px")
      ),
      box(
        title = "Source Countries (Map)",
        width = 6,
        status = "primary",
        solidHeader = TRUE,
        collapsible = TRUE,
        leafletOutput("country_map", height = "260px")
      )
    ),
    
    fluidRow(
      box(
        title = "Bytes In vs Bytes Out",
        width = 6,
        status = "warning",
        solidHeader = TRUE,
        collapsible = TRUE,
        plotlyOutput("scatter_plot", height = "260px")
      ),
      box(
        title = "Parallel Coordinates (Multi-feature view)",
        width = 6,
        status = "warning",
        solidHeader = TRUE,
        collapsible = TRUE,
        plotlyOutput("parallel_plot", height = "260px")
      )
    ),
    
    fluidRow(
      box(
        title = "Suspicious Connections Table",
        width = 12,
        status = "info",
        solidHeader = TRUE,
        collapsible = TRUE,
        div(
          style = "overflow-x:auto; width:100%;",
          DTOutput("traffic_table")
        )
      )
      
      
    ),
    
    fluidRow(
      box(
        title = "Security Alerts",
        width = 12,
        status = "danger",
        solidHeader = TRUE,
        collapsible = TRUE,      # <- add this
        verbatimTextOutput("alerts_text")
      )
    ),
    
    fluidRow(
      box(
        title = "Protocol and Port Distribution",
        width = 12,
        status = "primary",
        solidHeader = TRUE,
        collapsible = TRUE,      # <- and here
        plotlyOutput("proto_port_plot", height = "260px")
      )
    )
    
  )
)

# ---- Server ----
server <- function(input, output, session) {
  
  # Reset filters
  observeEvent(input$reset_filters, {
    updateSliderInput(
      session,
      "time_range",
      value = c(min(traffic$time_effective, na.rm = TRUE),
                max(traffic$time_effective, na.rm = TRUE))
    )
    updateSelectInput(session, "country_filter", selected = "All")
    updateSelectInput(session, "ip_filter", selected = "All")
  })
  
  # Reactive filtered data + attack classification
  filtered_data <- reactive({
    df <- traffic
    
    # Time filter
    df <- df %>%
      filter(
        time_effective >= input$time_range[1],
        time_effective <= input$time_range[2]
      )
    
    # Country filter
    if (!is.null(input$country_filter) && !"All" %in% input$country_filter) {
      df <- df %>% filter(src_ip_country_code %in% input$country_filter)
    }
    
    # IP filter
    if (!is.null(input$ip_filter) && input$ip_filter != "All") {
      df <- df %>% filter(src_ip == input$ip_filter)
    }
    
    # Per-IP stats + simple attack type classification
    df <- df %>%
      group_by(src_ip) %>%
      mutate(
        ip_total_bytes = sum(bytes_in),
        ip_conn_count  = n()
      ) %>%
      ungroup() %>%
      mutate(
        attack_type = case_when(
          ip_conn_count >= 20 & bytes_in < 20000 ~ "Scanning / probing",
          ip_conn_count >= 10 & between(bytes_in, 20000, 200000) ~ "Brute-force / login abuse",
          ip_total_bytes > 5e7                     ~ "Data exfiltration / heavy transfer",
          TRUE                                     ~ "Other suspicious web traffic"
        )
      )
    
    df
  })
  
  # IP-level summary for anomaly highlighting
  ip_summary <- reactive({
    df <- filtered_data()
    
    if (nrow(df) == 0) return(tibble())
    
    df %>%
      group_by(src_ip, src_ip_country_code) %>%
      summarise(
        total_bytes_in  = sum(bytes_in),
        total_bytes_out = sum(bytes_out),
        n_conn          = n(),
        .groups = "drop"
      ) %>%
      mutate(
        heavy_volume = total_bytes_in > quantile(total_bytes_in, 0.95),
        many_hits    = n_conn > quantile(n_conn, 0.95),
        anomalous_ip = heavy_volume | many_hits
      )
  })
  
  # Dynamic IP filter options
  output$ip_filter_ui <- renderUI({
    df <- traffic
    if (!is.null(input$country_filter) && !"All" %in% input$country_filter) {
      df <- df %>% filter(src_ip_country_code %in% input$country_filter)
    }
    ip_choices <- c("All", sort(unique(df$src_ip)))
    
    selectInput(
      "ip_filter",
      "Source IP",
      choices = ip_choices,
      selected = "All"
    )
  })
  
  # ---- Summary value boxes ----
  output$total_conn <- renderValueBox({
    df <- filtered_data()
    valueBox(
      value = nrow(df),
      subtitle = "Total suspicious connections",
      icon = icon("network-wired"),
      color = "purple"
    )
  })
  
  output$top_country <- renderValueBox({
    df <- filtered_data()
    country_counts <- df %>% count(src_ip_country_code, sort = TRUE)
    
    if (nrow(country_counts) == 0) {
      valueBox("N/A", "Top attacking country", icon = icon("flag"), color = "yellow")
    } else {
      valueBox(
        value = country_counts$src_ip_country_code[1],
        subtitle = paste("Top attacking country (", country_counts$n[1], " connections)", sep = ""),
        icon = icon("flag"),
        color = "yellow"
      )
    }
  })
  
  output$top_ip <- renderValueBox({
    df <- filtered_data()
    ip_stats <- df %>%
      group_by(src_ip) %>%
      summarise(total_bytes_in = sum(bytes_in), .groups = "drop") %>%
      arrange(desc(total_bytes_in))
    
    if (nrow(ip_stats) == 0) {
      valueBox("N/A", "Most suspicious IP", icon = icon("skull-crossbones"), color = "red")
    } else {
      valueBox(
        value = ip_stats$src_ip[1],
        subtitle = paste("Highest total bytes in:", comma(ip_stats$total_bytes_in[1])),
        icon = icon("skull-crossbones"),
        color = "red"
      )
    }
  })
  
  # ---- Timeline plot with spikes ----
  output$timeline_plot <- renderPlotly({
    df <- filtered_data() %>%
      group_by(time_effective) %>%
      summarise(
        total_bytes = sum(bytes_in),
        .groups = "drop"
      ) %>%
      mutate(
        threshold = quantile(total_bytes, 0.95),   # top 5% threshold
        spike     = total_bytes > threshold
      )
    
    p <- ggplot(df, aes(x = time_effective, y = total_bytes)) +
      geom_line(color = "red") +
      geom_point(
        data  = subset(df, spike),
        aes(x = time_effective, y = total_bytes),
        color = "yellow",
        size  = 3
      ) +
      labs(
        title = "Traffic Volume Over Time (Spikes Highlighted)",
        x = "Time",
        y = "Bytes In"
      )
    
    ggplotly(p)
  })
  
  # ---- Country map ----
  output$country_map <- renderLeaflet({
    df <- filtered_data() %>%
      group_by(src_ip_country_code) %>%
      summarise(
        connections = n(),
        total_bytes = sum(bytes_in),
        .groups = "drop"
      ) %>%
      inner_join(country_coords, by = "src_ip_country_code")
    
    if (nrow(df) == 0) {
      return(leaflet() %>% addTiles())
    }
    
    pal <- colorNumeric("viridis", df$total_bytes)
    
    leaflet(df) %>%
      addTiles() %>%
      addCircleMarkers(
        lng = ~lng,
        lat = ~lat,
        radius = ~scales::rescale(total_bytes, to = c(5, 20)),
        color = ~pal(total_bytes),
        stroke = FALSE,
        fillOpacity = 0.8,
        label = ~paste0(
          src_ip_country_code, ": ",
          connections, " connections, ",
          comma(total_bytes), " bytes"
        )
      ) %>%
      addLegend(
        "bottomright",
        pal = pal,
        values = ~total_bytes,
        title = "Total bytes in"
      )
  })
  
  # ---- Scatter plot with anomaly highlighting ----
  output$scatter_plot <- renderPlotly({
    df <- filtered_data() %>%
      left_join(ip_summary(), by = c("src_ip", "src_ip_country_code"))
    
    p <- ggplot(df, aes(
      x = bytes_in,
      y = bytes_out,
      color = anomalous_ip,
      text = paste(
        "IP:", src_ip,
        "<br>Country:", src_ip_country_code,
        "<br>Bytes in:", comma(bytes_in),
        "<br>Bytes out:", comma(bytes_out),
        "<br>Time:", time_effective
      )
    )) +
      geom_point(alpha = 0.8, size = 2.5) +
      scale_x_log10() +
      scale_y_log10() +
      scale_color_manual(
        values = c("FALSE" = "#90CAF9", "TRUE" = "#FF5252"),
        labels = c("Normal", "Anomalous"),
        name   = "Anomaly flag"
      ) +
      labs(
        title = "Bytes In vs Bytes Out (Anomalies Highlighted)",
        x = "Bytes In (log)",
        y = "Bytes Out (log)"
      )
    
    ggplotly(p, tooltip = "text")
  })
  
  # ---- Parallel coordinates ----
  output$parallel_plot <- renderPlotly({
    df <- filtered_data()
    
    if (nrow(df) == 0) return(NULL)
    
    df_scaled <- df %>%
      group_by(src_ip_country_code) %>%
      summarise(
        bytes_in_log  = mean(log10(bytes_in + 1)),
        bytes_out_log = mean(log10(bytes_out + 1)),
        time_hour     = mean(as.numeric(
          difftime(time_effective, min(time_effective), units = "hours")
        ))
      ) %>%
      select(bytes_in_log, bytes_out_log, time_hour, src_ip_country_code)
    
    p <- GGally::ggparcoord(
      data        = df_scaled,
      columns     = 1:3,
      groupColumn = 4,
      scale       = "uniminmax",
      alphaLines  = 0.6
    ) +
      labs(
        title = "Parallel Coordinates: Normalized Bytes and Time",
        x = "Feature",
        y = "Normalized value"
      )
    
    ggplotly(p)
  })
  
  # ---- Data table ----
  output$traffic_table <- renderDT({
    df <- filtered_data() %>%
      select(
        time = time_effective,
        src_ip,
        src_ip_country_code,
        bytes_in,
        bytes_out,
        protocol,
        response.code,
        dst_ip,
        dst_port,
        attack_type
      )
    
    datatable(
      df,
      options = list(
        pageLength = 10,
        autoWidth  = TRUE,
        scrollX    = TRUE
      ),
      class = "cell-border stripe nowrap",
      rownames = FALSE
    )
  })
  
  
  
  
  # ---- Security alerts text ----
  output$alerts_text <- renderText({
    df_ip <- ip_summary()
    
    if (nrow(df_ip) == 0) {
      return("No alerts in the current filter selection.")
    }
    
    heavy <- df_ip %>% filter(anomalous_ip) %>% arrange(desc(total_bytes_in))
    
    txt <- ""
    
    if (nrow(heavy) > 0) {
      top3 <- head(heavy, 3)
      txt <- paste0(
        "High-risk IPs (top 3 by bytes_in):\n",
        paste0(
          "- ", top3$src_ip, " (", top3$src_ip_country_code, "): ",
          comma(top3$total_bytes_in), " bytes in, ",
          top3$n_conn, " connections",
          collapse = "\n"
        ),
        "\n\n"
      )
    }
    
    df_attack <- filtered_data() %>%
      count(attack_type, sort = TRUE)
    
    if (nrow(df_attack) > 0) {
      txt <- paste0(
        txt,
        "Attack classification counts:\n",
        paste0("- ", df_attack$attack_type, ": ", df_attack$n, " records",
               collapse = "\n")
      )
    }
    
    txt
  })
  
  # ---- Protocol / port distribution ----
  output$proto_port_plot <- renderPlotly({
    df <- filtered_data() %>%
      count(protocol, dst_port, sort = TRUE)
    
    if (nrow(df) == 0) return(NULL)
    
    p <- ggplot(df, aes(x = factor(dst_port), y = n, fill = protocol)) +
      geom_col(position = "dodge") +
      labs(
        title = "Distribution of Suspicious Connections by Protocol and Port",
        x = "Destination port",
        y = "Number of connections",
        fill = "Protocol"
      )
    
    ggplotly(p)
  })
}

shinyApp(ui, server)
