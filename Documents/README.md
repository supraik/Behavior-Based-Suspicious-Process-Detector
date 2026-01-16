# Behavior-Driven Process Detection System (BPDS)
## Windows Implementation Guide

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows-blue.svg)](https://www.microsoft.com/windows)
[![Rust](https://img.shields.io/badge/Rust-1.75+-orange.svg)](https://www.rust-lang.org/)
[![Python](https://img.shields.io/badge/Python-3.11+-green.svg)](https://www.python.org/)

---

## Table of Contents

- [Overview](#overview)
- [System Architecture](#system-architecture)
- [Windows-Specific Features](#windows-specific-features)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Configuration](#configuration)
- [Development](#development)
- [Deployment](#deployment)
- [Monitoring & Operations](#monitoring--operations)
- [Security Considerations](#security-considerations)
- [Troubleshooting](#troubleshooting)
- [Performance Tuning](#performance-tuning)
- [Contributing](#contributing)
- [License](#license)

---

## Overview

**BPDS** is an enterprise-grade, behavior-driven suspicious process detection system designed specifically for Windows environments. Unlike traditional signature-based detection, BPDS analyzes real-time process behavior patterns using machine learning and statistical analysis to identify zero-day threats and advanced persistent threats (APTs).

### Key Features

✅ **Real-time Behavioral Analysis** - Monitors Windows processes via ETW (Event Tracing for Windows)  
✅ **Zero-Day Detection** - Identifies unknown threats through anomaly detection  
✅ **Low False Positives** - Adaptive baseline learning reduces alert fatigue  
✅ **Explainable AI** - Transparent risk scoring with detailed evidence  
✅ **Lightweight Agent** - <50MB RAM, <2% CPU overhead  
✅ **MITRE ATT&CK Mapping** - Automatic threat technique classification  
✅ **Forensic Capabilities** - Complete audit trail for incident response  

### Core Capabilities

- **Process Monitoring**: ETW-based process, thread, and image load tracking
- **Registry Monitoring**: Real-time registry modification detection
- **Network Monitoring**: Connection tracking and anomalous network behavior
- **File System Monitoring**: File operations and access pattern analysis
- **Memory Analysis**: Process injection and memory manipulation detection
- **Credential Protection**: LSASS access and credential dumping prevention

---

## System Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    BPDS Windows Architecture                     │
├─────────────────────────────────────────────────────────────────┤
│                                                                   │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │            Windows Endpoint (Agent)                      │    │
│  │  ┌──────────────────────────────────────────────────┐  │    │
│  │  │  ETW Provider Hooks                               │  │    │
│  │  │  • Process/Thread Events                          │  │    │
│  │  │  • Network Events (TCP/UDP)                       │  │    │
│  │  │  • Registry Events                                │  │    │
│  │  │  • File System Events                             │  │    │
│  │  │  • Image Load Events (DLL)                        │  │    │
│  │  └──────────────┬───────────────────────────────────┘  │    │
│  │                 │                                         │    │
│  │                 ▼                                         │    │
│  │  ┌──────────────────────────────────────────────────┐  │    │
│  │  │  Event Processing Pipeline (Rust)                │  │    │
│  │  │  • Parse ETW Events                               │  │    │
│  │  │  • Enrich with Process Context                    │  │    │
│  │  │  • Local Caching (LRU)                            │  │    │
│  │  │  • Batch & Compress (zstd)                        │  │    │
│  │  └──────────────┬───────────────────────────────────┘  │    │
│  │                 │                                         │    │
│  │                 ▼                                         │    │
│  │  ┌──────────────────────────────────────────────────┐  │    │
│  │  │  Kafka Producer (TLS 1.3)                        │  │    │
│  │  └──────────────┬───────────────────────────────────┘  │    │
│  └─────────────────┼─────────────────────────────────────┘    │
│                    │                                           │
│                    │ Secure Channel (Certificate Pinning)     │
│                    │                                           │
│                    ▼                                           │
│  ┌─────────────────────────────────────────────────────────┐  │
│  │              Backend Services (Cloud/On-Prem)            │  │
│  │                                                           │  │
│  │  ┌──────────────┐      ┌──────────────┐                 │  │
│  │  │   Apache     │─────▶│  Detection   │                 │  │
│  │  │   Kafka      │      │   Engine     │                 │  │
│  │  └──────────────┘      │  (Python)    │                 │  │
│  │                        └──────┬───────┘                 │  │
│  │                               │                          │  │
│  │                               ▼                          │  │
│  │  ┌──────────────┐      ┌──────────────┐                 │  │
│  │  │  TimescaleDB │◀─────│   Baseline   │                 │  │
│  │  │  (PostgreSQL)│      │   Learning   │                 │  │
│  │  └──────────────┘      └──────────────┘                 │  │
│  │                                                           │  │
│  │  ┌─────────────────────────────────────────────────┐    │  │
│  │  │      Alert Management & Visualization           │    │  │
│  │  │      (FastAPI + React Dashboard)                │    │  │
│  │  └─────────────────────────────────────────────────┘    │  │
│  └─────────────────────────────────────────────────────────┘  │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

---

## Windows-Specific Features

### 1. ETW (Event Tracing for Windows) Integration

BPDS leverages Windows ETW for kernel-level event collection:

- **Microsoft-Windows-Kernel-Process** - Process/Thread lifecycle
- **Microsoft-Windows-Kernel-Network** - TCP/UDP connections
- **Microsoft-Windows-Kernel-Registry** - Registry modifications
- **Microsoft-Windows-Kernel-File** - File system operations
- **Microsoft-Windows-Security-Auditing** - Security events

### 2. Windows-Specific Detection Rules

```yaml
# Built-in Windows Detection Rules

R001: Suspicious PowerShell Execution
  - Encoded commands (-EncodedCommand, -enc)
  - Hidden window execution (-WindowStyle Hidden)
  - Bypass execution policy (-ExecutionPolicy Bypass)
  - Download cradles (IEX, Invoke-WebRequest)

R002: Process Injection Techniques
  - CreateRemoteThread API calls
  - NtMapViewOfSection usage
  - Process hollowing detection
  - Reflective DLL injection

R003: Credential Access
  - LSASS.exe memory access
  - SAM/SECURITY registry hive access
  - Mimikatz-style behavior patterns
  - DCSync attack detection

R004: Registry Persistence
  - Run/RunOnce key modifications
  - Service creation/modification
  - Scheduled task creation
  - WMI event subscription

R005: Lateral Movement
  - PsExec-style remote execution
  - WMI remote process creation
  - DCOM lateral movement
  - SMB/RPC suspicious activity

R006: Defense Evasion
  - Antivirus/EDR process termination
  - Security log clearing
  - Timestomp (file timestamp modification)
  - Parent process spoofing

R007: Living Off the Land Binaries (LOLBins)
  - Certutil.exe abuse
  - Regsvr32.exe scriptlet execution
  - Mshta.exe HTML application execution
  - Rundll32.exe proxy execution
```

### 3. Windows API Hooking

The agent uses advanced hooking techniques:

```rust
// Kernel-mode driver for deep process monitoring
use windows_sys::Win32::System::SystemServices::*;
use windows_sys::Win32::Foundation::*;

// Hook critical APIs
- NtCreateProcess/NtCreateProcessEx
- NtCreateThread/NtCreateThreadEx
- NtAllocateVirtualMemory
- NtProtectVirtualMemory
- NtWriteVirtualMemory
- NtOpenProcess
- NtTerminateProcess
```

### 4. Windows Event Log Integration

```powershell
# Collect Windows Security Events
Event ID 4688 - Process Creation
Event ID 4689 - Process Termination
Event ID 4672 - Special Privileges Assigned
Event ID 4648 - Logon with Explicit Credentials
Event ID 4624/4625 - Logon/Failed Logon
Event ID 5156 - Windows Filtering Platform Connection
```

---

## Prerequisites

### System Requirements

**Minimum:**
- Windows 10 (1809+) / Windows Server 2016+
- 2 CPU cores
- 4 GB RAM
- 10 GB disk space
- .NET Framework 4.8 or .NET 6+

**Recommended:**
- Windows 10 (21H2+) / Windows Server 2019+
- 4+ CPU cores
- 8+ GB RAM
- 50+ GB SSD storage
- .NET 6+

### Required Windows Features

```powershell
# Enable required Windows features
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Windows-Subsystem-Linux
Enable-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform

# Enable Windows Defender Application Control (optional but recommended)
Set-ProcessMitigation -System -Enable DEP,SEHOP,ForceRelocateImages

# Enable advanced auditing
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable
auditpol /set /subcategory:"Process Termination" /success:enable
```

### Development Tools

1. **Rust Toolchain** (1.75+)
   ```powershell
   # Install via rustup
   Invoke-WebRequest -Uri https://win.rustup.rs/x86_64 -OutFile rustup-init.exe
   .\rustup-init.exe
   
   # Verify installation
   rustc --version
   cargo --version
   ```

2. **Python** (3.11+)
   ```powershell
   # Download from python.org or use winget
   winget install Python.Python.3.11
   
   # Verify installation
   python --version
   pip --version
   ```

3. **Visual Studio Build Tools**
   ```powershell
   # Required for Rust Windows bindings
   winget install Microsoft.VisualStudio.2022.BuildTools
   
   # Select "Desktop development with C++" workload
   ```

4. **Windows SDK**
   ```powershell
   # Install latest Windows SDK
   winget install Microsoft.WindowsSDK
   ```

5. **Docker Desktop** (for backend services)
   ```powershell
   winget install Docker.DockerDesktop
   ```

### Optional Tools

```powershell
# Git for version control
winget install Git.Git

# Windows Terminal (better CLI experience)
winget install Microsoft.WindowsTerminal

# VSCode with Rust and Python extensions
winget install Microsoft.VisualStudioCode
```

---

## Installation

### 1. Clone Repository

```powershell
git clone https://github.com/yourorg/bpds.git
cd bpds
```

### 2. Install Agent (Windows Endpoint)

```powershell
# Navigate to agent directory
cd agent

# Build release version
cargo build --release

# Install as Windows service
New-Service -Name "BPDSAgent" `
    -BinaryPathName "C:\Program Files\BPDS\bpds-agent.exe" `
    -DisplayName "BPDS Monitoring Agent" `
    -Description "Behavior-driven process detection agent" `
    -StartupType Automatic

# Configure service recovery
sc.exe failure BPDSAgent reset= 86400 actions= restart/60000/restart/60000/restart/60000

# Start service
Start-Service BPDSAgent

# Verify status
Get-Service BPDSAgent
```

**Agent Configuration** (`C:\Program Files\BPDS\config.toml`):

```toml
[agent]
# Unique endpoint identifier (auto-generated if not specified)
endpoint_id = "auto"

# Logging configuration
log_level = "info"
log_path = "C:\\ProgramData\\BPDS\\logs\\agent.log"
log_max_size_mb = 100
log_max_backups = 10

# Collection interval in milliseconds
collection_interval_ms = 1000

[kafka]
# Kafka broker endpoints
brokers = ["kafka.example.com:9092"]

# Topic configuration
topic = "process-events"

# Security
use_tls = true
tls_ca_cert = "C:\\Program Files\\BPDS\\certs\\ca.crt"
tls_client_cert = "C:\\Program Files\\BPDS\\certs\\client.crt"
tls_client_key = "C:\\Program Files\\BPDS\\certs\\client.key"

# Performance tuning
compression = "zstd"
batch_size = 1000
linger_ms = 100
buffer_memory_mb = 32

[etw]
# ETW provider configuration
enabled_providers = [
    "Microsoft-Windows-Kernel-Process",
    "Microsoft-Windows-Kernel-Network",
    "Microsoft-Windows-Kernel-Registry",
    "Microsoft-Windows-Kernel-File",
    "Microsoft-Windows-Security-Auditing"
]

# Event filtering (reduce noise)
filter_system_processes = true
exclude_processes = [
    "System",
    "Registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe"
]

[cache]
# Local cache configuration
enabled = true
max_entries = 10000
ttl_seconds = 300

[monitoring]
# Agent health metrics
metrics_enabled = true
metrics_port = 9090
health_check_port = 8080
```

### 3. Install Backend Services

```powershell
# Navigate to project root
cd ..

# Start infrastructure with Docker Compose
docker-compose -f docker-compose.windows.yml up -d

# Verify all services are running
docker-compose ps

# Expected output:
# kafka             Up      9092/tcp
# zookeeper         Up      2181/tcp
# timescaledb       Up      5432/tcp
# redis             Up      6379/tcp
# detection-engine  Up
# api-server        Up      8000/tcp
# dashboard         Up      3000/tcp
```

### 4. Initialize Database

```powershell
# Run database migrations
docker exec -it bpds_timescaledb_1 psql -U bpds_user -d bpds -f /docker-entrypoint-initdb.d/init.sql

# Verify tables created
docker exec -it bpds_timescaledb_1 psql -U bpds_user -d bpds -c "\dt"
```

### 5. Deploy Detection Engine

```powershell
cd detection-engine

# Create Python virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt

# Configure environment variables
$env:KAFKA_BROKERS = "localhost:9092"
$env:DB_HOST = "localhost"
$env:DB_PASSWORD = "your_secure_password"
$env:REDIS_HOST = "localhost"

# Run database migrations
python scripts\migrate_db.py

# Start detection engine
python -m src.main --config config.yaml
```

### 6. Access Dashboard

```powershell
# Dashboard URL
Start-Process "http://localhost:3000"

# Default credentials (change immediately!)
Username: admin
Password: admin
```

---

## Configuration

### Agent Advanced Configuration

#### Registry Monitoring

```toml
[registry_monitoring]
enabled = true

# Monitor critical registry paths
watched_paths = [
    "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
    "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
    "HKLM\\SYSTEM\\CurrentControlSet\\Services",
    "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options"
]

# Alert on specific operations
alert_operations = ["SetValue", "DeleteValue", "CreateKey", "DeleteKey"]
```

#### Network Monitoring

```toml
[network_monitoring]
enabled = true

# Suspicious ports to monitor
suspicious_ports = [4444, 5555, 8888, 31337, 1337]

# Suspicious destination IPs (known C2 servers)
blocked_ips = ["192.0.2.1", "198.51.100.1"]

# Alert on connections to non-standard ports
alert_on_unusual_ports = true

# Maximum connections per process threshold
max_connections_per_process = 100
```

#### File System Monitoring

```toml
[filesystem_monitoring]
enabled = true

# Sensitive directories to monitor
watched_directories = [
    "C:\\Windows\\System32",
    "C:\\Windows\\SysWOW64",
    "C:\\Program Files",
    "C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"
]

# Suspicious file extensions
suspicious_extensions = [".exe", ".dll", ".scr", ".vbs", ".ps1", ".bat", ".cmd"]

# Alert on file operations
alert_operations = ["Create", "Delete", "Rename", "Modify"]
```

### Detection Engine Configuration

```yaml
# detection-engine/config.yaml

kafka:
  brokers:
    - localhost:9092
  consumer_group: detection-engine-windows
  topics:
    - process-events
  auto_offset_reset: latest
  enable_auto_commit: false

database:
  host: localhost
  port: 5432
  database: bpds
  user: bpds_user
  password: ${DB_PASSWORD}
  pool_size: 20
  max_overflow: 10

redis:
  host: localhost
  port: 6379
  db: 0
  password: ${REDIS_PASSWORD}
  max_connections: 50

detection:
  # Rule-based detection
  rule_engine:
    enabled: true
    rules_directory: ./rules/windows/
    reload_interval_seconds: 300

  # Machine Learning models
  ml_models:
    isolation_forest:
      enabled: true
      model_path: ./models/windows/isolation_forest.pkl
      contamination: 0.1
      n_estimators: 100
    
    autoencoder:
      enabled: true
      model_path: ./models/windows/autoencoder.h5
      threshold_percentile: 95

  # Baseline learning
  baseline:
    enabled: true
    min_samples: 100
    lookback_days: 7
    update_interval_minutes: 5
    confidence_threshold: 0.7

  # Windows-specific features
  windows:
    enable_wmi_detection: true
    enable_powershell_logging: true
    enable_amsi_integration: true  # Anti-Malware Scan Interface

alerting:
  # Alert generation threshold
  risk_score_threshold: 40.0

  # Severity thresholds
  severity_thresholds:
    critical: 80
    high: 60
    medium: 40
    low: 20

  # Alert channels
  channels:
    - type: kafka
      topic: alerts
      enabled: true
    
    - type: webhook
      url: ${WEBHOOK_URL}
      enabled: true
      headers:
        Authorization: "Bearer ${WEBHOOK_TOKEN}"
    
    - type: email
      smtp_server: smtp.example.com
      smtp_port: 587
      from_address: bpds-alerts@example.com
      to_addresses:
        - security-team@example.com
      enabled: false
    
    - type: syslog
      server: siem.example.com
      port: 514
      protocol: tcp
      enabled: true

  # Alert deduplication
  deduplication:
    enabled: true
    window_seconds: 300
    similarity_threshold: 0.8
```

---

## Development

### Project Structure

```
bpds/
├── agent/                          # Windows monitoring agent (Rust)
│   ├── src/
│   │   ├── collectors/
│   │   │   ├── etw_collector.rs    # ETW event collection
│   │   │   ├── registry.rs         # Registry monitoring
│   │   │   ├── network.rs          # Network monitoring
│   │   │   └── filesystem.rs       # File system monitoring
│   │   ├── pipeline/
│   │   │   ├── enrichment.rs       # Event enrichment
│   │   │   └── aggregation.rs      # Event aggregation
│   │   ├── kafka/
│   │   │   └── producer.rs         # Kafka producer
│   │   ├── cache/
│   │   │   └── lru_cache.rs        # Local caching
│   │   └── main.rs                 # Agent entry point
│   ├── Cargo.toml
│   └── config.toml
│
├── detection-engine/               # Detection engine (Python)
│   ├── src/
│   │   ├── detection/
│   │   │   ├── rule_engine.py      # Rule-based detection
│   │   │   ├── ml_models.py        # ML anomaly detection
│   │   │   ├── risk_scorer.py      # Risk scoring
│   │   │   └── alert_generator.py  # Alert generation
│   │   ├── baseline/
│   │   │   ├── statistical.py      # Statistical baselines
│   │   │   └── timeseries.py       # Time-series learning
│   │   ├── kafka/
│   │   │   ├── consumer.py         # Kafka consumer
│   │   │   └── producer.py         # Kafka producer
│   │   └── main.py
│   ├── rules/
│   │   └── windows/                # Windows-specific rules
│   │       ├── powershell.yaml
│   │       ├── injection.yaml
│   │       ├── credential_access.yaml
│   │       └── persistence.yaml
│   ├── models/
│   │   └── windows/                # Pre-trained models
│   ├── requirements.txt
│   └── config.yaml
│
├── api-server/                     # REST API (FastAPI)
│   ├── src/
│   │   ├── routes/
│   │   │   ├── alerts.py
│   │   │   ├── processes.py
│   │   │   ├── endpoints.py
│   │   │   └── baselines.py
│   │   ├── models/
│   │   ├── auth/
│   │   └── main.py
│   └── requirements.txt
│
├── dashboard/                      # Web dashboard (React)
│   ├── src/
│   │   ├── components/
│   │   ├── pages/
│   │   ├── services/
│   │   └── App.tsx
│   ├── package.json
│   └── tsconfig.json
│
├── database/
│   ├── migrations/
│   └── schema.sql
│
├── docker/
│   ├── agent.Dockerfile
│   ├── detection-engine.Dockerfile
│   ├── api-server.Dockerfile
│   └── dashboard.Dockerfile
│
├── docs/
│   ├── architecture.md
│   ├── api-reference.md
│   └── deployment-guide.md
│
├── scripts/
│   ├── setup-windows.ps1           # Windows setup script
│   ├── deploy.ps1
│   └── migrate_db.py
│
├── docker-compose.windows.yml
└── README.md
```

### Building the Agent

```powershell
cd agent

# Development build with debug symbols
cargo build

# Run tests
cargo test

# Run tests with coverage
cargo install cargo-tarpaulin
cargo tarpaulin --out Html

# Linting
cargo clippy -- -D warnings

# Format code
cargo fmt

# Optimized release build
cargo build --release --target x86_64-pc-windows-msvc

# Build with specific features
cargo build --release --features "etw,registry,network"

# Cross-compile for different Windows versions
rustup target add i686-pc-windows-msvc
cargo build --release --target i686-pc-windows-msvc
```

### Running Tests

```powershell
# Run all tests
cargo test

# Run specific test
cargo test test_etw_collector

# Run tests with logging
cargo test -- --nocapture

# Run integration tests
cargo test --test integration_tests

# Benchmark tests
cargo bench
```

### Detection Engine Development

```powershell
cd detection-engine

# Activate virtual environment
.\venv\Scripts\Activate.ps1

# Install development dependencies
pip install -r requirements-dev.txt

# Run unit tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=src --cov-report=html

# Type checking
mypy src/

# Linting
pylint src/
black src/ --check

# Format code
black src/

# Run detection engine locally
python -m src.main --config config.yaml --debug
```

### Adding Custom Detection Rules

Create a new YAML rule file in `detection-engine/rules/windows/`:

```yaml
# custom_rule.yaml

rule_id: "R100"
name: "Suspicious WMI Process Creation"
description: "Detects process creation via WMI with suspicious parameters"
severity: HIGH
enabled: true

mitre_attack:
  - T1047  # Windows Management Instrumentation
  - T1543  # Create or Modify System Process

conditions:
  all:
    - field: parent_process_name
      operator: equals
      value: "WmiPrvSE.exe"
    
    - field: command_line
      operator: contains_any
      values:
        - "powershell"
        - "cmd.exe /c"
        - "rundll32"
    
    - field: user_name
      operator: not_equals
      value: "SYSTEM"

metadata:
  author: "Security Team"
  created: "2026-01-15"
  references:
    - "https://attack.mitre.org/techniques/T1047/"
```

---

## Deployment

### Production Deployment

#### 1. Agent Deployment via Group Policy

```powershell
# Create GPO for agent deployment
New-GPO -Name "BPDS Agent Deployment" -Comment "Deploy BPDS monitoring agent"

# Link to OU
New-GPLink -Name "BPDS Agent Deployment" -Target "OU=Workstations,DC=example,DC=com"

# Add software installation
# Copy agent MSI to NETLOGON share
Copy-Item "bpds-agent.msi" "\\DC01\NETLOGON\BPDS\"

# Configure via GPMC console:
# Computer Configuration > Policies > Software Settings > Software Installation
# Add: \\DC01\NETLOGON\BPDS\bpds-agent.msi
```

#### 2. Agent Deployment via SCCM/Intune

```powershell
# Create Intune Win32 app package
$IntuneWinAppUtil = "IntuneWinAppUtil.exe"
& $IntuneWinAppUtil `
    -c "C:\BPDS\Agent" `
    -s "bpds-agent.exe" `
    -o "C:\BPDS\Output"

# Upload to Intune and configure:
# - Install command: bpds-agent.exe /install /quiet
# - Uninstall command: bpds-agent.exe /uninstall /quiet
# - Detection rule: Service "BPDSAgent" exists
```

#### 3. Backend High Availability Setup

```yaml
# docker-compose.prod.yml

version: '3.8'

services:
  kafka:
    image: confluentinc/cp-kafka:7.5.0
    deploy:
      replicas: 3
      placement:
        constraints:
          - node.role == worker
    environment:
      KAFKA_BROKER_ID: 1
      KAFKA_ZOOKEEPER_CONNECT: zk1:2181,zk2:2181,zk3:2181
      KAFKA_REPLICATION_FACTOR: 3
      KAFKA_MIN_INSYNC_REPLICAS: 2
    volumes:
      - kafka-data:/var/lib/kafka/data

  detection-engine:
    image: bpds-detection-engine:latest
    deploy:
      replicas: 5
      resources:
        limits:
          cpus: '2.0'
          memory: 4G
        reservations:
          cpus: '1.0'
          memory: 2G
    environment:
      KAFKA_BROKERS: kafka1:9092,kafka2:9092,kafka3:9092
      DB_HOST: timescaledb-primary
    healthcheck:
      test: ["CMD", "python", "-m", "src.health"]
      interval: 30s
      timeout: 10s
      retries: 3

  timescaledb:
    image: timescale/timescaledb-ha:pg15
    deploy:
      replicas: 1
      placement:
        constraints:
          - node.labels.role == database
    environment:
      POSTGRES_REPLICATION_MODE: master
    volumes:
      - timescale-data:/var/lib/postgresql/data
```

### Kubernetes Deployment

```yaml
# k8s/windows-agent-daemonset.yaml

apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: bpds-agent-windows
  namespace: bpds
spec:
  selector:
    matchLabels:
      app: bpds-agent
  template:
    metadata:
      labels:
        app: bpds-agent
    spec:
      nodeSelector:
        kubernetes.io/os: windows
      
      hostNetwork: true
      
      containers:
      - name: agent
        image: bpds-agent:latest-windows
        
        securityContext:
          windowsOptions:
            hostProcess: true
            runAsUserName: "NT AUTHORITY\\SYSTEM"
        
        env:
        - name: KAFKA_BROKERS
          value: "kafka-service:9092"
        - name: NODE_NAME
          valueFrom:
            fieldRef:
              fieldPath: spec.nodeName
        
        volumeMounts:
        - name: agent-config
          mountPath: C:\ProgramData\BPDS\config.toml
          subPath: config.toml
        
        resources:
          requests:
            memory: "128Mi"
            cpu: "100m"
          limits:
            memory: "256Mi"
            cpu: "200m"
      
      volumes:
      - name: agent-config
        configMap:
          name: bpds-agent-config
```

---

## Monitoring & Operations

### Agent Health Monitoring

```powershell
# Check agent service status
Get-Service BPDSAgent | Format-List *

# View agent logs
Get-Content "C:\ProgramData\BPDS\logs\agent.log" -Tail 50 -Wait

# Check agent metrics endpoint
Invoke-WebRequest -Uri "http://localhost:9090/metrics" | Select-Object -ExpandProperty Content

# Check agent health
Invoke-WebRequest -Uri "http://localhost:8080/health"
```

### Performance Metrics

```powershell
# Monitor agent resource usage
Get-Counter '\Process(bpds-agent)\% Processor Time' -Continuous
Get-Counter '\Process(bpds-agent)\Working Set' -Continuous

# Monitor network traffic
Get-NetAdapterStatistics | Where-Object {$_.Name -eq "Ethernet"}

# Monitor disk I/O
Get-Counter '\PhysicalDisk(*)\Disk Reads/sec','\ PhysicalDisk(*)\Disk Writes/sec' -Continuous
```

### Grafana Dashboards

Import pre-built Windows monitoring dashboard:

```json
{
  "dashboard": {
    "title": "BPDS Windows Agent Monitoring",
    "panels": [
      {
        "title": "Events Per Second (by Type)",
        "targets": [{
          "expr": "sum by (event_type) (rate(bpds_windows_events_total[5m]))"
        }]
      },
      {
        "title": "Agent CPU Usage",
        "targets": [{
          "expr": "rate(process_cpu_seconds_total{job='bpds-agent-windows'}[5m]) * 100"
        }]
      },
      {
        "title": "Agent Memory Usage",
        "targets": [{
          "expr": "process_resident_memory_bytes{job='bpds-agent-windows'} / 1024 / 1024"
        }]
      },
      {
        "title": "Top Processes by Alert Count",
        "targets": [{
          "expr": "topk(10, sum by (process_name) (bpds_alerts_total))"
        }]
      }
    ]
  }
}
```

---

## Security Considerations

### Code Signing

```powershell
# Sign agent executable with authenticode
$cert = Get-ChildItem -Path Cert:\CurrentUser\My -CodeSigningCert
Set-AuthenticodeSignature -FilePath "bpds-agent.exe" -Certificate $cert -TimestampServer "http://timestamp.digicert.com"

# Verify signature
Get-AuthenticodeSignature "bpds-agent.exe"
```

### Certificate Pinning

```rust
// agent/src/kafka/tls.rs

use rustls::{ClientConfig, RootCertStore};
use std::sync::Arc;

pub fn create_tls_config() -> Arc<ClientConfig> {
    let mut root_store = RootCertStore::empty();
    
    // Pin specific CA certificate
    let ca_cert = include_bytes!("../certs/ca.crt");
    root_store.add_parsable_certificates(&[ca_cert.to_vec()]);
    
    let config = ClientConfig::builder()
        .with_safe_defaults()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    
    Arc::new(config)
}
```

### Windows Credential Guard Integration

```powershell
# Enable Windows Credential Guard
# Requires Windows 10 Enterprise/Education or Windows Server 2016+

# Check if Credential Guard is running
Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard

# Enable via Group Policy
# Computer Configuration > Administrative Templates > System > Device Guard
# Turn On Virtualization Based Security: Enabled
# Credential Guard Configuration: Enabled with UEFI lock
```

### AMSI Integration (Anti-Malware Scan Interface)

```rust
// agent/src/collectors/amsi.rs

use windows::Win32::Security::Amsi::*;

pub struct AmsiScanner {
    context: HAMSICONTEXT,
    session: HAMSISESSION,
}

impl AmsiScanner {
    pub fn new() -> Result<Self> {
        let mut context = HAMSICONTEXT::default();
        let mut session = HAMSISESSION::default();
        
        unsafe {
            AmsiInitialize(w!("BPDS"), &mut context)?;
            AmsiOpenSession(context, &mut session)?;
        }
        
        Ok(Self { context, session })
    }
    
    pub fn scan_content(&self, content: &str) -> Result<bool> {
        let mut result = AMSI_RESULT::default();
        
        unsafe {
            AmsiScanString(
                self.context,
                content,
                w!("PowerShell Script"),
                self.session,
                &mut result,
            )?;
        }
        
        // Check if content is malicious
        Ok(result >= AMSI_RESULT_DETECTED)
    }
}
```

---

## Troubleshooting

### Common Issues

#### Agent Not Starting

```powershell
# Check Windows Event Log
Get-WinEvent -LogName Application -Source "BPDSAgent" -MaxEvents 50

# Check service configuration
sc.exe qc BPDSAgent

# Verify binary integrity
Get-AuthenticodeSignature "C:\Program Files\BPDS\bpds-agent.exe"

# Check permissions
icacls "C:\Program Files\BPDS"

# Start in debug mode
& "C:\Program Files\BPDS\bpds-agent.exe" --debug --console
```

#### ETW Session Errors

```powershell
# List active ETW sessions
logman query -ets

# Stop conflicting ETW session
logman stop "BPDSProcessTrace" -ets

# Check ETW provider registration
logman query providers | Select-String "Microsoft-Windows-Kernel-Process"

# Restart ETW service
Restart-Service EventLog
```

#### High CPU Usage

```powershell
# Check process tree
Get-Process bpds-agent | Format-List *

# Analyze with Performance Monitor
perfmon /rel

# Add counters:
# - \Process(bpds-agent)\% Processor Time
# - \Process(bpds-agent)\Thread Count
# - \Process(bpds-agent)\Handle Count

# Reduce collection frequency in config.toml
# collection_interval_ms = 5000  # Increase from 1000ms
```

#### Kafka Connection Issues

```powershell
# Test network connectivity
Test-NetConnection -ComputerName kafka.example.com -Port 9092

# Check TLS certificate
openssl s_client -connect kafka.example.com:9092 -showcerts

# Verify firewall rules
Get-NetFirewallRule -DisplayName "*BPDS*"

# Check agent logs for connection errors
Select-String -Path "C:\ProgramData\BPDS\logs\agent.log" -Pattern "kafka|connection|tls"
```

#### Database Performance

```sql
-- Check slow queries
SELECT query, mean_exec_time, calls, total_exec_time
FROM pg_stat_statements
WHERE query LIKE '%process_metrics%'
ORDER BY mean_exec_time DESC
LIMIT 10;

-- Check table size
SELECT 
    schemaname,
    tablename,
    pg_size_pretty(pg_total_relation_size(schemaname||'.'||tablename)) AS size
FROM pg_tables
WHERE tablename LIKE 'process%'
ORDER BY pg_total_relation_size(schemaname||'.'||tablename) DESC;

-- Rebuild indexes
REINDEX TABLE process_metrics;

-- Update statistics
ANALYZE process_metrics;

-- Check hypertable chunks
SELECT * FROM timescaledb_information.chunks
WHERE hypertable_name = 'process_metrics'
ORDER BY range_end DESC;
```

### Debug Mode

```powershell
# Enable debug logging
$config = Get-Content "C:\Program Files\BPDS\config.toml"
$config -replace 'log_level = "info"', 'log_level = "debug"' | Set-Content "C:\Program Files\BPDS\config.toml"

# Restart service
Restart-Service BPDSAgent

# Monitor debug logs in real-time
Get-Content "C:\ProgramData\BPDS\logs\agent.log" -Tail 100 -Wait
```

---

## Performance Tuning

### Agent Optimization

```toml
# config.toml - Performance-optimized settings

[agent]
# Reduce collection frequency for lower resource usage
collection_interval_ms = 2000  # Default: 1000

# Enable aggressive caching
[cache]
enabled = true
max_entries = 20000  # Increase cache size
ttl_seconds = 600    # Longer TTL

[kafka]
# Batch more aggressively
batch_size = 5000    # Default: 1000
linger_ms = 500      # Default: 100
buffer_memory_mb = 64  # Increase buffer

# Compression
compression = "zstd"  # Best compression ratio
compression_level = 3

[etw]
# Filter noisy processes
filter_system_processes = true
exclude_processes = [
    "System", "Registry", "smss.exe", "csrss.exe",
    "svchost.exe", "spoolsv.exe", "explorer.exe"
]

# Reduce thread pool size for lower CPU
worker_threads = 2  # Default: 4
```

### Database Optimization

```sql
-- Enable parallel query execution
ALTER SYSTEM SET max_parallel_workers_per_gather = 4;
ALTER SYSTEM SET max_worker_processes = 16;

-- Increase shared buffers (25% of RAM)
ALTER SYSTEM SET shared_buffers = '2GB';

-- Increase work memory for sorts
ALTER SYSTEM SET work_mem = '64MB';

-- Enable JIT compilation
ALTER SYSTEM SET jit = on;

-- Reload configuration
SELECT pg_reload_conf();

-- Create partitioned indexes
CREATE INDEX CONCURRENTLY idx_process_metrics_time_brin 
ON process_metrics USING BRIN (time);

-- Use columnar compression for old data
ALTER TABLE process_metrics 
SET (timescaledb.compress, 
     timescaledb.compress_segmentby = 'endpoint_id,process_name',
     timescaledb.compress_orderby = 'time DESC');

SELECT add_compression_policy('process_metrics', INTERVAL '7 days');
```

### Kafka Tuning

```properties
# server.properties - Production settings

# Increase partition count for parallelism
num.partitions=24

# Replication for reliability
default.replication.factor=3
min.insync.replicas=2

# Increase log segments for better performance
log.segment.bytes=536870912  # 512MB

# Enable log compression
compression.type=zstd

# Increase network threads
num.network.threads=8
num.io.threads=16

# Increase socket buffers
socket.send.buffer.bytes=1048576
socket.receive.buffer.bytes=1048576
socket.request.max.bytes=104857600

# Memory allocation
heap.opts=-Xmx4G -Xms4G
```

---

## Contributing

We welcome contributions! Please follow these guidelines:

### Development Workflow

1. **Fork the repository**
   ```powershell
   git clone https://github.com/yourorg/bpds.git
   cd bpds
   git remote add upstream https://github.com/yourorg/bpds.git
   ```

2. **Create a feature branch**
   ```powershell
   git checkout -b feature/your-feature-name
   ```

3. **Make changes and test**
   ```powershell
   # Agent tests
   cd agent
   cargo test
   cargo clippy
   cargo fmt --check
   
   # Detection engine tests
   cd ../detection-engine
   pytest tests/ -v
   pylint src/
   black src/ --check
   ```

4. **Commit with conventional commits**
   ```powershell
   git commit -m "feat(agent): add registry monitoring for HKCU hive"
   git commit -m "fix(detection): resolve false positive in PowerShell rule"
   git commit -m "docs: update Windows deployment guide"
   ```

5. **Push and create PR**
   ```powershell
   git push origin feature/your-feature-name
   # Create PR on GitHub
   ```

### Code Style

**Rust:**
- Follow Rust API guidelines
- Use `cargo fmt` for formatting
- No warnings from `cargo clippy`
- Document public APIs with `///` comments

**Python:**
- Follow PEP 8
- Use type hints
- Black for formatting
- Pylint score > 9.0

### Testing Requirements

- Unit test coverage > 80%
- All integration tests passing
- No security vulnerabilities (`cargo audit`, `safety check`)
- Performance regression tests

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## Support

### Documentation

- **Architecture Guide**: [docs/architecture.md](docs/architecture.md)
- **API Reference**: [docs/api-reference.md](docs/api-reference.md)
- **Deployment Guide**: [docs/deployment-guide.md](docs/deployment-guide.md)

### Community

- **GitHub Issues**: https://github.com/yourorg/bpds/issues
- **Discussions**: https://github.com/yourorg/bpds/discussions
- **Security**: security@bpds.example.com

### Professional Support

For enterprise support, contact: support@bpds.example.com

---

## Acknowledgments

- **Microsoft** - For ETW and Windows security APIs
- **Rust Community** - For amazing Windows bindings
- **Apache Kafka** - For reliable event streaming
- **TimescaleDB** - For excellent time-series database
- **MITRE ATT&CK** - For comprehensive threat taxonomy

---

## Roadmap

### Q1 2026
- ✅ Windows 10/11 support
- ✅ ETW-based monitoring
- ✅ Basic ML anomaly detection
- [ ] Advanced PowerShell analysis
- [ ] Memory forensics integration

### Q2 2026
- [ ] Windows Server 2022 support
- [ ] Active Directory integration
- [ ] Advanced lateral movement detection
- [ ] Automated response actions
- [ ] SOAR platform integration

### Q3 2026
- [ ] Container monitoring (Windows containers)
- [ ] Cloud integration (Azure, AWS)
- [ ] Threat hunting workbench
- [ ] Custom ML model training UI
- [ ] Compliance reporting (SOC 2, PCI-DSS)

### Q4 2026
- [ ] Multi-tenancy support
- [ ] Federated deployment
- [ ] Advanced correlation engine
- [ ] Predictive threat analytics
- [ ] Mobile app for alerts

---

**Made with ❤️ for Windows Security Teams**

*Last Updated: January 16, 2026*