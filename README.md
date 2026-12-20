# SentinelGrid — Zero-Trust Multi-Agent ESP32 Swarm

**SentinelGrid** is a hardware-anchored, Zero-Trust multi-agent edge swarm secured by **ThunderID**. Autonomous ESP32 nodes monitor server-rack telemetry, reason via a bounded ReAct loop (backed by Ollama), and execute physical interventions through a **Go MCP + A2A Gateway** protected by **DPoP (RFC 9449)**, **OAuth 2.0 Protected Resource Metadata (RFC 9728)**, **AuthZEN PDP evaluations**, and a physical **Human-in-the-Loop (HITL)** hardware switch.

---

## Architecture Overview

```
┌─────────────────────────┐       DPoP + JWT (ES256)       ┌─────────────────────────────────┐
│  ESP32 Observer Node    │ ─────────────────────────────▶ │     Go MCP + A2A Gateway        │
│  • Temp/Current Sensors │   MCP Tool Calls (JSON/HTTP)   │  • RFC 9728 & A2A Discovery     │
│  • Ollama ReAct (max 5) │                                │  • JWKS + DPoP cnf.jkt Verifier │
│  • mbedTLS P-256 DPoP   │                                │  • AuthZEN PEP Client           │
└─────────────────────────┘                                │  • Thread-safe HITL State Store │
                                                           └────────┬───────────────┬────────┘
┌─────────────────────────┐       DPoP + HITL Scope                 │               │
│  ESP32 HITL Switch Node │ ────────────────────────────────────────┘               │ HTTP Command
│  • Approve / Deny Btns  │   POST /hitl/decide                                     ▼
│  • Blinking Red Alert   │                                ┌─────────────────────────────────┐
└─────────────────────────┘                                │      ESP32 Actuator Node        │
                                                           │  • Cooling Fan PWM / Relay Cut  │
┌─────────────────────────┐                                │  • Status LEDs                  │
│       ThunderID         │ ◀──── JWKS & AuthZEN PDP ─────▶└─────────────────────────────────┘
│  • OAuth2 / DPoP Tokens │       POST /access/v1/evaluation
│  • GitOps Policy Bundle │
└─────────────────────────┘
```

### Phase 1 & 2 Scope
- **Phase 1 (Scaffold & Simulation):** Compilable Go MCP/A2A Gateway, thread-safe HITL approval queue, RFC 9728 & A2A discovery endpoints, offline simulation CLI (`cmd/simtest`), and 3 ESP32 PlatformIO firmware skeletons.
- **Phase 2 (Live Zero-Trust Wiring):** Enforce live ThunderID JWKS verification, on-chip `mbedTLS` ECDSA P-256 DPoP proof binding (`cnf.jkt`), live AuthZEN `/access/v1/evaluation` policy checks, and physical ESP32 relay actuation.

---

## Repository Structure

```text
sentinelgrid-thunderid/
├── docker-compose.yml                  # ThunderID + Go Gateway container orchestration
├── .env.example                        # Environment configuration template
├── README.md                           # Architecture & quickstart documentation
├── thunderid-config/
│   └── resources.yaml                  # Declarative clients, scopes, resource server & AuthZEN policies
├── gateway/                            # Go module (github.com/udeepa15/sentinelgrid/gateway)
│   ├── go.mod
│   ├── Dockerfile                      # Multi-stage Alpine/Distroless build
│   ├── cmd/
│   │   ├── server/main.go              # Gateway HTTP server entrypoint
│   │   └── simtest/main.go             # End-to-end CLI simulator (Observer + HITL flows)
│   └── internal/
│       ├── config/config.go            # Environment configuration loader
│       ├── auth/
│       │   ├── jwks.go                 # JWT signature & claims verifier against ThunderID JWKS
│       │   ├── dpop.go                 # RFC 9449 DPoP proof & cnf.jkt binding verifier
│       │   └── authzen.go              # OpenID AuthZEN PDP evaluation client
│       ├── mcp/
│       │   ├── handler.go              # MCP JSON-RPC & REST tool router + HITL decision handler
│       │   └── discovery.go            # /.well-known/oauth-protected-resource & agent-card.json
│       └── hitl/store.go               # RWMutex-guarded HITL approval state store
└── firmware/
    ├── esp32_observer/                 # Sensor reader + capped ReAct loop + mbedTLS DPoP signer
    ├── esp32_actuator/                 # HTTP listener controlling cooling fan & power relay
    └── esp32_hitl_switch/              # Physical Approve/Deny buttons + alert LED + ThunderID auth
```

---

## Prerequisites

- **Go** `1.23+` (for building and running `gateway` and `simtest`)
- **Docker & Docker Compose** (for spinning up ThunderID + Gateway)
- **PlatformIO Core (`pio`)** or VS Code PlatformIO IDE (for building/flashing the 3 ESP32 nodes)
- **Ollama** *(optional for Phase 1 simulation)* running locally with `llama3.2:3b`

---

## Quickstart

### 1. Configure Environment
```bash
cp .env.example .env
```

### 2. Build & Run the Go Gateway Locally
```bash
cd gateway
go mod tidy
go build ./...
go run ./cmd/server
```

Verify discovery and health endpoints:
```bash
curl http://localhost:8080/healthz
curl http://localhost:8080/.well-known/oauth-protected-resource
curl http://localhost:8080/.well-known/agent-card.json
```

### 3. Run the Hardware-Free End-to-End Simulation (`simtest`)
In a second terminal (while `cmd/server` is running, or let `simtest -inproc` spin up an ephemeral server):
```bash
cd gateway
go run ./cmd/simtest -inproc
```
`simtest` exercises:
1. Discovery of RFC 9728 & A2A Agent Card metadata
2. `get_rack_status` & `start_cooling` MCP tool calls with synthesized ES256 DPoP proofs
3. `cut_power` returning `PENDING_APPROVAL` with a `request_id`
4. Simulated `hitl-switch` operator approval and `check_approval` resolution

### 4. Run Full Stack via Docker Compose
```bash
docker compose up --build
```

### 5. Build ESP32 Firmware (PlatformIO)
```bash
cd firmware/esp32_observer && pio run
cd ../esp32_actuator && pio run
cd ../esp32_hitl_switch && pio run
```
