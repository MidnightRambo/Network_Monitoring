# Workstreams

| WS | Component | Owner | Depends on | Parallel |
|----|-----------|-------|------------|----------|
| WS1 | Compose / Coolify / security | Lead | — | — |
| WS2 | CrowdSec acquis + volumes | Lead | WS1 | WS3 |
| WS3 | Log ingest + SQLite cache | Lead | WS1 | WS2 |
| WS4 | Analytics + heuristics API | Lead | WS3 | WS5 |
| WS5 | CrowdSec client + history | Lead | WS2, WS3 | WS4 |
| WS6 | Dashboard UI | Lead | WS4, WS5 | — |
| WS7 | Tests + docs + gauntlet evidence | Lead | WS1–WS6 | — |

Current focus: WS7 validation
