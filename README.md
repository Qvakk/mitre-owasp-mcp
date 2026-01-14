# MITRE ATT&CK & OWASP MCP Server

**Query 1,200+ MITRE attack techniques + OWASP Top 10 directly in VS Code Copilot**

No database. No API keys. Just Docker + CSV sources.

## Quick Start (2 minutes)

### 1. Build & Start
```bash
git clone https://github.com/frid-iks-no/mitre-mcp.git
cd mitre-mcp
docker-compose up -d
```

### 2. Configure VS Code
Add to `%APPDATA%/Code/User/mcp.json`:

**HTTP (recommended):**
```json
{
  "servers": {
    "mitre-owasp-mcp": {
      "type": "http",
      "url": "http://localhost:8082/mcp"
    }
  }
}
```

**SSE (legacy):**
```json
{
  "servers": {
    "mitre-owasp-mcp": {
      "type": "sse",
      "url": "http://localhost:8082/sse"
    }
  }
}
```

### 3. Restart VS Code & Test
Ask Copilot:
- *"Show me credential theft techniques"*
- *"How can attackers steal AI models?"*
- *"What's MITRE technique T1078?"*

## What You Get

- **835** Enterprise ATT&CK techniques
- **176** Mobile ATT&CK techniques  
- **83** ICS ATT&CK techniques
- **147** ATLAS AI/ML attack techniques
- **5** OWASP Top 10 sources

## MCP Tools

| Tool | Description |
|------|-------------|
| `search_techniques` | Search all frameworks by keyword, filter by framework/platform/tactic |
| `get_technique` | Get detailed info for a technique ID (e.g., T1078, AML.T0020, owasp-top10-2025) |
| `list_frameworks` | View all frameworks and statistics |
| `reload_owasp_sources` | Reload OWASP data from CSV and re-scrape all URLs |
