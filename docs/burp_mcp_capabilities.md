# Burp Suite Pro MCP Server Capability Matrix (Phase 1 Inventory)

**Live Server Inspection**: `http://127.0.0.1:9876/`  
**Transport**: HTTP / Server-Sent Events (SSE) (JSON-RPC 2.0)  
**Total Discovered Tools**: 27  
**Burp Suite Process**: PID 13692 (Ports: `9876` MCP, `8080` Proxy, `1337` REST)

---

## 1. Core Primitives for Agent Investigation

The following tools provide the direct foundation for the 9-phase investigation loop:

| Tool Name | Live Input Schema | Agent Role in Investigation Loop |
|---|---|---|
| **`get_proxy_http_history`** | `{"count": int, "offset": int}` | **Traffic Ingestion**: Fetches chronological raw HTTP interactions intercepted by Burp Proxy. |
| **`get_proxy_http_history_regex`** | `{"count": int, "offset": int, "regex": str}` | **Filtered Recon**: Retrieves only in-scope requests matching URL patterns (e.g. `^/api/`, `^/vulnerabilities/`). |
| **`send_http1_request`** | `{"content": str, "targetHostname": str, "targetPort": int, "usesHttps": bool}` | **Active Probe Execution**: Transmits raw mutated RFC 2616 HTTP/1.1 requests through Burp network stack. |
| **`send_http2_request`** | `{"content": str, "targetHostname": str, "targetPort": int, "usesHttps": bool}` | **HTTP/2 Execution**: Dispatches HTTP/2 frame interactions (useful for H2 request smuggling and header smuggling). |
| **`generate_collaborator_payload`** | `{"customData": str (optional)}` | **Inbuilt OAST Generation**: Fetches a unique disposable Burp Collaborator domain (`*.oastify.com`). |
| **`get_collaborator_interactions`** | `{"payloadId": str (optional)}` | **Blind Callback Polling**: Queries Collaborator for asynchronous DNS, HTTP, or SMTP callbacks. |
| **`create_repeater_tab`** | `{"tabName": str, "content": str, "targetHostname": str, "targetPort": int, "usesHttps": bool}` | **Human Handoff**: Pre-populates a named Burp Repeater tab with the confirmed exploit and reproduction notes. |
| **`get_scanner_issues`** | `{"count": int, "offset": int}` | **Supporting Evidence**: Correlates Burp's native passive/active audit findings with agent hypotheses. |

---

## 2. Supporting & Specialized Primitives

| Category | Tool Name | Live Arguments | Description |
|---|---|---|---|
| **WebSockets** | `get_proxy_websocket_history` | `count`, `offset` | Ingests live full-duplex WebSocket frames. |
| **WebSockets** | `get_proxy_websocket_history_regex` | `count`, `offset`, `regex` | Filters WebSocket frames by regex. |
| **Fuzzing Handoff** | `send_to_intruder` | `content`, `targetHostname`, `targetPort`, `usesHttps` | Pre-populates Burp Intruder with attack positions. |
| **Organizer** | `get_organizer_items` | `count`, `offset` | Reads items stored in Burp Suite Organizer. |
| **Encoders** | `url_encode`, `url_decode` | `content: str` | Fast local URL encoding/decoding. |
| **Encoders** | `base64_encode`, `base64_decode` | `content: str` | Fast local Base64 encoding/decoding. |
| **Utilities** | `generate_random_string` | `length: int` | Generates unique injection canary tokens. |
| **Editor** | `get_active_editor_contents` | `{}` | Reads content currently open in user's active Burp tab. |
| **Editor** | `set_active_editor_contents` | `content: str` | Writes modified request into user's active Burp tab. |

---

## 3. Protocol & Wire Format Details

### `send_http1_request` Response Format
When invoking `send_http1_request`, Burp MCP returns an SSE JSON-RPC event:
```json
{
  "jsonrpc": "2.0",
  "id": 101,
  "result": {
    "content": [
      {
        "type": "text",
        "text": "HttpRequestResponse{httpRequest=..., httpResponse=HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\": 1001, ...}, messageAnnotations=...}"
      }
    ]
  }
}
```
*Note*: The raw HTTP response is encapsulated inside `httpResponse=...`. The Phase 2 adapter cleanly unpacks this string into headers and body.

### `get_proxy_http_history` Data Format
Returns a list of request/response pairs from the proxy history with request ID, timestamp, MIME type, HTTP status, and full wire content.

---

## 4. Key Limitations & Architectural Mitigations

1. **SSE Single-Stream Sequencing**:
   Burp MCP processes tool requests over a persistent HTTP/SSE stream.
   *Mitigation*: The `BurpMCPClient` manages monotonic request IDs (`_next_id()`) and thread-safe session synchronization.

2. **Large History Windows**:
   Querying `count: 1000` over `get_proxy_http_history` can produce 50MB of raw text.
   *Mitigation*: Phase 2 uses `get_proxy_http_history_regex` with server-side URL regex filters, or queries small batches (`count: 50, offset: 0`) and clusters endpoints before feeding context to the LLM.

3. **Air-Gapped / Isolated Labs**:
   Public `burpcollaborator.net` cannot resolve back to an offline private VM.
   *Mitigation*: When testing offline lab targets on private subnets (`192.168.200.128`), the agent automatically supports pairing with the platform's local async listener in `core/oast_engine.py`.
