// Command mcp-server is a minimal MCP-style JSON-RPC endpoint protected by
// wag-gateway. It accepts only access tokens the gateway issued for its own
// resource (package protectedresource), advertises the gateway in its RFC 9728
// metadata, and offers one tool, whoami, that needs the tickets:read scope.
//
// It implements just enough of MCP (initialize, tools/list, tools/call) to show
// the authorization side; it is not a complete MCP server.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cB-Sigma/wag-gateway/protectedresource"
	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

func main() {
	issuer, jwks, resource := os.Getenv("GATEWAY_ISSUER"), os.Getenv("GATEWAY_JWKS"), os.Getenv("RESOURCE")
	src, err := keys.NewRemote(keys.RemoteOptions{JWKSURI: jwks, AllowHTTP: true}) // AllowHTTP: local example only
	if err != nil {
		log.Fatal(err)
	}
	v := &protectedresource.Verifier{Issuer: issuer, Audiences: []string{resource}, Keys: src}
	metaPath, err := protectedresource.MetadataPath(resource)
	if err != nil {
		log.Fatal(err)
	}
	metaURL, err := protectedresource.MetadataURL(resource)
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("GET "+metaPath, protectedresource.Metadata{
		Resource: resource, AuthorizationServers: []string{issuer}, ScopesSupported: []string{"tickets:read"},
	}.Handler())
	mux.Handle("POST /mcp", protectedresource.Middleware(v, metaURL, http.HandlerFunc(handle)))
	srv := &http.Server{Addr: ":9000", Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Print("mcp-server listening on :9000")
	log.Fatal(srv.ListenAndServe())
}

func handle(w http.ResponseWriter, r *http.Request) {
	c, _ := protectedresource.FromContext(r.Context())
	var req struct {
		ID     any    `json:"id"`
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		reply(w, nil, nil, &rpcError{-32700, "parse error"})
		return
	}
	switch req.Method {
	case "initialize":
		reply(w, req.ID, map[string]any{
			"protocolVersion": "2025-06-18",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "wag-gateway-example", "version": "0.1.0"},
		}, nil)
	case "tools/list":
		reply(w, req.ID, map[string]any{"tools": []map[string]any{{
			"name": "whoami", "description": "Says which agent is calling (needs tickets:read)",
			"inputSchema": map[string]any{"type": "object"},
		}}}, nil)
	case "tools/call":
		if req.Params.Name != "whoami" {
			reply(w, req.ID, nil, &rpcError{-32602, "unknown tool"})
			return
		}
		if !slices.Contains(strings.Fields(c.Scope), "tickets:read") {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="tickets:read"`)
			w.WriteHeader(http.StatusForbidden)
			reply(w, req.ID, nil, &rpcError{-32001, "insufficient scope"})
			return
		}
		text := "Hello, " + c.WAG.Subject + " (workspace " + c.WAG.Workspace + "). Your scope: " + c.Scope // agents only: AcceptPeople is off
		reply(w, req.ID, map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}, nil)
	default:
		reply(w, req.ID, nil, &rpcError{-32601, "method not found"})
	}
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func reply(w http.ResponseWriter, id, result any, e *rpcError) {
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json")
	}
	m := map[string]any{"jsonrpc": "2.0", "id": id}
	if e != nil {
		m["error"] = e
	} else {
		m["result"] = result
	}
	_ = json.NewEncoder(w).Encode(m)
}
