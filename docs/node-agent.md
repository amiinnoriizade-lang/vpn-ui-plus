# Managed Node Agent (development)

The Master-side node registry and the node-side agent are separate processes. The
agent is currently **read-only**: it reports health and returns the node's local
inbound records. It does not yet create, edit, or delete inbounds or users.

## Required environment

Run the `vpn-ui node-agent` command as root on the managed node with:

- `VPNUI_NODE_TOKEN`: the one-time enrollment token shown when the node is created in Master.
- `VPNUI_NODE_MASTER_URL`: the public HTTPS origin of Master, with no panel path.
- `VPNUI_NODE_TLS_CERT` and `VPNUI_NODE_TLS_KEY`: a certificate and private key whose SAN matches the node address saved in Master.
- `VPNUI_NODE_LISTEN`: optional bind address; defaults to `:8443`.

The node agent listens with TLS 1.2 or newer. It validates Master's TLS certificate
when sending heartbeats. Master validates the node's certificate when making API
requests; self-signed or hostname-mismatched certificates are intentionally rejected.

## API

- `GET /node-api/v1/health` — authenticated node identity, version, capabilities.
- `GET /node-api/v1/inbounds` — authenticated local inbound inventory.
- `POST /node-api/v1/heartbeat` — node-to-Master heartbeat (existing Master endpoint).

For Master-to-Node reads, Master sends the SHA-256 digest it already stores as the
Bearer credential. The agent derives that digest from `VPNUI_NODE_TOKEN` and compares
it in constant time. The raw enrollment token is only used for node-to-Master
heartbeats and is not logged or persisted by the agent.

Do not expose port 8443 publicly until firewall rules restrict access to the Master
where possible. Do not copy the enrollment token into tickets, shell history, or logs.
