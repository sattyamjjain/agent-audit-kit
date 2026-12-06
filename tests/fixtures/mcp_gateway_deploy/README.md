# MCP gateway deployment fixtures

Projects for AAK-MCP-GATEWAY-DEPLOY-001 and AAK-MCP-AUDIT-001. The tests are
`tests/test_mcp_gateway_deploy.py`. `compose_static/compose.yaml` is Docker's own
`examples/compose-static/compose.yaml` (docker/mcp-gateway at v0.43.1).

## Ports published without a host port

`bare_port/` publishes the gateway's port 8811 without naming a host port: a bare
`"8811"`, a bare range `"8811-8813"`, a long-syntax entry with `target` and no
`published`, and `docker run -p 8811`. Each is reported. `loopback_or_expose/` publishes
it on `127.0.0.1` only (short syntax, long syntax with `host_ip`, and `docker run -p
127.0.0.1::8811`) or lists it under `expose:` alone. None is reported.

Where Docker says so:

- The Compose Specification, Workload specification, `ports`, "Short syntax": `HOST` is
  optional and "If it is not set, it binds to all network interfaces", and "You can
  either specify both ports (`HOST:CONTAINER`), or just the container port. In the
  latter case, the container runtime automatically allocates any unassigned port of the
  host." Its examples include `"3000"` and `"3000-3005"`.
- The same section, "Long syntax": `published` is optional, and `host_ip` "If it is not
  set, it binds to all network interfaces".
- The same specification, `expose`: the ports "should not be published to the host
  machine".

Read on 2026-12-06 from `workload_spec.md` in compose-spec/compose-spec at 6b3a2a93
(2026-11-17), which docs.docker.com renders at `/reference/compose-file/workload-spec/`.
Checked the same day with Docker Engine 29.9.3 and Compose v5.7.0: `docker compose
config` turns `"8811"` into the long form with `target: 8811` and no `published`, and
`docker port` showed `"8811"`, `"8000-8001"`, `target: 9000` and `docker run -p 8811`
each bound on a host port Docker picked on both `0.0.0.0` and `[::]`, `host_ip:
127.0.0.1` on loopback alone, and an `expose:` port on no host port.
