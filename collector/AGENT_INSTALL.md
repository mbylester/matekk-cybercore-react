# Install an enrolled collector agent

Create one agent in the MATEKK admin API for each VM. Save the enrollment response JSON as a protected file; it contains that agent's one-time credential. The server returns an `X-Agent-Key` header, an agent ID, hostname, event endpoint, and heartbeat endpoint.

The reusable environment template is [agent.env.example](agent.env.example). Set a central DNS name or IP, port `8001` or proxy port `443`, and a unique hostname for each VM. The installer keeps the credential under a protected local directory.

## Windows

Install Fluent Bit for Windows first. From an elevated PowerShell prompt, run:

```powershell
.\collector\Install-Agent-Windows.ps1 `
  -EnrollmentResponsePath .\enrollment.json `
  -SiemHost 10.20.0.15 `
  -SiemPort 8001
```

This installs the default Windows event, Sysmon, and configured file inputs as the automatic `MatekkFluentBit` service and starts a separate heartbeat task every 30 seconds. Manage the collector with `Start-Agent-Windows.ps1 -Action Start|Stop|Restart|Status`.

## Linux

Install Fluent Bit and Python 3 first. Run from the repository checkout with the enrollment response file:

```bash
sudo ./collector/Install-Agent-Linux.sh enrollment.json 10.20.0.15 8001
```

This installs `matekk-agent` and `matekk-agent-heartbeat` systemd services, enables them at boot, and stores offsets and buffered chunks under `/var/lib/matekk-agent/<agent-id>`. Manage both services with `sudo ./collector/Start-Agent-Linux.sh start|stop|restart|status`.

Port `443` selects HTTPS with certificate verification enabled. Adjust the Fluent Bit profile inputs for any additional local web or application logs before installing the service.

For mTLS, issue a unique client certificate and key to each VM and install them
with restrictive permissions. Windows also accepts `-SiemCaCert`,
`-SiemClientCert`, and `-SiemClientKey`; Linux accepts CA, client certificate,
and client key as arguments 4–6. See [Agent Network Security](../docs/AGENT_NETWORK_SECURITY.md)
for the proxy and firewall layout.
