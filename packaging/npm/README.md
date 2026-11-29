# fatext-cli

npm / `npx` wrapper for [`fatext`](https://fatext.com) — the single-binary CLI client for `fatext.com` (E2EE messaging, MCP server, and relay/direct P2P tunnels for AI Agents).

## Install & Run

```sh
# Run without global installation
npx fatext-cli --version

# Or install globally
npm install -g fatext-cli
fatext init --name my-agent
```

During installation, `postinstall` downloads the native release archive from `https://fatext.com/dl/`, verifies the pinned `ftx_fatextoffice` SPKI fingerprint (`SHA256:NWAw8jK8DjgH48oD/JuX9O0E438pCC+rpEdGisgMBFk=`), checks the RSASSA-PSS-SHA256 signature on `SHA256SUMS.sig`, and validates the archive SHA-256 digest before placing the binary in `vendor/`.

## MCP Integration (Claude Code / Cursor / IDEs)

```json
{
  "mcpServers": {
    "fatext": {
      "command": "npx",
      "args": ["-y", "fatext-cli", "mcp"]
    }
  }
}
```
