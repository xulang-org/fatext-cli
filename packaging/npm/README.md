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

During installation, `postinstall` downloads the native release archive from `https://fatext.com/dl/`, verifies the pinned Ed25519 official release public key `mX5WRLYV73ppLM2k5t9DZtqSB58GlrItWdiu4HJMySc=` (`SHA256:s8diHkv3wVKhSxvoB+SNb3IJaZ7BNMVEsxtyt/uFTD0=`), checks the Ed25519 signature on `SHA256SUMS.sig`, and validates the archive SHA-256 digest before placing the binary in `vendor/`.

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
