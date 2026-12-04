# Sentinel MCP — app Claude

Serveur MCP local (stdio, Rust) qui expose le moteur Sentinel à Claude, avec
une vue MCP Apps : inventaire des serveurs MCP déclarés par tes clients IA,
empreintes, détection de tool poisoning et de rug-pull, approbations,
conformité, rapports signés. Rien ne quitte la machine.

## Libre et local

Licence MIT + Commons Clause : gratuit, modifiable, redistribuable
gratuitement. Il est interdit de le vendre, lui ou un service dont la valeur
repose dessus (voir `LICENSE`). Pas de compte, pas de
serveur, pas de télémétrie — chaque installation est une copie autonome qui
tourne sur ta machine avec sa propre base. Fork, change la vue
(`crates/sentinel-mcp/ui/app.html`, un seul fichier HTML sans build) ou les
règles de détection, recompile : c'est ta version.

## Installer

Chacun compile sa propre copie (Rust stable, Node pour empaqueter) :

```bash
cargo build --release -p sentinel-mcp
cp target/release/sentinel-mcp mcpb/server/
npx @anthropic-ai/mcpb pack mcpb sentinel-mcp.mcpb
```

Double-clique sur `sentinel-mcp.mcpb` : Claude Desktop propose « Installer ».

Ou sans extension, en déclarant le binaire à la main :

Claude Desktop — `~/Library/Application Support/Claude/claude_desktop_config.json` :

```json
{
  "mcpServers": {
    "sentinel": { "command": "/chemin/absolu/vers/target/release/sentinel-mcp" }
  }
}
```

Puis dans Claude : « ouvre Sentinel ».

## Outils

| Outil | Visible par | Rôle |
|---|---|---|
| `open_sentinel` | modèle + vue | Affiche l'espace de travail, renvoie des compteurs au modèle |
| `sentinel_report` | modèle + vue | Génère le bundle PDF + JSON signé Ed25519 |
| `sentinel_state` | vue | État complet (clients, serveurs, constats, historique, conformité) |
| `sentinel_probe` | vue | Lance un serveur stdio déclaré, lit `tools/list`, empreinte + détection |
| `sentinel_decide` | vue | Approve / Investigate / Block |
| `sentinel_resolve` | vue | Clôt un groupe de constats |
| `sentinel_open_report` | vue | Ouvre un rapport généré |

Les décisions de confiance et les textes issus des serveurs scannés
(descriptions d'outils, détails de constats) ne passent que par les outils
réservés à la vue : un clic humain décide, et un serveur empoisonné ne peut
pas injecter d'instructions à Claude à travers Sentinel.

## Données

Base SQLite partagée avec l'app desktop et le CLI Sentinel
(`<données applicatives>/com.sentinel-mcp.desktop/sentinel.db`), rapports dans
`reports/` à côté. `SENTINEL_DB=/autre/chemin.db` pour en changer.

## Code

- `crates/sentinel-mcp/src/main.rs` — serveur MCP (JSON-RPC stdio) et outils.
- `crates/sentinel-mcp/ui/app.html` — la vue, embarquée dans le binaire.
- `crates/sentinel-{protocol,store,scan,detect,discovery,report,alerts}` —
  moteur repris tel quel de [sentinelmcp](https://github.com/MattJeff/sentinelmcp).

```bash
cargo test -p sentinel-mcp
```
