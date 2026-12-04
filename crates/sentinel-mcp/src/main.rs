//! sentinel-mcp — serveur MCP (stdio) qui expose le moteur Sentinel à Claude,
//! avec une vue MCP Apps (`ui://sentinel/workspace.html`).
//!
//! Frontière de confiance : les descriptions d'outils et les détails de
//! constats viennent des serveurs scannés, donc d'un attaquant potentiel.
//! Ils ne sortent QUE par les outils réservés à la vue (`visibility: app`),
//! jamais dans le texte renvoyé au modèle. Les décisions de confiance
//! (approve / block / resolve) sont elles aussi réservées à la vue : un clic
//! humain, pas un appel du modèle.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;

use sentinel_detect::{
    empreinte_serveur, ConfigDetection, ConfigJugeLlm, DetecteurRugPull, InspecteurPoisoning,
};
use sentinel_discovery::{
    ClientKind, EtatProbe, OrchestrateurDecouverte, ProbeurActif, RapportDecouverte,
    ServeurMcpDeclare,
};
use sentinel_protocol::{
    extraire_package_id, Constat, Couleur, Empreinte, EtatConstat, Portee, ScopeServeur, Serveur,
    Severite, StatutServeur, Transport, TypeConstat,
};
use sentinel_report::approval::{DecisionApprobation, FluxApprobation};
use sentinel_report::compliance::{self, MoteurConformite, NiveauCouverture};
use sentinel_scan::scope::inferer_portee;
use sentinel_store::Store;

const UI_URI: &str = "ui://sentinel/workspace.html";
const UI_MIME: &str = "text/html;profile=mcp-app";
const UI_HTML: &str = include_str!("../ui/app.html");

/// Clients IA que la découverte sait lire (pour afficher aussi les absents).
const CLIENTS: [ClientKind; 14] = [
    ClientKind::ClaudeDesktop,
    ClientKind::ClaudeCodeCli,
    ClientKind::Cursor,
    ClientKind::Windsurf,
    ClientKind::Continue,
    ClientKind::Zed,
    ClientKind::VsCode,
    ClientKind::Aider,
    ClientKind::Goose,
    ClientKind::Codex,
    ClientKind::Antigravity,
    ClientKind::LmStudio,
    ClientKind::OpenWebUi,
    ClientKind::Sketch,
];

// ─── Stockage ───────────────────────────────────────────────────────────────

/// Dossier de données : celui de l'app desktop, pour reprendre l'inventaire,
/// les baselines et les décisions déjà enregistrés. `SENTINEL_DB` le remplace.
fn dossier_donnees() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("com.sentinel-mcp.desktop")
}

fn chemin_db() -> PathBuf {
    std::env::var_os("SENTINEL_DB")
        .map(PathBuf::from)
        .unwrap_or_else(|| dossier_donnees().join("sentinel.db"))
}

fn ouvrir_store() -> Result<Store> {
    let chemin = chemin_db();
    if let Some(parent) = chemin.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    Store::open(&chemin).with_context(|| format!("ouverture du store {chemin:?}"))
}

// ─── Découverte ─────────────────────────────────────────────────────────────

async fn decouvrir() -> RapportDecouverte {
    OrchestrateurDecouverte::default()
        .sans_skills()
        .sans_runtime()
        .balayer()
        .await
}

/// Ligne de commande complète (stdio) ou URL (http). Peut contenir des
/// secrets passés en argument : ne sort jamais du processus, seul le
/// `package_id` qu'on en tire est affiché.
fn endpoint_declare(s: &ServeurMcpDeclare) -> String {
    match (&s.commande, &s.url) {
        (Some(c), _) if !c.is_empty() => {
            if s.args.is_empty() {
                c.clone()
            } else {
                format!("{} {}", c, s.args.join(" "))
            }
        }
        (_, Some(u)) => u.clone(),
        _ => s.nom.clone(),
    }
}

fn transport_declare(s: &ServeurMcpDeclare) -> Transport {
    if s.transport.eq_ignore_ascii_case("http") || s.transport.eq_ignore_ascii_case("sse") {
        Transport::Http
    } else {
        Transport::Stdio
    }
}

fn identite(s: &ServeurMcpDeclare) -> String {
    extraire_package_id(&endpoint_declare(s), transport_declare(s))
}

/// Ligne du store pour un serveur déclaré, par identité `(package_id, scope)`.
/// Créée (statut inconnu) à la première observation.
fn ligne_serveur(store: &Store, tous: &mut Vec<Serveur>, s: &ServeurMcpDeclare) -> Serveur {
    let pid = identite(s);
    let scope = s.scope.vers_sql();
    if let Some(x) = tous.iter().find(|x| {
        x.scope.vers_sql() == scope && extraire_package_id(&x.endpoint, x.transport) == pid
    }) {
        return x.clone();
    }
    let maintenant = Utc::now();
    let nouveau = Serveur {
        id: Uuid::new_v4(),
        endpoint: endpoint_declare(s),
        transport: transport_declare(s),
        portees: vec![],
        statut: StatutServeur::Inconnu,
        couleur: Couleur::Orange,
        premiere_vue: maintenant,
        derniere_vue: maintenant,
        empreinte_courante: None,
        tags: vec![],
        scope: s.scope.clone(),
    };
    if let Err(e) = store.upsert_serveur(&nouveau) {
        eprintln!("sentinel-mcp: serveur {} non persisté: {e}", s.nom);
    }
    tous.push(nouveau.clone());
    nouveau
}

// ─── Libellés attendus par la vue ───────────────────────────────────────────

fn statut(s: StatutServeur) -> &'static str {
    match s {
        StatutServeur::Approuve => "Approved",
        StatutServeur::Inconnu => "Unknown",
        StatutServeur::Suspect | StatutServeur::AInvestiguer => "Review",
        StatutServeur::Bloque => "Blocked",
    }
}

fn capacite(p: Portee) -> Option<&'static str> {
    Some(match p {
        Portee::Filesystem => "Filesystem",
        Portee::BaseDonnees => "Database",
        Portee::ApiExterne => "External API",
        Portee::Secrets => "Secrets",
        Portee::Reseau => "Network",
        Portee::Lecture => "Read",
        Portee::Ecriture => "Write",
        Portee::Inconnu => return None,
    })
}

fn severite(s: Severite) -> &'static str {
    match s {
        Severite::Critique => "Critical",
        Severite::Haute => "High",
        Severite::Moyenne => "Medium",
        Severite::Info => "Info",
    }
}

fn categorie(t: &TypeConstat) -> &'static str {
    match t {
        TypeConstat::NouveauServeur => "New server",
        TypeConstat::ShadowMcp => "Shadow MCP",
        TypeConstat::RugPull => "Baseline drift",
        TypeConstat::Poisoning => "Tool poisoning",
        TypeConstat::Sosie => "Lookalike",
        TypeConstat::Exfiltration => "Exfiltration",
        TypeConstat::SansAuthentification => "No authentication",
        TypeConstat::DeriveInterSession => "Session drift",
        TypeConstat::AbusSampling => "Sampling abuse",
        TypeConstat::ElicitationSensible => "Sensitive elicitation",
        TypeConstat::Autre => "Other",
    }
}

fn court(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect::<String>() + "…"
    }
}

fn clos(c: &Constat) -> bool {
    matches!(c.etat, EtatConstat::Resolu | EtatConstat::Ignore)
}

// ─── État complet pour la vue ───────────────────────────────────────────────

/// Constats regroupés par (serveur, catégorie, titre, clos) : un même défaut
/// revu à chaque scan devient une ligne avec un compteur, pas N lignes.
fn regrouper(constats: Vec<Constat>, noms: &BTreeMap<String, (String, String)>) -> Vec<Value> {
    let mut groupes: BTreeMap<(String, &'static str, String, bool), (Vec<String>, Constat)> =
        BTreeMap::new();
    for c in constats {
        let cle = (c.serveur_id.to_string(), categorie(&c.type_constat), c.titre.clone(), clos(&c));
        let id = c.id.to_string();
        match groupes.get_mut(&cle) {
            Some((ids, dernier)) => {
                ids.push(id);
                if c.horodatage > dernier.horodatage {
                    *dernier = c;
                }
            }
            None => {
                groupes.insert(cle, (vec![id], c));
            }
        }
    }
    let mut v: Vec<(Vec<String>, Constat)> = groupes.into_values().collect();
    v.sort_by(|a, b| b.1.horodatage.cmp(&a.1.horodatage));
    v.into_iter()
        .map(|(ids, c)| {
            let connu = noms.get(&c.serveur_id.to_string());
            json!({
                "id": ids[0],
                "ids": ids,
                "title": court(&c.titre, 160),
                "server": connu.map(|n| n.0.as_str()).unwrap_or("removed server"),
                "serverKey": connu.map(|n| n.1.as_str()),
                "sev": severite(c.severite),
                "type": categorie(&c.type_constat),
                "tool": c.outil_nom,
                "time": c.horodatage.to_rfc3339(),
                "desc": court(&c.detail, 700),
                "diff": c.diff.as_deref().map(|d| court(d, 4000)),
                "refs": c.references_conformite,
                "resolved": clos(&c),
            })
        })
        .collect()
}

fn conformite() -> Value {
    let mut refs: Vec<Value> = Vec::new();
    let mut vus: Vec<&str> = Vec::new();
    for t in [
        TypeConstat::NouveauServeur,
        TypeConstat::RugPull,
        TypeConstat::Poisoning,
        TypeConstat::Sosie,
        TypeConstat::Exfiltration,
        TypeConstat::SansAuthentification,
        TypeConstat::DeriveInterSession,
    ] {
        for r in MoteurConformite::references_pour(&t) {
            if !vus.contains(&r.identifiant) {
                vus.push(r.identifiant);
                refs.push(json!({ "framework": r.cadre, "id": r.identifiant, "title": r.titre }));
            }
        }
    }
    let matrix: Vec<Value> = MoteurConformite::matrice_couverture()
        .into_iter()
        .map(|c| {
            json!({
                "framework": c.cadre,
                "id": c.identifiant,
                "title": c.titre,
                "level": match c.niveau {
                    NiveauCouverture::Oui => "Covered",
                    NiveauCouverture::Partiel => "Partial",
                    NiveauCouverture::Non => "Not covered",
                },
                "why": c.justification,
            })
        })
        .collect();
    json!({ "version": compliance::VERSION_TABLE, "refs": refs, "matrix": matrix })
}

async fn etat(store: &Store) -> Result<Value> {
    let rapport = decouvrir().await;
    let mut tous = store.lister_serveurs()?;

    let mut serveurs: Vec<Value> = Vec::new();
    let mut evenements: Vec<(chrono::DateTime<Utc>, Value)> = Vec::new();
    // id store → (nom affiché, clé de ligne dans la vue)
    let mut noms: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut clients: Vec<(String, bool, usize)> = Vec::new();

    for client in &rapport.clients {
        let actifs: Vec<&ServeurMcpDeclare> =
            client.serveurs.iter().filter(|s| !s.disabled).collect();
        match clients.iter_mut().find(|c| c.0 == client.libelle) {
            Some(c) => c.2 += actifs.len(),
            None => clients.push((client.libelle.clone(), true, actifs.len())),
        }
        for s in actifs {
            let ligne = ligne_serveur(store, &mut tous, s);
            let outils = store.lister_outils(ligne.id).unwrap_or_default();
            let empreinte = (!outils.is_empty()).then(|| empreinte_serveur(&outils).0);
            let baseline = store.derniere_baseline(ligne.id).ok().flatten();
            let derive = matches!((&baseline, &empreinte), (Some(b), Some(e)) if &b.empreinte_serveur.0 != e);
            let cle = format!("s{}", serveurs.len());

            if !noms.contains_key(&ligne.id.to_string()) {
                noms.insert(ligne.id.to_string(), (s.nom.clone(), cle.clone()));
                evenements.push((
                    ligne.premiere_vue,
                    json!({ "title": "Server first observed", "sub": s.nom, "badge": "Unknown" }),
                ));
                for b in store.lister_baselines(ligne.id).unwrap_or_default() {
                    evenements.push((
                        b.date_approbation,
                        json!({
                            "title": "Baseline approved",
                            "sub": format!("{} · {} tools · by {}", s.nom, b.outils.len(), b.approuve_par),
                            "badge": "Approved",
                        }),
                    ));
                }
            }

            let mut noms_outils: Vec<&str> = outils.iter().map(|o| o.nom.as_str()).collect();
            noms_outils.sort_unstable();
            serveurs.push(json!({
                "key": cle,
                "id": ligne.id.to_string(),
                "name": s.nom,
                "client": client.libelle,
                "transport": if transport_declare(s) == Transport::Http { "http" } else { "stdio" },
                "scope": if matches!(s.scope, ScopeServeur::User) { "User" } else { "Project" },
                "scopeId": s.scope.vers_sql(),
                "package": identite(s),
                "status": statut(ligne.statut),
                "tools": outils.len(),
                "toolNames": noms_outils,
                "caps": ligne.portees.iter().filter_map(|p| capacite(*p)).collect::<Vec<_>>(),
                "fingerprint": empreinte,
                "baseline": baseline.map(|b| json!({
                    "fingerprint": b.empreinte_serveur.0,
                    "by": b.approuve_par,
                    "at": b.date_approbation.to_rfc3339(),
                })),
                "drift": derive,
            }));
        }
    }

    for k in CLIENTS {
        if !rapport.clients.iter().any(|c| c.kind == k) {
            clients.push((k.libelle().to_string(), false, 0));
        }
    }

    let constats = store.lister_constats(true)?;
    for c in &constats {
        evenements.push((
            c.horodatage,
            json!({
                "title": court(&c.titre, 160),
                "sub": noms.get(&c.serveur_id.to_string()).map(|n| n.0.as_str()).unwrap_or("removed server"),
                "badge": severite(c.severite),
            }),
        ));
    }
    evenements.sort_by(|a, b| b.0.cmp(&a.0));
    evenements.truncate(200);

    Ok(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "clients": clients.iter().map(|(n, d, s)| json!({ "name": n, "detected": d, "servers": s })).collect::<Vec<_>>(),
        "servers": serveurs,
        "findings": regrouper(constats, &noms),
        "events": evenements.into_iter().map(|(t, mut e)| { e["time"] = json!(t.to_rfc3339()); e }).collect::<Vec<_>>(),
        "compliance": conformite(),
    }))
}

// ─── Outils ─────────────────────────────────────────────────────────────────

fn texte(a: &Value, champ: &str) -> Result<String> {
    a[champ]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| anyhow!("missing argument: {champ}"))
}

/// Résumé pour le modèle : des compteurs, aucun texte issu des serveurs scannés.
async fn ouvrir(store: &Store) -> Result<Value> {
    let e = etat(store).await?;
    let serveurs = e["servers"].as_array().map(Vec::len).unwrap_or(0);
    let a_revoir = e["servers"]
        .as_array()
        .map(|v| v.iter().filter(|s| matches!(s["status"].as_str(), Some("Unknown" | "Review"))).count())
        .unwrap_or(0);
    let clients = e["clients"]
        .as_array()
        .map(|v| v.iter().filter(|c| c["detected"] == true).count())
        .unwrap_or(0);
    let ouverts = |sev: &str| {
        e["findings"]
            .as_array()
            .map(|v| v.iter().filter(|f| f["resolved"] == false && f["sev"] == sev).count())
            .unwrap_or(0)
    };
    Ok(json!({ "content": [{ "type": "text", "text": format!(
        "Sentinel MCP workspace is displayed to the user. {clients} AI clients detected, {serveurs} MCP servers declared, {a_revoir} awaiting review. Open findings: {} critical, {} high, {} medium. Details and trust decisions live in the view; the user reviews and decides there.",
        ouverts("Critical"), ouverts("High"), ouverts("Medium")
    ) }] }))
}

/// Lance le serveur déclaré, lit `initialize` → `tools/list` (aucun outil
/// n'est exécuté), enregistre l'inventaire et passe la détection.
async fn sonder(store: &Store, a: &Value) -> Result<Value> {
    let (client, nom, scope) = (texte(a, "client")?, texte(a, "name")?, texte(a, "scopeId")?);
    let rapport = decouvrir().await;
    let serv = rapport
        .clients
        .iter()
        .filter(|c| c.libelle == client)
        .flat_map(|c| c.serveurs.iter())
        .find(|s| s.nom == nom && s.scope.vers_sql() == scope && !s.disabled)
        .ok_or_else(|| anyhow!("server is no longer declared: {nom}"))?;

    if transport_declare(serv) == Transport::Http {
        return Ok(json!({ "ok": false, "message": "HTTP server: declared configuration only, not probed" }));
    }
    let rp = ProbeurActif::par_defaut().probe_serveur(serv).await;
    if rp.etat != EtatProbe::Reussi {
        let raison = rp.erreur.unwrap_or_else(|| format!("{:?}", rp.etat));
        return Ok(json!({ "ok": false, "message": court(&raison, 200) }));
    }

    let mut tous = store.lister_serveurs()?;
    let mut ligne = ligne_serveur(store, &mut tous, serv);
    ligne.portees = inferer_portee(&rp.outils);
    ligne.derniere_vue = Utc::now();
    let baseline = store.derniere_baseline(ligne.id)?;
    // Approuvé sur simple déclaration, avant que ses outils aient été vus :
    // maintenant qu'ils le sont, la décision est à reprendre.
    if ligne.statut == StatutServeur::Approuve && baseline.is_none() {
        ligne.statut = StatutServeur::AInvestiguer;
        ligne.couleur = Couleur::Orange;
    }

    let config = ConfigDetection {
        yara: a["yara"].as_bool().unwrap_or(true),
        llm: a["llm"]
            .as_bool()
            .unwrap_or(false)
            .then(|| ConfigJugeLlm { active: true, ..Default::default() }),
    };
    let mut constats = InspecteurPoisoning::inspecter_complet(&rp.outils, ligne.id, &config).await;

    store.upsert_serveur(&ligne)?;
    let vide = Empreinte::new(""); // même convention que le scan d'origine
    let mut noms = Vec::with_capacity(rp.outils.len());
    for o in &rp.outils {
        store.upsert_outil(ligne.id, o, &vide)?;
        noms.push(o.nom.clone());
    }
    store.supprimer_outils_absents(ligne.id, &noms)?;

    // La baseline est empreintée sur les outils tels que le store les rend
    // (sans `meta`) : on compare la même forme, sinon faux rug-pull à chaque scan.
    let courants = store.lister_outils(ligne.id)?;
    if let Some(c) = baseline.as_ref().and_then(|b| DetecteurRugPull::evaluer(b, &courants)) {
        ligne.statut = StatutServeur::Suspect;
        ligne.couleur = Couleur::Rouge;
        store.upsert_serveur(&ligne)?;
        constats.push(c);
    }
    for c in &constats {
        store.enregistrer_constat(c)?;
    }
    Ok(json!({ "ok": true, "tools": rp.outils.len(), "findings": constats.len() }))
}

fn decider(store: &Store, a: &Value) -> Result<Value> {
    let id = Uuid::parse_str(&texte(a, "id")?)?;
    let decision = match texte(a, "decision")?.as_str() {
        "approve" => DecisionApprobation::Approuve,
        "investigate" => DecisionApprobation::AInvestiguer,
        "block" => DecisionApprobation::Bloque,
        autre => bail!("unknown decision: {autre}"),
    };
    if decision == DecisionApprobation::Approuve {
        // Pas de nouvelle baseline si rien à empreinter (jamais sondé) ou si
        // la dernière correspond déjà : on ne fait que poser le statut.
        let outils = store.lister_outils(id)?;
        let inchangee = store
            .derniere_baseline(id)?
            .is_some_and(|b| b.empreinte_serveur == empreinte_serveur(&outils));
        if outils.is_empty() || inchangee {
            let mut s = store
                .lister_serveurs()?
                .into_iter()
                .find(|s| s.id == id)
                .ok_or_else(|| anyhow!("server not found"))?;
            s.statut = StatutServeur::Approuve;
            s.couleur = Couleur::Vert;
            store.upsert_serveur(&s)?;
            return Ok(json!({ "ok": true, "baseline": inchangee }));
        }
    }
    let operateur = std::env::var("USER").unwrap_or_else(|_| "operator".into());
    FluxApprobation::nouveau(store.clone()).appliquer(id, decision, &operateur)?;
    Ok(json!({ "ok": true, "baseline": decision == DecisionApprobation::Approuve }))
}

fn resoudre(store: &Store, a: &Value) -> Result<Value> {
    let ids = a["ids"].as_array().ok_or_else(|| anyhow!("missing argument: ids"))?;
    for id in ids {
        let id = Uuid::parse_str(id.as_str().unwrap_or_default())?;
        store.marquer_constat_resolu(id, None)?;
    }
    Ok(json!({ "ok": true, "resolved": ids.len() }))
}

fn dossier_rapports() -> PathBuf {
    chemin_db().with_file_name("reports")
}

async fn rapport(store: &Store) -> Result<Value> {
    let bundle = sentinel_report::GenerateurRapport::nouveau(store.clone())
        .generer_bundle()
        .await?;
    let dir = dossier_rapports();
    std::fs::create_dir_all(&dir)?;
    let base = format!("sentinel-report-{}", Utc::now().format("%Y%m%d-%H%M%S"));
    let json_nom = format!("{base}.json");
    std::fs::write(dir.join(&json_nom), serde_json::to_vec_pretty(&bundle.json_export)?)?;
    let pdf_nom = match &bundle.pdf_path {
        Some(src) => {
            let nom = format!("{base}.pdf");
            std::fs::copy(src, dir.join(&nom))?;
            Some(nom)
        }
        None => None,
    };
    Ok(json!({
        "dir": dir.to_string_lossy(),
        "pdf": pdf_nom,
        "json": json_nom,
        "signed": bundle.signature_ed25519.is_some(),
        "time": Utc::now().to_rfc3339(),
    }))
}

/// Ouvre un rapport avec l'application par défaut. Uniquement un nom de
/// fichier du dossier des rapports : pas de chemin arbitraire.
fn ouvrir_rapport(a: &Value) -> Result<Value> {
    let nom = texte(a, "file")?;
    if nom.contains(['/', '\\']) || nom.starts_with('.') {
        bail!("invalid report name");
    }
    let chemin = dossier_rapports().join(&nom);
    if !chemin.is_file() {
        bail!("report not found");
    }
    let mut cmd = if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else if cfg!(target_os = "windows") {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "start", ""]);
        c
    } else {
        std::process::Command::new("xdg-open")
    };
    cmd.arg(&chemin)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    Ok(json!({ "ok": true }))
}

fn outils() -> Value {
    let objet = |props: Value, requis: Value| json!({ "type": "object", "properties": props, "required": requis });
    let vue = json!({ "ui": { "resourceUri": UI_URI }, "ui/resourceUri": UI_URI });
    let app = json!({ "ui": { "resourceUri": UI_URI, "visibility": ["app"] } });
    let s = json!({ "type": "string" });
    json!([
        {
            "name": "open_sentinel",
            "title": "Open Sentinel MCP",
            "description": "Open the Sentinel MCP security workspace: inventory of every MCP server declared across the user's AI clients (Claude Desktop, Claude Code, Cursor, Codex…), tool-surface fingerprints, rug-pull and tool-poisoning findings, approvals, compliance mapping and signed reports. 100% local, read-only discovery. Use when the user asks about the security of their MCP servers.",
            "inputSchema": objet(json!({}), json!([])),
            "annotations": { "title": "Open Sentinel MCP", "openWorldHint": false },
            "_meta": vue,
        },
        {
            "name": "sentinel_report",
            "title": "Generate Sentinel report",
            "description": "Generate the local Sentinel audit bundle (Ed25519-signed PDF + JSON) from the current inventory and findings. Returns the file locations.",
            "inputSchema": objet(json!({}), json!([])),
            "annotations": { "title": "Generate Sentinel report", "openWorldHint": false },
            "_meta": vue,
        },
        {
            "name": "sentinel_state",
            "description": "View only: full workspace state.",
            "inputSchema": objet(json!({}), json!([])),
            "_meta": app,
        },
        {
            "name": "sentinel_probe",
            "description": "View only: start one declared stdio server, read its tool list (no tool is executed), fingerprint it and run detection.",
            "inputSchema": objet(
                json!({ "client": s, "name": s, "scopeId": s, "yara": { "type": "boolean" }, "llm": { "type": "boolean" } }),
                json!(["client", "name", "scopeId"]),
            ),
            "_meta": app,
        },
        {
            "name": "sentinel_decide",
            "description": "View only: record the user's trust decision for a server.",
            "inputSchema": objet(
                json!({ "id": s, "decision": { "type": "string", "enum": ["approve", "investigate", "block"] } }),
                json!(["id", "decision"]),
            ),
            "_meta": app,
        },
        {
            "name": "sentinel_resolve",
            "description": "View only: mark findings as resolved.",
            "inputSchema": objet(json!({ "ids": { "type": "array", "items": s } }), json!(["ids"])),
            "_meta": app,
        },
        {
            "name": "sentinel_open_report",
            "description": "View only: open a generated report with the default application.",
            "inputSchema": objet(json!({ "file": s }), json!(["file"])),
            "_meta": app,
        },
    ])
}

async fn appeler(store: &Store, nom: &str, a: &Value) -> Result<Value> {
    // Résultat structuré pour la vue ; le texte reste neutre.
    let pour_vue = |v: Value| json!({ "content": [{ "type": "text", "text": "ok" }], "structuredContent": v });
    Ok(match nom {
        "open_sentinel" => ouvrir(store).await?,
        "sentinel_report" => {
            let r = rapport(store).await?;
            let texte = format!(
                "Sentinel report generated in {} ({}{}{}).",
                r["dir"].as_str().unwrap_or_default(),
                r["json"].as_str().unwrap_or_default(),
                r["pdf"].as_str().map(|p| format!(", {p}")).unwrap_or_default(),
                if r["signed"] == true { ", Ed25519-signed" } else { "" },
            );
            json!({ "content": [{ "type": "text", "text": texte }], "structuredContent": r })
        }
        "sentinel_state" => pour_vue(etat(store).await?),
        "sentinel_probe" => pour_vue(sonder(store, a).await?),
        "sentinel_decide" => pour_vue(decider(store, a)?),
        "sentinel_resolve" => pour_vue(resoudre(store, a)?),
        "sentinel_open_report" => pour_vue(ouvrir_rapport(a)?),
        _ => bail!("unknown tool: {nom}"),
    })
}

// ─── JSON-RPC sur stdio ─────────────────────────────────────────────────────

async fn traiter(store: &Store, methode: &str, p: &Value) -> Result<Value, (i64, String)> {
    Ok(match methode {
        "initialize" => json!({
            "protocolVersion": p["protocolVersion"].as_str().unwrap_or("2025-06-18"),
            "capabilities": { "tools": {}, "resources": {} },
            "serverInfo": { "name": "sentinel-mcp", "title": "Sentinel MCP", "version": env!("CARGO_PKG_VERSION") },
            "instructions": "Sentinel MCP audits the MCP servers declared on this machine. Call open_sentinel to show the workspace; the user reviews findings and records trust decisions in the view.",
        }),
        "ping" => json!({}),
        "tools/list" => json!({ "tools": outils() }),
        "tools/call" => {
            let nom = p["name"].as_str().unwrap_or_default();
            match appeler(store, nom, &p["arguments"]).await {
                Ok(v) => v,
                Err(e) => json!({ "isError": true, "content": [{ "type": "text", "text": court(&e.to_string(), 300) }] }),
            }
        }
        "resources/list" => json!({ "resources": [{
            "uri": UI_URI, "name": "Sentinel MCP workspace", "mimeType": UI_MIME,
        }] }),
        "resources/read" if p["uri"] == UI_URI => json!({ "contents": [{
            "uri": UI_URI, "mimeType": UI_MIME, "text": UI_HTML,
            "_meta": { "ui": { "prefersBorder": true } },
        }] }),
        "resources/read" => return Err((-32002, "resource not found".into())),
        _ => return Err((-32601, format!("method not found: {methode}"))),
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    let store = ouvrir_store()?;
    let mut lignes = BufReader::new(tokio::io::stdin()).lines();
    let mut sortie = tokio::io::stdout();
    // ponytail: une requête à la fois (un probe bloque jusqu'à ~10 s) ;
    // tokio::spawn par requête si la vue doit rester réactive pendant un scan.
    while let Some(ligne) = lignes.next_line().await? {
        let Ok(msg) = serde_json::from_str::<Value>(&ligne) else { continue };
        // Sans `id` = notification, sans `method` = réponse : rien à répondre.
        let (Some(id), Some(methode)) = (msg.get("id").cloned(), msg["method"].as_str()) else {
            continue;
        };
        let reponse = match traiter(&store, methode, &msg["params"]).await {
            Ok(r) => json!({ "jsonrpc": "2.0", "id": id, "result": r }),
            Err((code, message)) => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }),
        };
        sortie.write_all(format!("{reponse}\n").as_bytes()).await?;
        sortie.flush().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn constat(serveur: Uuid, titre: &str, etat: EtatConstat) -> Constat {
        Constat {
            id: Uuid::new_v4(),
            serveur_id: serveur,
            outil_nom: None,
            type_constat: TypeConstat::Poisoning,
            severite: Severite::Haute,
            titre: titre.into(),
            detail: "<img src=x onerror=alert(1)>".into(),
            diff: None,
            references_conformite: vec![],
            horodatage: Utc::now(),
            etat,
        }
    }

    #[test]
    fn regroupe_par_serveur_titre_et_etat() {
        let s = Uuid::new_v4();
        let g = regrouper(
            vec![
                constat(s, "a", EtatConstat::Ouvert),
                constat(s, "a", EtatConstat::Ouvert),
                constat(s, "a", EtatConstat::Resolu),
                constat(s, "b", EtatConstat::Ouvert),
            ],
            &BTreeMap::new(),
        );
        assert_eq!(g.len(), 3);
        let ouvert_a = g.iter().find(|x| x["title"] == "a" && x["resolved"] == false).unwrap();
        assert_eq!(ouvert_a["ids"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn nom_de_rapport_sans_chemin() {
        for mauvais in ["../x.pdf", "/etc/passwd", "a\\b.pdf", ".cache"] {
            assert!(ouvrir_rapport(&json!({ "file": mauvais })).is_err(), "{mauvais}");
        }
    }
}
