//! Command Palette registry (all 29 built-in OpenLens commands + extensions + dynamic CRDs),
//! active-entity scoping, `HotbarSwitchCommand` helper, and Unicode-safe fuzzy search.
//!
//! Includes both verified upstream `master` (`v6.5.0`) bug fixes:
//! 1. `hotbar_switch_actions` displays `"Remove hotbar ..."` **iff** `hotbars.can_remove_hotbar()`
//!    (`hotbars.hotbars.len() > 1`), fixing upstream's inverted `ignoreIf(hotbars.length > 1, ...)`.
//! 2. `cluster.viewNetworkPolicies` navigates to [`ResourceKind::NetworkPolicies`] (`"/network-policies"`)
//!    instead of returning an uncalled function reference.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::catalog::{CatalogEntity, CatalogEntityKind};
use crate::extensions::{ExtensionCommandHook, ExtensionCommandScope};
use crate::hotbar::HotbarStore;
use crate::resources::{CrdSidebarEntry, ResourceKind};

/// Exact number of built-in OpenLens Command Palette commands.
pub const BUILTIN_COMMAND_COUNT: usize = 29;

/// Active visibility scope for a registered command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandScope {
    /// Always visible regardless of active catalog entity.
    Global,
    /// Visible only when the active entity is a `KubernetesCluster`.
    Cluster,
    /// Visible whenever any catalog entity is active.
    Entity,
    /// Visible when an active catalog entity exists AND has settings (`entity.viewSettings`).
    EntityWithSettings,
}

/// Interactive nested Command Palette sub-command overlays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubCommandKind {
    /// `Hotbar: Switch ...`
    HotbarSwitch,
    /// `Hotbar: Add Hotbar ...`
    HotbarAdd,
    /// `Hotbar: Remove Hotbar ...`
    HotbarRemove,
    /// `Hotbar: Rename Hotbar ...`
    HotbarRename,
    /// `Catalog: Activate Entity ...`
    ActivateEntity,
}

/// Declarative action triggered when executing a Command Palette command.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CommandAction {
    /// Navigates to root Preferences (`/preferences`).
    OpenPreferences,
    /// Opens an interactive nested Command Palette sub-command overlay.
    OpenSubCommand(SubCommandKind),
    /// Switches directly to the specified hotbar ID.
    SwitchHotbar {
        /// Target hotbar identifier.
        hotbar_id: String,
    },
    /// Navigates to `/entity/:entityId/settings`.
    NavigateEntitySettings {
        /// Active entity UID.
        entity_id: String,
    },
    /// Opens a new local/cluster terminal tab in the active cluster's Dock.
    OpenClusterTerminal,
    /// Navigates to a built-in or dynamic CRD cluster resource view.
    NavigateClusterResource(ResourceKind),
    /// Executes an extension-contributed declarative command action.
    ExtensionAction {
        /// Extension command identifier.
        command_id: String,
        /// Declarative target route, deep-link, or command URI.
        action: String,
    },
}

/// Active entity & hotbar state used to filter and materialize Command Palette entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandContext {
    /// Active catalog entity UID (`None` when no entity is focused).
    pub active_entity_uid: Option<String>,
    /// Active catalog entity kind.
    pub active_entity_kind: Option<CatalogEntityKind>,
    /// Active catalog entity display name.
    pub active_entity_name: Option<String>,
    /// Whether the active entity exposes Entity Settings tabs.
    pub active_entity_has_settings: bool,
    /// Number of currently configured hotbars.
    pub hotbar_count: usize,
}

impl CommandContext {
    /// Builds a global context with no active catalog entity.
    pub fn global(hotbar_count: usize) -> Self {
        Self {
            active_entity_uid: None,
            active_entity_kind: None,
            active_entity_name: None,
            active_entity_has_settings: false,
            hotbar_count,
        }
    }

    /// Builds a context from an optional [`CatalogEntity`] and explicit `hotbar_count`.
    ///
    /// Automatically enables `active_entity_has_settings` for `KubernetesCluster` entities.
    pub fn from_entity(active_entity: Option<&CatalogEntity>, hotbar_count: usize) -> Self {
        match active_entity {
            Some(entity) => Self {
                active_entity_uid: Some(entity.uid().to_string()),
                active_entity_kind: Some(entity.kind),
                active_entity_name: Some(entity.name().to_string()),
                active_entity_has_settings: entity.kind == CatalogEntityKind::KubernetesCluster,
                hotbar_count,
            },
            None => Self::global(hotbar_count),
        }
    }

    /// Builds a context directly from an optional [`CatalogEntity`] and [`HotbarStore`].
    pub fn from_hotbars(active_entity: Option<&CatalogEntity>, hotbars: &HotbarStore) -> Self {
        Self::from_entity(active_entity, hotbars.hotbars.len())
    }

    /// Overrides whether the active entity has settings pages.
    pub fn with_entity_settings(mut self, has_settings: bool) -> Self {
        self.active_entity_has_settings = has_settings;
        self
    }

    /// Returns `true` when an active catalog entity is present and is a `KubernetesCluster`.
    pub fn is_kubernetes_cluster_active(&self) -> bool {
        self.has_active_entity()
            && self.active_entity_kind == Some(CatalogEntityKind::KubernetesCluster)
    }

    /// Returns `true` when any active catalog entity is present.
    pub fn has_active_entity(&self) -> bool {
        self.active_entity_uid
            .as_deref()
            .is_some_and(|uid| !uid.trim().is_empty())
            && self.active_entity_kind.is_some()
    }
}

/// Materialized Command Palette entry ready for rendering and execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandDescriptor {
    /// Stable unique command ID (e.g., `"cluster.viewNetworkPolicies"`).
    pub id: String,
    /// Display title shown in the Command Palette.
    pub title: String,
    /// Visibility scope.
    pub scope: CommandScope,
    /// Declarative action executed upon selection.
    pub action: CommandAction,
    /// `true` for the 29 built-in OpenLens commands; `false` for extension/CRD commands.
    pub is_builtin: bool,
}

/// Ranked fuzzy search match returned by [`CommandRegistry::search`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSearchMatch {
    /// Matched command descriptor.
    pub command: CommandDescriptor,
    /// Deterministic relevance score (higher is better; `0` for empty query).
    pub score: i64,
}

/// Option displayed inside the `Hotbar: Switch ...` sub-command overlay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotbarSwitchOption {
    /// Display label (`"<1-based index>: <name>"` or `"Add hotbar ..."` / `"Remove hotbar ..."` / `"Rename hotbar ..."`).
    pub label: String,
    /// Action executed when selecting this option.
    pub action: CommandAction,
}

/// Builds the exact option list for the `Hotbar: Switch ...` sub-command overlay.
///
/// **Upstream bug fix (EC#1)**: Includes `"Remove hotbar ..."` **if and only if**
/// `hotbars.can_remove_hotbar()` (`hotbars.hotbars.len() > 1`), never when `<= 1`.
pub fn hotbar_switch_actions(hotbars: &HotbarStore) -> Vec<HotbarSwitchOption> {
    let mut options = Vec::with_capacity(hotbars.hotbars.len() + 3);

    for (idx, hotbar) in hotbars.hotbars.iter().enumerate() {
        let label = format!("{}: {}", idx + 1, hotbar.name);
        options.push(HotbarSwitchOption {
            label,
            action: CommandAction::SwitchHotbar {
                hotbar_id: hotbar.id.clone(),
            },
        });
    }

    options.push(HotbarSwitchOption {
        label: "Add hotbar ...".to_string(),
        action: CommandAction::OpenSubCommand(SubCommandKind::HotbarAdd),
    });

    if hotbars.can_remove_hotbar() {
        options.push(HotbarSwitchOption {
            label: "Remove hotbar ...".to_string(),
            action: CommandAction::OpenSubCommand(SubCommandKind::HotbarRemove),
        });
    }

    options.push(HotbarSwitchOption {
        label: "Rename hotbar ...".to_string(),
        action: CommandAction::OpenSubCommand(SubCommandKind::HotbarRename),
    });

    options
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommandOrigin {
    Builtin,
    Extension,
    Crd,
}

#[derive(Debug, Clone)]
struct RegisteredEntry {
    descriptor: CommandDescriptor,
    origin: CommandOrigin,
}

/// Authoritative Command Palette registry holding all 29 built-in commands,
/// active extension commands, and dynamic CRD navigation commands.
#[derive(Debug, Clone)]
pub struct CommandRegistry {
    builtins: Vec<RegisteredEntry>,
    extensions: Vec<RegisteredEntry>,
    crds: Vec<RegisteredEntry>,
}

impl Default for CommandRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl CommandRegistry {
    /// Creates a new registry pre-populated with all 29 built-in OpenLens commands.
    pub fn new() -> Self {
        Self {
            builtins: build_builtin_commands(),
            extensions: Vec::new(),
            crds: Vec::new(),
        }
    }

    /// Always returns [`BUILTIN_COMMAND_COUNT`] (`29`).
    pub fn builtin_count(&self) -> usize {
        self.builtins.len()
    }

    /// Total number of distinct visible registered commands (built-in + extension + CRD).
    pub fn len(&self) -> usize {
        let mut seen: HashSet<&str> = HashSet::with_capacity(
            self.builtins.len() + self.extensions.len() + self.crds.len(),
        );
        for entry in self.all_entries() {
            seen.insert(entry.descriptor.id.as_str());
        }
        seen.len()
    }

    /// Returns `true` when the registry contains no commands (never true after `new()`).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Looks up a command by ID and materializes dynamic fields using `ctx`.
    pub fn get(&self, id: &str, ctx: &CommandContext) -> Option<CommandDescriptor> {
        self.all_entries()
            .find(|entry| entry.descriptor.id == id)
            .map(|entry| materialize_entry(entry, ctx))
    }

    /// Appends valid extension commands without shadowing built-in or already-registered IDs.
    pub fn register_extension_commands(&mut self, hooks: &[ExtensionCommandHook]) {
        let mut seen: HashSet<String> = self
            .builtins
            .iter()
            .chain(self.extensions.iter())
            .map(|e| e.descriptor.id.clone())
            .collect();

        for hook in hooks {
            let id = hook.id.trim();
            let title = hook.title.trim();
            if id.is_empty() || title.is_empty() {
                continue;
            }
            if !seen.insert(id.to_string()) {
                continue;
            }
            let scope = match hook.scope {
                ExtensionCommandScope::Global => CommandScope::Global,
                ExtensionCommandScope::Cluster => CommandScope::Cluster,
                ExtensionCommandScope::Entity => CommandScope::Entity,
            };
            self.extensions.push(RegisteredEntry {
                descriptor: CommandDescriptor {
                    id: id.to_string(),
                    title: title.to_string(),
                    scope,
                    action: CommandAction::ExtensionAction {
                        command_id: id.to_string(),
                        action: hook.action.trim().to_string(),
                    },
                    is_builtin: false,
                },
                origin: CommandOrigin::Extension,
            });
        }

    }

    /// Atomically replaces all extension commands (e.g., on extension enable/disable/uninstall)
    /// while preserving all 29 built-in commands and dynamic CRD commands.
    pub fn replace_extension_commands(&mut self, hooks: &[ExtensionCommandHook]) {
        self.extensions.clear();
        self.register_extension_commands(hooks);
    }

    /// Registers dynamic `Cluster: View <Kind>` commands for discovered CRDs.
    ///
    /// Built-in and extension command IDs take precedence (first-registered wins);
    /// CRDs temporarily shadowed by an extension remain stored so disabling the
    /// extension immediately restores them.
    pub fn register_crd_commands(&mut self, crds: &[CrdSidebarEntry]) {
        let mut seen: HashSet<String> = self
            .builtins
            .iter()
            .chain(self.crds.iter())
            .map(|e| e.descriptor.id.clone())
            .collect();

        for crd in crds {
            let kind = crd.kind.trim();
            let group = crd.group.trim();
            let version = crd.version.trim();
            let plural = crd.plural.trim();
            if kind.is_empty() || group.is_empty() || plural.is_empty() {
                continue;
            }
            let id = format!("cluster.view.{kind}");
            if !seen.insert(id.clone()) {
                continue;
            }
            self.crds.push(RegisteredEntry {
                descriptor: CommandDescriptor {
                    id,
                    title: format!("Cluster: View {kind}"),
                    scope: CommandScope::Cluster,
                    action: CommandAction::NavigateClusterResource(ResourceKind::Custom {
                        group: group.to_string(),
                        version: version.to_string(),
                        plural: plural.to_string(),
                        kind: kind.to_string(),
                        namespaced: crd.namespaced,
                    }),
                    is_builtin: false,
                },
                origin: CommandOrigin::Crd,
            });
        }
    }

    /// Atomically replaces all dynamic CRD commands (e.g., on cluster switch or CRD refresh).
    pub fn replace_crd_commands(&mut self, crds: &[CrdSidebarEntry]) {
        self.crds.clear();
        self.register_crd_commands(crds);
    }

    /// Returns all commands active under `ctx` in canonical registration order
    /// (built-ins -> extensions -> dynamic CRDs).
    pub fn active_commands(&self, ctx: &CommandContext) -> Vec<CommandDescriptor> {
        let mut seen = HashSet::with_capacity(self.len());
        let mut active = Vec::with_capacity(self.len());

        for entry in self.all_entries() {
            if !seen.insert(entry.descriptor.id.as_str()) {
                continue;
            }
            if is_entry_active(entry, ctx) {
                active.push(materialize_entry(entry, ctx));
            }
        }

        active
    }

    /// Performs Unicode-safe, case-insensitive fuzzy search over [`Self::active_commands`].
    ///
    /// - Empty/whitespace-only query returns all active commands in canonical order with `score: 0`.
    /// - Non-empty query ranks: Exact > Prefix > Word-boundary substring > Substring > Compact subsequence,
    ///   breaking ties deterministically by `(score DESC, is_builtin DESC, title_folded ASC, id ASC)`.
    pub fn search(&self, ctx: &CommandContext, query: &str) -> Vec<CommandSearchMatch> {
        let trimmed = query.trim();
        let active = self.active_commands(ctx);
        if trimmed.is_empty() {
            return active
                .into_iter()
                .map(|command| CommandSearchMatch { command, score: 0 })
                .collect();
        }

        let query_chars: Vec<char> = trimmed.chars().flat_map(fold_search_char).collect();
        if query_chars.is_empty() {
            return active
                .into_iter()
                .map(|command| CommandSearchMatch { command, score: 0 })
                .collect();
        }

        let lps = build_kmp_lps(&query_chars);
        let mut scored: Vec<(CommandDescriptor, Vec<char>, i64)> = Vec::new();
        for command in active {
            let title_chars: Vec<char> = command.title.chars().flat_map(fold_search_char).collect();
            if let Some(score) = score_fuzzy_match(&title_chars, &query_chars, &lps) {
                scored.push((command, title_chars, score));
            }
        }

        scored.sort_by(|(cmd_a, folded_a, score_a), (cmd_b, folded_b, score_b)| {
            score_b
                .cmp(score_a)
                .then_with(|| cmd_b.is_builtin.cmp(&cmd_a.is_builtin))
                .then_with(|| folded_a.cmp(folded_b))
                .then_with(|| cmd_a.id.cmp(&cmd_b.id))
        });

        scored
            .into_iter()
            .map(|(command, _, score)| CommandSearchMatch { command, score })
            .collect()
    }

    fn all_entries(&self) -> impl Iterator<Item = &RegisteredEntry> {
        self.builtins
            .iter()
            .chain(self.extensions.iter())
            .chain(self.crds.iter())
    }
}

fn is_entry_active(entry: &RegisteredEntry, ctx: &CommandContext) -> bool {
    match entry.descriptor.scope {
        CommandScope::Global => true,
        CommandScope::Cluster => ctx.is_kubernetes_cluster_active(),
        CommandScope::Entity => ctx.has_active_entity(),
        CommandScope::EntityWithSettings => {
            ctx.has_active_entity() && ctx.active_entity_has_settings
        }
    }
}

fn materialize_entry(entry: &RegisteredEntry, ctx: &CommandContext) -> CommandDescriptor {
    let mut desc = entry.descriptor.clone();
    if entry.origin == CommandOrigin::Builtin && desc.id == "entity.viewSettings" {
        let kind_str = ctx
            .active_entity_kind
            .map_or("Entity", CatalogEntityKind::as_str);
        let name = ctx.active_entity_name.as_deref().unwrap_or("");
        let entity_id = ctx.active_entity_uid.clone().unwrap_or_default();
        desc.title = format!("{kind_str}/{name}: View Settings");
        desc.action = CommandAction::NavigateEntitySettings { entity_id };
    }
    desc
}

fn fold_search_char(ch: char) -> impl Iterator<Item = char> {
    ch.to_lowercase()
        .map(|c| if c == '\u{03c2}' { '\u{03c3}' } else { c })
}

fn build_kmp_lps(pattern: &[char]) -> Vec<usize> {
    let mut lps = vec![0usize; pattern.len()];
    let mut len = 0usize;
    let mut i = 1usize;

    while i < pattern.len() {
        if pattern[i] == pattern[len] {
            len += 1;
            lps[i] = len;
            i += 1;
        } else if len > 0 {
            len = lps[len - 1];
        } else {
            lps[i] = 0;
            i += 1;
        }
    }

    lps
}

fn score_fuzzy_match(title_chars: &[char], query_chars: &[char], lps: &[usize]) -> Option<i64> {
    let t_len = title_chars.len();
    let q_len = query_chars.len();
    if q_len == 0 || q_len > t_len {
        return None;
    }

    // Tier 1 (Exact): 1_000_000.
    if title_chars == query_chars {
        return Some(1_000_000);
    }

    // Tier 2 (Prefix): 800_000..=900_000.
    if title_chars.starts_with(query_chars) {
        let excess = i64::try_from(t_len - q_len).unwrap_or(100_000).min(100_000);
        return Some(900_000 - excess);
    }

    // Tier 3 & 4: Linear O(T + Q) KMP contiguous substring match (word-boundary preferred).
    let mut best_boundary_pos: Option<usize> = None;
    let mut first_substring_pos: Option<usize> = None;
    let mut t_idx = 0usize;
    let mut q_idx = 0usize;

    while t_idx < t_len {
        if title_chars[t_idx] == query_chars[q_idx] {
            t_idx += 1;
            q_idx += 1;
            if q_idx == q_len {
                let start = t_idx - q_len;
                if first_substring_pos.is_none() {
                    first_substring_pos = Some(start);
                }
                let at_boundary = start == 0 || !title_chars[start - 1].is_alphanumeric();
                if at_boundary {
                    best_boundary_pos = Some(start);
                    break;
                }
                q_idx = lps[q_idx - 1];
            }
        } else if q_idx > 0 {
            q_idx = lps[q_idx - 1];
        } else {
            t_idx += 1;
        }
    }

    // Tier 3 (Word-boundary substring): 600_000..=750_000.
    if let Some(pos) = best_boundary_pos {
        let pos_penalty = i64::try_from(pos).unwrap_or(10_000).min(10_000) * 10;
        let excess_penalty = i64::try_from(t_len - q_len).unwrap_or(50_000).min(50_000);
        return Some(750_000 - pos_penalty - excess_penalty);
    }
    // Tier 4 (Contiguous substring): 350_000..=550_000.
    if let Some(pos) = first_substring_pos {
        let pos_penalty = i64::try_from(pos).unwrap_or(10_000).min(10_000) * 10;
        let excess_penalty = i64::try_from(t_len - q_len).unwrap_or(100_000).min(100_000);
        return Some(550_000 - pos_penalty - excess_penalty);
    }

    // Tier 5 (Non-contiguous subsequence): linear O(T), strictly clamped to 1..=300_000 (< Tier 4 min).
    let mut q_idx = 0;
    let mut first_pos: Option<usize> = None;
    let mut prev_pos: Option<usize> = None;
    let mut consecutive_bonus: i64 = 0;
    let mut boundary_bonus: i64 = 0;

    for (t_idx, &ch) in title_chars.iter().enumerate() {
        if ch == query_chars[q_idx] {
            if first_pos.is_none() {
                first_pos = Some(t_idx);
            }
            if prev_pos.is_some_and(|p| p + 1 == t_idx) {
                consecutive_bonus += 1;
            }
            if t_idx == 0 || !title_chars[t_idx - 1].is_alphanumeric() {
                boundary_bonus += 1;
            }
            prev_pos = Some(t_idx);
            q_idx += 1;
            if q_idx == q_len {
                break;
            }
        }
    }

    if q_idx != q_len {
        return None;
    }

    let start = first_pos.unwrap_or(0);
    let end = prev_pos.unwrap_or(start);
    let span = i64::try_from(end.saturating_sub(start)).unwrap_or(10_000);
    let start_penalty = i64::try_from(start).unwrap_or(10_000);
    let raw_score = 100_000
        + consecutive_bonus.min(5_000) * 25
        + boundary_bonus.min(5_000) * 15
        - span.min(10_000) * 5
        - start_penalty.min(10_000);

    Some(raw_score.clamp(1, 300_000))
}

fn builtin(
    id: &str,
    title: &str,
    scope: CommandScope,
    action: CommandAction,
) -> RegisteredEntry {
    RegisteredEntry {
        descriptor: CommandDescriptor {
            id: id.to_string(),
            title: title.to_string(),
            scope,
            action,
            is_builtin: true,
        },
        origin: CommandOrigin::Builtin,
    }
}

/// Exact 29 built-in commands verbatim from upstream `internal-commands.injectable.tsx`.
fn build_builtin_commands() -> Vec<RegisteredEntry> {
    vec![
        // 1
        builtin(
            "app.showPreferences",
            "Preferences: Open",
            CommandScope::Global,
            CommandAction::OpenPreferences,
        ),
        // 2
        builtin(
            "cluster.viewHelmCharts",
            "Cluster: View Helm Charts",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::HelmCharts),
        ),
        // 3
        builtin(
            "cluster.viewHelmReleases",
            "Cluster: View Helm Releases",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::HelmReleases),
        ),
        // 4
        builtin(
            "cluster.viewConfigMaps",
            "Cluster: View ConfigMaps",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::ConfigMaps),
        ),
        // 5
        builtin(
            "cluster.viewSecrets",
            "Cluster: View Secrets",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::Secrets),
        ),
        // 6
        builtin(
            "cluster.viewResourceQuotas",
            "Cluster: View ResourceQuotas",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::ResourceQuotas),
        ),
        // 7
        builtin(
            "cluster.viewLimitRanges",
            "Cluster: View LimitRanges",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::LimitRanges),
        ),
        // 8
        builtin(
            "cluster.viewHorizontalPodAutoscalers",
            "Cluster: View HorizontalPodAutoscalers (HPA)",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::HorizontalPodAutoscalers),
        ),
        // 9 (exact singular upstream ID `cluster.viewPodDisruptionBudget`)
        builtin(
            "cluster.viewPodDisruptionBudget",
            "Cluster: View PodDisruptionBudgets",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::PodDisruptionBudgets),
        ),
        // 10
        builtin(
            "cluster.viewPriorityClasses",
            "Cluster: View PriorityClasses",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::PriorityClasses),
        ),
        // 11
        builtin(
            "cluster.viewServices",
            "Cluster: View Services",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::Services),
        ),
        // 12
        builtin(
            "cluster.viewEndpoints",
            "Cluster: View Endpoints",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::Endpoints),
        ),
        // 13
        builtin(
            "cluster.viewIngresses",
            "Cluster: View Ingresses",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::Ingresses),
        ),
        // 14 (UPSTREAM BUG FIX: actually navigates to `/network-policies`!)
        builtin(
            "cluster.viewNetworkPolicies",
            "Cluster: View NetworkPolicies",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::NetworkPolicies),
        ),
        // 15
        builtin(
            "cluster.viewNodes",
            "Cluster: View Nodes",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::Nodes),
        ),
        // 16
        builtin(
            "cluster.viewPods",
            "Cluster: View Pods",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::Pods),
        ),
        // 17
        builtin(
            "cluster.viewDeployments",
            "Cluster: View Deployments",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::Deployments),
        ),
        // 18
        builtin(
            "cluster.viewDaemonSets",
            "Cluster: View DaemonSets",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::DaemonSets),
        ),
        // 19
        builtin(
            "cluster.viewStatefulSets",
            "Cluster: View StatefulSets",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::StatefulSets),
        ),
        // 20
        builtin(
            "cluster.viewJobs",
            "Cluster: View Jobs",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::Jobs),
        ),
        // 21
        builtin(
            "cluster.viewCronJobs",
            "Cluster: View CronJobs",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::CronJobs),
        ),
        // 22
        builtin(
            "cluster.viewCustomResourceDefinitions",
            "Cluster: View Custom Resource Definitions",
            CommandScope::Cluster,
            CommandAction::NavigateClusterResource(ResourceKind::CustomResourceDefinitions),
        ),
        // 23 (dynamic title & entity_id materialized in `materialize_entry`)
        builtin(
            "entity.viewSettings",
            "Entity: View Settings",
            CommandScope::EntityWithSettings,
            CommandAction::NavigateEntitySettings {
                entity_id: String::new(),
            },
        ),
        // 24 (exact lowercase `t` from upstream!)
        builtin(
            "cluster.openTerminal",
            "Cluster: Open terminal",
            CommandScope::Cluster,
            CommandAction::OpenClusterTerminal,
        ),
        // 25
        builtin(
            "hotbar.switchHotbar",
            "Hotbar: Switch ...",
            CommandScope::Global,
            CommandAction::OpenSubCommand(SubCommandKind::HotbarSwitch),
        ),
        // 26
        builtin(
            "hotbar.addHotbar",
            "Hotbar: Add Hotbar ...",
            CommandScope::Global,
            CommandAction::OpenSubCommand(SubCommandKind::HotbarAdd),
        ),
        // 27
        builtin(
            "hotbar.removeHotbar",
            "Hotbar: Remove Hotbar ...",
            CommandScope::Global,
            CommandAction::OpenSubCommand(SubCommandKind::HotbarRemove),
        ),
        // 28
        builtin(
            "hotbar.renameHotbar",
            "Hotbar: Rename Hotbar ...",
            CommandScope::Global,
            CommandAction::OpenSubCommand(SubCommandKind::HotbarRename),
        ),
        // 29
        builtin(
            "catalog.searchEntities",
            "Catalog: Activate Entity ...",
            CommandScope::Global,
            CommandAction::OpenSubCommand(SubCommandKind::ActivateEntity),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{ClusterId, ClusterModel, WebLinkModel};

    fn sample_cluster_entity(name: &str) -> CatalogEntity {
        let mut model = ClusterModel::new("/tmp/kubeconfig", "prod-ctx");
        model.id = ClusterId::new("cluster-1");
        model.preferences.cluster_name = Some(name.to_string());
        CatalogEntity::from_cluster(&model, None)
    }

    #[test]
    fn all_29_builtins_registered_with_exact_ids_titles_and_network_policies_fix() {
        let registry = CommandRegistry::new();
        assert_eq!(registry.builtin_count(), BUILTIN_COMMAND_COUNT);
        assert_eq!(registry.len(), 29);

        let cluster = sample_cluster_entity("prod/eu-west");
        let hotbars = HotbarStore::new();
        let ctx = CommandContext::from_hotbars(Some(&cluster), &hotbars);

        let active = registry.active_commands(&ctx);
        assert_eq!(active.len(), 29);

        // Verify unique non-empty IDs.
        let ids: HashSet<&str> = active.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids.len(), 29);
        assert!(ids.iter().all(|id| !id.is_empty()));

        // Verify upstream verbatim quirks:
        assert_eq!(
            registry
                .get("cluster.viewPodDisruptionBudget", &ctx)
                .unwrap()
                .title,
            "Cluster: View PodDisruptionBudgets"
        );
        assert_eq!(
            registry
                .get("cluster.viewHorizontalPodAutoscalers", &ctx)
                .unwrap()
                .title,
            "Cluster: View HorizontalPodAutoscalers (HPA)"
        );
        assert_eq!(
            registry.get("cluster.openTerminal", &ctx).unwrap().title,
            "Cluster: Open terminal"
        );

        // Verify dynamic entity.viewSettings title & entity_id (even with '/' in cluster name).
        let settings_cmd = registry.get("entity.viewSettings", &ctx).unwrap();
        assert_eq!(
            settings_cmd.title,
            "KubernetesCluster/prod/eu-west: View Settings"
        );
        assert_eq!(
            settings_cmd.action,
            CommandAction::NavigateEntitySettings {
                entity_id: "cluster-1".to_string()
            }
        );

        // Verify UPSTREAM BUG FIX #2: cluster.viewNetworkPolicies navigates to /network-policies!
        let netpol = registry.get("cluster.viewNetworkPolicies", &ctx).unwrap();
        assert_eq!(netpol.title, "Cluster: View NetworkPolicies");
        match netpol.action {
            CommandAction::NavigateClusterResource(kind) => {
                assert_eq!(kind, ResourceKind::NetworkPolicies);
                assert_eq!(kind.route_path(), "/network-policies");
            }
            other => panic!("expected NavigateClusterResource, got {other:?}"),
        }
    }

    #[test]
    fn hotbar_switch_actions_fixes_upstream_inverted_remove_visibility_bug() {
        let mut store = HotbarStore::new();
        assert_eq!(store.hotbars.len(), 1);
        assert!(!store.can_remove_hotbar());

        // With 1 hotbar: MUST omit "Remove hotbar ...".
        let single_opts = hotbar_switch_actions(&store);
        let single_labels: Vec<&str> = single_opts.iter().map(|o| o.label.as_str()).collect();
        assert_eq!(
            single_labels,
            vec!["1: Default", "Add hotbar ...", "Rename hotbar ..."]
        );

        // With 0 hotbars (unnormalized edge case): MUST omit "Remove hotbar ...".
        let empty_store = HotbarStore {
            hotbars: Vec::new(),
            active_hotbar_id: String::new(),
        };
        let empty_opts = hotbar_switch_actions(&empty_store);
        assert!(
            !empty_opts.iter().any(|o| o.label == "Remove hotbar ..."),
            "0 hotbars must never show Remove hotbar"
        );

        // With 2 hotbars: MUST include "Remove hotbar ..."!
        store.add_hotbar("Work", false).expect("add hotbar");
        assert!(store.can_remove_hotbar());
        let multi_opts = hotbar_switch_actions(&store);
        let multi_labels: Vec<&str> = multi_opts.iter().map(|o| o.label.as_str()).collect();
        assert_eq!(
            multi_labels,
            vec![
                "1: Default",
                "2: Work",
                "Add hotbar ...",
                "Remove hotbar ...",
                "Rename hotbar ...",
            ]
        );
        assert_eq!(
            multi_opts[3].action,
            CommandAction::OpenSubCommand(SubCommandKind::HotbarRemove)
        );
    }

    #[test]
    fn context_filtering_extension_protection_and_crd_commands() {
        let mut registry = CommandRegistry::new();

        // Register extensions: blank ignored, built-in shadowing rejected, duplicates deduped.
        registry.register_extension_commands(&[
            ExtensionCommandHook {
                id: "   ".to_string(),
                title: "Blank ID".to_string(),
                scope: ExtensionCommandScope::Global,
                action: "/x".to_string(),
            },
            ExtensionCommandHook {
                id: "app.showPreferences".to_string(),
                title: "Hijack Preferences".to_string(),
                scope: ExtensionCommandScope::Global,
                action: "/evil".to_string(),
            },
            ExtensionCommandHook {
                id: "ext.global".to_string(),
                title: "Extension: Global Tool".to_string(),
                scope: ExtensionCommandScope::Global,
                action: "/ext/global".to_string(),
            },
            ExtensionCommandHook {
                id: "ext.global".to_string(),
                title: "Extension: Duplicate Ignored".to_string(),
                scope: ExtensionCommandScope::Global,
                action: "/ext/dup".to_string(),
            },
            ExtensionCommandHook {
                id: "ext.entity".to_string(),
                title: "Extension: Entity Inspect".to_string(),
                scope: ExtensionCommandScope::Entity,
                action: "/ext/entity".to_string(),
            },
            ExtensionCommandHook {
                id: "ext.cluster".to_string(),
                title: "Extension: Cluster Audit".to_string(),
                scope: ExtensionCommandScope::Cluster,
                action: "/ext/cluster".to_string(),
            },
        ]);

        // Global context (no entity): 6 built-in globals + 1 global ext = 7.
        let global_ctx = CommandContext::global(1);
        let global_cmds = registry.active_commands(&global_ctx);
        assert_eq!(global_cmds.len(), 7);
        assert_eq!(
            registry.get("app.showPreferences", &global_ctx).unwrap().title,
            "Preferences: Open"
        );
        assert_eq!(
            registry.get("ext.global", &global_ctx).unwrap().title,
            "Extension: Global Tool"
        );

        // WebLink context (no settings): 6 built-in globals + ext.global + ext.entity = 8.
        let weblink = CatalogEntity::from_weblink(
            &WebLinkModel::new("Docs", "https://kubernetes.io"),
            "local",
        );
        let weblink_ctx = CommandContext::from_entity(Some(&weblink), 1);
        assert!(!weblink_ctx.active_entity_has_settings);
        let weblink_cmds = registry.active_commands(&weblink_ctx);
        assert_eq!(weblink_cmds.len(), 8);
        assert!(!weblink_cmds.iter().any(|c| c.id == "entity.viewSettings"));

        // Enabling settings on an entity activates entity.viewSettings!
        let weblink_with_settings = weblink_ctx.with_entity_settings(true);
        assert_eq!(registry.active_commands(&weblink_with_settings).len(), 9);

        // Register dynamic CRD command + cluster context.
        registry.register_crd_commands(&[CrdSidebarEntry {
            group: "cert-manager.io".to_string(),
            version: "v1".to_string(),
            plural: "certificates".to_string(),
            kind: "Certificate".to_string(),
            namespaced: true,
        }]);
        assert_eq!(registry.builtin_count(), 29);

        let cluster = sample_cluster_entity("dev");
        let cluster_ctx = CommandContext::from_entity(Some(&cluster), 1);
        let cluster_cmds = registry.active_commands(&cluster_ctx);
        assert_eq!(cluster_cmds.len(), 29 + 3 + 1);
        assert_eq!(
            registry
                .get("cluster.view.Certificate", &cluster_ctx)
                .unwrap()
                .title,
            "Cluster: View Certificate"
        );

        // Replacing extensions & CRDs with empty slices restores exact 29 built-ins.
        registry.replace_extension_commands(&[]);
        registry.replace_crd_commands(&[]);
        assert_eq!(registry.len(), 29);
        assert_eq!(registry.active_commands(&cluster_ctx).len(), 29);
    }

    #[test]
    fn unicode_fuzzy_search_ranking_determinism_and_long_query_safety() {
        let mut registry = CommandRegistry::new();
        registry.register_extension_commands(&[
            ExtensionCommandHook {
                id: "ext.unicode.tr".to_string(),
                title: "İstanbul Cluster Diagnostics".to_string(),
                scope: ExtensionCommandScope::Global,
                action: "/tr".to_string(),
            },
            ExtensionCommandHook {
                id: "ext.unicode.de".to_string(),
                title: "München Straße Überview".to_string(),
                scope: ExtensionCommandScope::Global,
                action: "/de".to_string(),
            },
            ExtensionCommandHook {
                id: "ext.unicode.cjk".to_string(),
                title: "🚀 東京クラスタ管理".to_string(),
                scope: ExtensionCommandScope::Global,
                action: "/jp".to_string(),
            },
        ]);

        let cluster = sample_cluster_entity("prod");
        let ctx = CommandContext::from_entity(Some(&cluster), 2);

        // Empty / whitespace query returns all active commands in canonical order.
        let all = registry.search(&ctx, "   ");
        assert_eq!(all.len(), 32);
        assert_eq!(all[0].command.id, "app.showPreferences");

        // Exact match outranks prefix/substring/subsequence.
        let exact = registry.search(&ctx, "Cluster: View Pods");
        assert_eq!(exact[0].command.id, "cluster.viewPods");
        assert_eq!(exact[0].score, 1_000_000);

        // Subsequence match ("cvnp" -> "Cluster: View NetworkPolicies").
        let subseq = registry.search(&ctx, "cvnp");
        assert!(
            subseq
                .iter()
                .any(|m| m.command.id == "cluster.viewNetworkPolicies")
        );

        // Turkish 'İ', German 'Ü'/'ß', CJK & emoji search without panic.
        // 'İ' folds to "i\u{307}", so "istanbul" matches as a clean subsequence and "İSTANBUL" matches directly.
        let tr = registry.search(&ctx, "istanbul");
        assert_eq!(tr.len(), 1);
        assert_eq!(tr[0].command.id, "ext.unicode.tr");
        let tr_exact = registry.search(&ctx, "İSTANBUL");
        assert_eq!(tr_exact.len(), 1);
        assert_eq!(tr_exact[0].command.id, "ext.unicode.tr");

        let de = registry.search(&ctx, "münchen");
        assert_eq!(de.len(), 1);
        assert_eq!(de[0].command.id, "ext.unicode.de");

        let de_upper = registry.search(&ctx, "ÜBERVIEW");
        assert_eq!(de_upper.len(), 1);
        assert_eq!(de_upper[0].command.id, "ext.unicode.de");

        let jp = registry.search(&ctx, "東京");
        assert_eq!(jp.len(), 1);
        assert_eq!(jp[0].command.id, "ext.unicode.cjk");

        // Deterministic tie-breaking: built-in commands outrank identical-title extension commands.
        registry.register_extension_commands(&[ExtensionCommandHook {
            id: "ext.dup.title".to_string(),
            title: "Preferences: Open".to_string(),
            scope: ExtensionCommandScope::Global,
            action: "/ext/prefs".to_string(),
        }]);
        let tied = registry.search(&ctx, "Preferences: Open");
        assert_eq!(tied.len(), 2);
        assert_eq!(tied[0].command.id, "app.showPreferences");
        assert!(tied[0].command.is_builtin);
        assert_eq!(tied[1].command.id, "ext.dup.title");
        assert!(!tied[1].command.is_builtin);

        // 20,000-character query returns empty in O(Q) with zero backtracking.
        let huge_query = "a".repeat(20_000);
        assert!(registry.search(&ctx, &huge_query).is_empty());
    }

    #[test]
    fn shadowed_crd_commands_are_preserved_and_restored_when_extension_disabled() {
        let cluster = sample_cluster_entity("prod");
        let ctx = CommandContext::from_entity(Some(&cluster), 1);
        let cert_crd = CrdSidebarEntry {
            group: "cert-manager.io".to_string(),
            version: "v1".to_string(),
            plural: "certificates".to_string(),
            kind: "Certificate".to_string(),
            namespaced: true,
        };
        let ext_override = ExtensionCommandHook {
            id: "cluster.view.Certificate".to_string(),
            title: "Extension Certificate Override".to_string(),
            scope: ExtensionCommandScope::Cluster,
            action: "/ext/cert".to_string(),
        };

        // Order 1: register CRD first -> shadow with extension -> disable extension -> CRD restored.
        let mut reg = CommandRegistry::new();
        reg.register_crd_commands(std::slice::from_ref(&cert_crd));
        assert_eq!(reg.len(), 30);
        assert_eq!(
            reg.get("cluster.view.Certificate", &ctx).unwrap().title,
            "Cluster: View Certificate"
        );

        reg.replace_extension_commands(std::slice::from_ref(&ext_override));
        assert_eq!(reg.len(), 30);
        assert_eq!(reg.active_commands(&ctx).len(), 30);
        assert_eq!(
            reg.get("cluster.view.Certificate", &ctx).unwrap().title,
            "Extension Certificate Override"
        );

        reg.replace_extension_commands(&[]);
        assert_eq!(reg.len(), 30);
        assert_eq!(reg.active_commands(&ctx).len(), 30);
        let restored = reg
            .get("cluster.view.Certificate", &ctx)
            .expect("CRD command must be restored after extension disable");
        assert_eq!(restored.title, "Cluster: View Certificate");
        assert!(matches!(
            restored.action,
            CommandAction::NavigateClusterResource(ResourceKind::Custom { .. })
        ));

        // Order 2: register extension first -> register CRD -> disable extension -> CRD unmasked.
        let mut reg2 = CommandRegistry::new();
        reg2.replace_extension_commands(&[ext_override]);
        reg2.register_crd_commands(&[cert_crd]);
        assert_eq!(reg2.len(), 30);
        assert_eq!(
            reg2.get("cluster.view.Certificate", &ctx).unwrap().title,
            "Extension Certificate Override"
        );
        reg2.replace_extension_commands(&[]);
        assert_eq!(reg2.len(), 30);
        assert_eq!(
            reg2.get("cluster.view.Certificate", &ctx).unwrap().title,
            "Cluster: View Certificate"
        );
    }

    #[test]
    fn fuzzy_score_tiers_are_strictly_disjoint_and_kmp_handles_long_titles_linearly() {
        let mut reg = CommandRegistry::new();
        let query = format!("{}z", "-a".repeat(2_500));
        let tier4_title = format!("{}{query}{}", "p".repeat(10_000), "q".repeat(100_000));
        let tier5_title = format!("{}Xz", "-a".repeat(2_500));

        reg.register_extension_commands(&[
            ExtensionCommandHook {
                id: "ext.tier4".to_string(),
                title: tier4_title,
                scope: ExtensionCommandScope::Global,
                action: "/t4".to_string(),
            },
            ExtensionCommandHook {
                id: "ext.tier5".to_string(),
                title: tier5_title,
                scope: ExtensionCommandScope::Global,
                action: "/t5".to_string(),
            },
            // Adversarial KMP worst-case title ("a" * 40_000) must finish quickly in O(T + Q).
            ExtensionCommandHook {
                id: "ext.kmp.stress".to_string(),
                title: "a".repeat(40_000),
                scope: ExtensionCommandScope::Global,
                action: "/kmp".to_string(),
            },
        ]);

        let ctx = CommandContext::global(1);
        let hits = reg.search(&ctx, &query);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].command.id, "ext.tier4");
        assert_eq!(hits[1].command.id, "ext.tier5");
        assert!(
            (350_000..=550_000).contains(&hits[0].score),
            "Tier 4 score out of band: {}",
            hits[0].score
        );
        assert!(
            (1..=300_000).contains(&hits[1].score),
            "Tier 5 score out of band: {}",
            hits[1].score
        );
        assert!(hits[0].score > hits[1].score);

        // Adversarial KMP miss on 40k-char title completes cleanly in linear time.
        let kmp_miss_query = format!("{}b", "a".repeat(20_000));
        assert!(reg.search(&ctx, &kmp_miss_query).is_empty());

        // Verify all 5 tiers stay strictly ordered: Exact > Prefix > WordBoundary > Substring > Subsequence.
        let mut tier_reg = CommandRegistry::new();
        tier_reg.register_extension_commands(&[
            ExtensionCommandHook {
                id: "t1.exact".into(),
                title: "pod".into(),
                scope: ExtensionCommandScope::Global,
                action: "/1".into(),
            },
            ExtensionCommandHook {
                id: "t2.prefix".into(),
                title: "pods list".into(),
                scope: ExtensionCommandScope::Global,
                action: "/2".into(),
            },
            ExtensionCommandHook {
                id: "t3.word".into(),
                title: "view pod details".into(),
                scope: ExtensionCommandScope::Global,
                action: "/3".into(),
            },
            ExtensionCommandHook {
                id: "t4.sub".into(),
                title: "xxpodxx".into(),
                scope: ExtensionCommandScope::Global,
                action: "/4".into(),
            },
            ExtensionCommandHook {
                id: "t5.subseq".into(),
                title: "p_o_d".into(),
                scope: ExtensionCommandScope::Global,
                action: "/5".into(),
            },
        ]);
        let ranked = tier_reg.search(&ctx, "pod");
        let ranked_ids: Vec<&str> = ranked.iter().map(|m| m.command.id.as_str()).collect();
        assert_eq!(
            ranked_ids,
            vec!["t1.exact", "t2.prefix", "t3.word", "t4.sub", "t5.subseq"]
        );
        assert_eq!(ranked[0].score, 1_000_000);
        assert!((800_000..=900_000).contains(&ranked[1].score));
        assert!((600_000..=750_000).contains(&ranked[2].score));
        assert!((350_000..=550_000).contains(&ranked[3].score));
        assert!((1..=300_000).contains(&ranked[4].score));
    }

    #[test]
    fn blank_entity_uid_is_inactive_and_duplicate_hotbar_ids_keep_distinct_indices() {
        let blank_uid_ctx = CommandContext {
            active_entity_uid: Some("   ".to_string()),
            active_entity_kind: Some(CatalogEntityKind::WebLink),
            active_entity_name: Some("Docs".to_string()),
            active_entity_has_settings: true,
            hotbar_count: 1,
        };
        assert!(!blank_uid_ctx.has_active_entity());
        let reg = CommandRegistry::new();
        assert!(
            !reg.active_commands(&blank_uid_ctx)
                .iter()
                .any(|c| c.id == "entity.viewSettings")
        );

        let mut dup_store = HotbarStore::new();
        let mut second = dup_store.hotbars[0].clone();
        second.name = "Beta".to_string();
        dup_store.hotbars.push(second);
        let opts = hotbar_switch_actions(&dup_store);
        assert_eq!(opts[0].label, "1: Default");
        assert_eq!(opts[1].label, "2: Beta");
    }

    #[test]
    fn blank_or_missing_uid_with_kubernetes_cluster_kind_hides_all_cluster_entity_and_crd_commands()
    {
        let mut reg = CommandRegistry::new();
        reg.register_extension_commands(&[
            ExtensionCommandHook {
                id: "ext.cluster.audit".to_string(),
                title: "Extension: Cluster Audit".to_string(),
                scope: ExtensionCommandScope::Cluster,
                action: "/ext/audit".to_string(),
            },
            ExtensionCommandHook {
                id: "ext.entity.inspect".to_string(),
                title: "Extension: Entity Inspect".to_string(),
                scope: ExtensionCommandScope::Entity,
                action: "/ext/inspect".to_string(),
            },
        ]);
        reg.register_crd_commands(&[CrdSidebarEntry {
            group: "cert-manager.io".to_string(),
            version: "v1".to_string(),
            plural: "certificates".to_string(),
            kind: "Certificate".to_string(),
            namespaced: true,
        }]);

        let baseline_reg = CommandRegistry::new();

        // 1. Realistic model path: ClusterModel with whitespace-only ClusterId -> CatalogEntity -> CommandContext::from_entity.
        let mut blank_model = ClusterModel::new("/tmp/kc", "ctx");
        blank_model.id = ClusterId::new("   ");
        let blank_entity = CatalogEntity::from_cluster(&blank_model, None);
        let model_ctx = CommandContext::from_entity(Some(&blank_entity), 1);

        assert!(!model_ctx.has_active_entity());
        assert!(!model_ctx.is_kubernetes_cluster_active());
        let baseline_active = baseline_reg.active_commands(&model_ctx);
        assert_eq!(baseline_active.len(), 6);
        assert!(
            baseline_active
                .iter()
                .all(|c| c.scope == CommandScope::Global)
        );
        let model_active = reg.active_commands(&model_ctx);
        assert_eq!(model_active.len(), 6);
        assert!(
            model_active
                .iter()
                .all(|c| c.scope == CommandScope::Global)
        );
        assert!(!model_active.iter().any(|c| c.id == "cluster.viewPods"));
        assert!(!model_active.iter().any(|c| c.id == "cluster.openTerminal"));
        assert!(!model_active.iter().any(|c| c.id == "entity.viewSettings"));
        assert!(!model_active.iter().any(|c| c.id == "ext.cluster.audit"));
        assert!(!model_active.iter().any(|c| c.id == "ext.entity.inspect"));
        assert!(
            !model_active
                .iter()
                .any(|c| c.id == "cluster.view.Certificate")
        );

        // 2. Direct CommandContext construction with None, Some(""), Some("   "), and Unicode whitespace
        //    paired with KubernetesCluster kind and active_entity_has_settings: true.
        for bad_uid in [None, Some(""), Some("   "), Some("\t\u{3000}")] {
            let direct_ctx = CommandContext {
                active_entity_uid: bad_uid.map(str::to_string),
                active_entity_kind: Some(CatalogEntityKind::KubernetesCluster),
                active_entity_name: Some("prod".to_string()),
                active_entity_has_settings: true,
                hotbar_count: 1,
            };
            assert!(
                !direct_ctx.has_active_entity(),
                "expected has_active_entity() == false for uid={bad_uid:?}"
            );
            assert!(
                !direct_ctx.is_kubernetes_cluster_active(),
                "expected is_kubernetes_cluster_active() == false for uid={bad_uid:?}"
            );

            let base_cmds = baseline_reg.active_commands(&direct_ctx);
            assert_eq!(base_cmds.len(), 6);
            assert!(base_cmds.iter().all(|c| c.scope == CommandScope::Global));

            let full_cmds = reg.active_commands(&direct_ctx);
            assert_eq!(full_cmds.len(), 6);
            assert!(full_cmds.iter().all(|c| c.scope == CommandScope::Global));
            assert!(!full_cmds.iter().any(|c| c.id == "ext.cluster.audit"));
            assert!(!full_cmds.iter().any(|c| c.id == "ext.entity.inspect"));
            assert!(
                !full_cmds
                    .iter()
                    .any(|c| c.id == "cluster.view.Certificate")
            );
        }

        // 3. Control: valid non-blank KubernetesCluster UID activates all 29 built-ins + ext + CRD.
        let valid_cluster = sample_cluster_entity("prod");
        let valid_ctx = CommandContext::from_entity(Some(&valid_cluster), 1);
        assert!(valid_ctx.has_active_entity());
        assert!(valid_ctx.is_kubernetes_cluster_active());
        assert_eq!(baseline_reg.active_commands(&valid_ctx).len(), 29);
        assert_eq!(reg.active_commands(&valid_ctx).len(), 29 + 2 + 1);
    }

    #[test]
    fn greek_final_sigma_folding_matches_word_final_and_medial_forms_consistently() {
        let mut reg = CommandRegistry::new();
        reg.register_extension_commands(&[
            ExtensionCommandHook {
                id: "ext.greek.spaced".to_string(),
                title: "ΧΑΟΣ Tool".to_string(),
                scope: ExtensionCommandScope::Global,
                action: "/greek/spaced".to_string(),
            },
            ExtensionCommandHook {
                id: "ext.greek.joined".to_string(),
                title: "ΧΑΟΣTool".to_string(),
                scope: ExtensionCommandScope::Global,
                action: "/greek/joined".to_string(),
            },
            // Put lexicographically larger ID on final-sigma 'ς' (U+03C2 < U+03C3) so tie-break
            // proves the sort key uses folded sigma rather than raw str::to_lowercase().
            ExtensionCommandHook {
                id: "ext.greek.exact.z".to_string(),
                title: "χαος".to_string(),
                scope: ExtensionCommandScope::Global,
                action: "/greek/exact-z".to_string(),
            },
            ExtensionCommandHook {
                id: "ext.greek.exact.a".to_string(),
                title: "χαοσ".to_string(),
                scope: ExtensionCommandScope::Global,
                action: "/greek/exact-a".to_string(),
            },
        ]);

        let ctx = CommandContext::global(1);

        for query in ["ΧΑΟΣ", "χαος", "χαοσ"] {
            let hits = reg.search(&ctx, query);
            let ids: Vec<&str> = hits.iter().map(|m| m.command.id.as_str()).collect();
            assert_eq!(
                ids,
                vec![
                    "ext.greek.exact.a",
                    "ext.greek.exact.z",
                    "ext.greek.joined",
                    "ext.greek.spaced",
                ],
                "unexpected match ordering for query {query:?}"
            );
            assert_eq!(hits[0].score, 1_000_000);
            assert_eq!(hits[1].score, 1_000_000);
            assert!((800_000..=900_000).contains(&hits[2].score));
            assert!((800_000..=900_000).contains(&hits[3].score));
        }
    }
}
