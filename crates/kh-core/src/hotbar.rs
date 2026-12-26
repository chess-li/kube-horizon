//! Fixed 12-slot multi-hotbar domain model and store (F05).
//!
//! Mirrors upstream OpenLens `v6.5.0` hotbar storage (`lens-hotbar-store.json`),
//! including fixed 12-cell layout, `Default` hotbar initialization with Welcome Page
//! and Catalog, `restack(from, to)` nearest-empty-slot shifting, load normalization,
//! 12-item overfill protection, and last-hotbar deletion guard (fixing upstream EC#1).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::catalog::{CATALOG_ENTITY_UID, CatalogEntity, WELCOME_PAGE_ENTITY_UID};
use crate::persistence::deserialize_null_default;

/// Fixed number of item slots per hotbar (`defaultHotbarCells = 12`).
pub const HOTBAR_SLOTS: usize = 12;

/// Name assigned to the initial default hotbar.
pub const DEFAULT_HOTBAR_NAME: &str = "Default";

/// Domain errors returned by hotbar and multi-hotbar operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HotbarError {
    /// Attempted to pin a 13th item to a full hotbar (verbatim upstream toast message).
    #[error("Cannot have more than 12 items pinned to a hotbar")]
    TooManyItems,
    /// Attempted to delete the only remaining hotbar (verbatim upstream invariant message).
    #[error("Cannot remove the last hotbar")]
    CannotRemoveLastHotbar,
    /// Invalid `from` or `to` indices passed to [`Hotbar::restack`] (verbatim upstream message).
    #[error("Invalid 'from' or 'to' arguments")]
    InvalidRestackArgs {
        /// Source slot index.
        from: usize,
        /// Target slot index.
        to: usize,
    },
    /// Invalid slot index outside `0..HOTBAR_SLOTS`.
    #[error("Invalid hotbar slot index {index} (must be < {HOTBAR_SLOTS})")]
    InvalidSlot {
        /// Out-of-bounds slot index.
        index: usize,
    },
    /// Target hotbar ID was not found in the store.
    #[error("Hotbar '{0}' not found")]
    HotbarNotFound(String),
    /// Hotbar name was empty or whitespace-only.
    #[error("Hotbar name cannot be empty")]
    EmptyName,
}

/// Cached entity metadata persisted inside a [`HotbarItem`].
///
/// Retaining `name`, `source`, and `short_name` allows the UI to render a greyed-out
/// placeholder icon with tooltip if the referenced catalog entity is temporarily absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotbarItemEntity {
    /// Referenced catalog entity UID.
    pub uid: String,
    /// Cached display name.
    pub name: String,
    /// Cached entity source (e.g. `"app"`, `"local"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Optional cached monogram / short name.
    #[serde(
        rename = "shortName",
        alias = "short_name",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub short_name: Option<String>,
}

/// A single pinned item occupying one slot in a [`Hotbar`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotbarItem {
    /// Cached catalog entity reference.
    pub entity: HotbarItemEntity,
    /// Optional route or activation parameters associated with this pin.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub params: BTreeMap<String, String>,
}

impl HotbarItem {
    /// Creates a new [`HotbarItem`] from an entity UID, display name, and optional source.
    pub fn new(
        uid: impl Into<String>,
        name: impl Into<String>,
        source: Option<String>,
    ) -> Self {
        Self {
            entity: HotbarItemEntity {
                uid: uid.into(),
                name: name.into(),
                source,
                short_name: None,
            },
            params: BTreeMap::new(),
        }
    }

    /// Creates a [`HotbarItem`] referencing the given [`CatalogEntity`].
    pub fn from_entity(entity: &CatalogEntity) -> Self {
        Self {
            entity: HotbarItemEntity {
                uid: entity.metadata.uid.clone(),
                name: entity.metadata.name.clone(),
                source: Some(entity.metadata.source.clone()),
                short_name: entity.metadata.short_name.clone(),
            },
            params: BTreeMap::new(),
        }
    }
}

/// Normalizes a hotbar's item vector to exact length [`HOTBAR_SLOTS`] (`12`).
///
/// Mirrors upstream `ensureExactHotbarItemLength`:
/// - Pads short vectors with `None` up to 12 slots.
/// - For overlong vectors, removes trailing `None` slots first, then truncates to 12.
pub fn normalize_items(items: &mut Vec<Option<HotbarItem>>) {
    while items.len() < HOTBAR_SLOTS {
        items.push(None);
    }
    while items.len() > HOTBAR_SLOTS {
        if let Some(last_null) = items.iter().rposition(Option::is_none) {
            items.remove(last_null);
        } else {
            items.truncate(HOTBAR_SLOTS);
        }
    }
}

/// A single named hotbar containing [`HOTBAR_SLOTS`] (`12`) fixed slots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hotbar {
    /// Stable unique hotbar identifier (UUID v4).
    pub id: String,
    /// User-visible hotbar name.
    pub name: String,
    /// Exactly 12 slots (normalized on load and before mutations).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub items: Vec<Option<HotbarItem>>,
}

impl Hotbar {
    /// Creates the default fresh-install hotbar (`"Default"`) pre-populated with
    /// Welcome Page at slot `0` and Catalog at slot `1` (matching post-6.4.1 OpenLens).
    pub fn default_hotbar() -> Self {
        let mut items = vec![None; HOTBAR_SLOTS];
        items[0] = Some(HotbarItem::new(
            WELCOME_PAGE_ENTITY_UID,
            "Welcome Page",
            Some("app".to_string()),
        ));
        items[1] = Some(HotbarItem::new(
            CATALOG_ENTITY_UID,
            "Catalog",
            Some("app".to_string()),
        ));
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: DEFAULT_HOTBAR_NAME.to_string(),
            items,
        }
    }

    /// Creates an empty 12-slot hotbar with a fresh UUID v4 identifier.
    pub fn new_empty(name: impl Into<String>) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: name.into(),
            items: vec![None; HOTBAR_SLOTS],
        }
    }

    /// Normalizes `self.items` to exact length [`HOTBAR_SLOTS`].
    pub fn normalize_items(&mut self) {
        normalize_items(&mut self.items);
    }

    /// Reorders an item from slot `from` to slot `to`, shifting intermediate items
    /// toward the nearest empty slot (verbatim upstream `Hotbar.restack`).
    pub fn restack(&mut self, from: usize, to: usize) -> Result<(), HotbarError> {
        if from >= HOTBAR_SLOTS || to >= HOTBAR_SLOTS {
            return Err(HotbarError::InvalidRestackArgs { from, to });
        }

        self.normalize_items();

        if from == to || self.items[from].is_none() {
            return Ok(());
        }

        let source = self.items[from].take();
        if self.items[to].is_none() {
            self.items[to] = source;
        } else {
            let move_down = from < to;
            let mut closest_empty = to;
            while self.items[closest_empty].is_some() {
                if move_down {
                    closest_empty -= 1;
                } else {
                    closest_empty += 1;
                }
            }
            self.items.remove(closest_empty);
            self.items.insert(to, source);
        }

        Ok(())
    }

    /// Pins `item` into `cell_index` (or the first empty slot when `None`), returning the
    /// assigned slot index.
    ///
    /// - Deduplicates by `item.entity.uid`: if already pinned, returns its existing index
    ///   (or moves it to `cell_index` via [`Self::restack`] if an explicit slot was requested).
    /// - Returns [`HotbarError::TooManyItems`] if all 12 slots are occupied.
    /// - Returns [`HotbarError::InvalidSlot`] if `cell_index >= HOTBAR_SLOTS`.
    pub fn add_item(
        &mut self,
        item: HotbarItem,
        cell_index: Option<usize>,
    ) -> Result<usize, HotbarError> {
        if let Some(idx) = cell_index
            && idx >= HOTBAR_SLOTS
        {
            return Err(HotbarError::InvalidSlot { index: idx });
        }

        self.normalize_items();

        if let Some(existing_idx) = self.find_index_by_uid(&item.entity.uid) {
            if let Some(target_idx) = cell_index
                && target_idx != existing_idx
            {
                self.restack(existing_idx, target_idx)?;
                return Ok(target_idx);
            }
            return Ok(existing_idx);
        }

        if let Some(idx) = cell_index {
            if self.items[idx].is_none() {
                self.items[idx] = Some(item);
                return Ok(idx);
            }

            let closest_empty = self
                .items
                .iter()
                .enumerate()
                .filter_map(|(i, slot)| slot.is_none().then_some(i))
                .min_by_key(|&i| i.abs_diff(idx))
                .ok_or(HotbarError::TooManyItems)?;

            self.items.remove(closest_empty);
            self.items.insert(idx, Some(item));
            return Ok(idx);
        }

        let empty_idx = self
            .items
            .iter()
            .position(Option::is_none)
            .ok_or(HotbarError::TooManyItems)?;
        self.items[empty_idx] = Some(item);
        Ok(empty_idx)
    }

    /// Unpins all occurrences matching `uid` by replacing their slots with `None`
    /// (preserving all other slot indices) and returning the first removed item.
    pub fn remove_item_by_uid(&mut self, uid: &str) -> Option<HotbarItem> {
        let mut first_removed = None;
        for slot in &mut self.items {
            if slot.as_ref().is_some_and(|item| item.entity.uid == uid) {
                let taken = slot.take();
                if first_removed.is_none() {
                    first_removed = taken;
                }
            }
        }
        first_removed
    }

    /// Removes and returns the item at slot `index`, leaving `None` in its place.
    pub fn remove_at(&mut self, index: usize) -> Result<Option<HotbarItem>, HotbarError> {
        if index >= HOTBAR_SLOTS {
            return Err(HotbarError::InvalidSlot { index });
        }
        self.normalize_items();
        Ok(self.items[index].take())
    }

    /// Returns the slot index of an entity by UID, if pinned.
    pub fn find_index_by_uid(&self, uid: &str) -> Option<usize> {
        self.items
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|item| item.entity.uid == uid))
    }

    /// Returns `true` if an entity with `uid` is pinned to this hotbar.
    pub fn has_entity(&self, uid: &str) -> bool {
        self.find_index_by_uid(uid).is_some()
    }

    /// Returns the number of currently pinned (non-empty) items.
    pub fn count(&self) -> usize {
        self.items.iter().filter(|slot| slot.is_some()).count()
    }

    /// Returns `true` if all [`HOTBAR_SLOTS`] slots are occupied.
    pub fn is_full(&self) -> bool {
        self.count() >= HOTBAR_SLOTS
    }
}

/// Multi-hotbar store persisted in `lens-hotbar-store.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotbarStore {
    /// Ordered collection of user hotbars (always normalized to contain at least one).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub hotbars: Vec<Hotbar>,
    /// ID of the currently selected hotbar.
    #[serde(
        rename = "activeHotbarId",
        alias = "active_hotbar_id",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub active_hotbar_id: String,
}

impl Default for HotbarStore {
    fn default() -> Self {
        Self::new()
    }
}

impl HotbarStore {
    /// Creates a new [`HotbarStore`] initialized with the [`Hotbar::default_hotbar`].
    pub fn new() -> Self {
        let default = Hotbar::default_hotbar();
        let active_hotbar_id = default.id.clone();
        Self {
            hotbars: vec![default],
            active_hotbar_id,
        }
    }

    /// Normalizes all hotbars to 12 slots, ensures at least one hotbar exists, and
    /// reconciles `active_hotbar_id` to a valid hotbar ID.
    pub fn normalize(&mut self) {
        for hotbar in &mut self.hotbars {
            hotbar.normalize_items();
        }
        if self.hotbars.is_empty() {
            let default = Hotbar::default_hotbar();
            self.active_hotbar_id = default.id.clone();
            self.hotbars.push(default);
            return;
        }
        if !self.hotbars.iter().any(|h| h.id == self.active_hotbar_id) {
            self.active_hotbar_id = self.hotbars[0].id.clone();
        }
    }

    /// Returns `true` when at least one hotbar can safely be deleted (`hotbars.len() > 1`).
    ///
    /// Fixes upstream OpenLens `HotbarSwitchCommand` EC#1 visibility bug.
    pub fn can_remove_hotbar(&self) -> bool {
        self.hotbars.len() > 1
    }

    /// Returns the 0-based index of the active hotbar (falls back to `0` if unnormalized).
    pub fn active_index(&self) -> usize {
        self.hotbars
            .iter()
            .position(|h| h.id == self.active_hotbar_id)
            .unwrap_or(0)
    }

    /// Returns a reference to the active hotbar, if the store is non-empty.
    pub fn try_active_hotbar(&self) -> Option<&Hotbar> {
        self.hotbars
            .iter()
            .find(|h| h.id == self.active_hotbar_id)
            .or_else(|| self.hotbars.first())
    }

    /// Returns a reference to the active hotbar.
    ///
    /// # Panics
    /// Panics only if `hotbars` was manually emptied without calling [`Self::normalize`].
    pub fn active_hotbar(&self) -> &Hotbar {
        self.try_active_hotbar()
            .expect("HotbarStore must contain at least one hotbar")
    }

    /// Returns a mutable reference to the active hotbar, normalizing if empty.
    pub fn active_hotbar_mut(&mut self) -> &mut Hotbar {
        if self.hotbars.is_empty() {
            self.normalize();
        }
        let idx = self.active_index();
        &mut self.hotbars[idx]
    }

    /// Looks up a hotbar by ID.
    pub fn get_by_id(&self, id: &str) -> Option<&Hotbar> {
        self.hotbars.iter().find(|h| h.id == id)
    }

    /// Looks up a mutable hotbar by ID.
    pub fn get_by_id_mut(&mut self, id: &str) -> Option<&mut Hotbar> {
        self.hotbars.iter_mut().find(|h| h.id == id)
    }

    /// Formats the 1-based upstream display label (`"<index>: <name>"`) for a hotbar ID.
    pub fn display_label(&self, id: &str) -> Option<String> {
        self.hotbars
            .iter()
            .enumerate()
            .find(|(_, h)| h.id == id)
            .map(|(idx, h)| format!("{}: {}", idx + 1, h.name))
    }

    /// Creates and appends a new empty 12-slot hotbar, optionally making it active.
    pub fn add_hotbar(
        &mut self,
        name: impl Into<String>,
        activate: bool,
    ) -> Result<&Hotbar, HotbarError> {
        let trimmed = name.into().trim().to_string();
        if trimmed.is_empty() {
            return Err(HotbarError::EmptyName);
        }
        let was_empty = self.hotbars.is_empty();
        let hotbar = Hotbar::new_empty(trimmed);
        let new_id = hotbar.id.clone();
        self.hotbars.push(hotbar);
        if activate || was_empty {
            self.active_hotbar_id = new_id;
        } else if self.active_hotbar_id.is_empty() {
            self.active_hotbar_id = self.hotbars[0].id.clone();
        }
        Ok(self.hotbars.last().expect("just pushed hotbar"))
    }

    /// Removes the hotbar with `id`, refusing to remove the last remaining hotbar.
    ///
    /// If the removed hotbar was active, `active_hotbar_id` switches to the first
    /// remaining hotbar (matching upstream `remove.injectable.ts`).
    pub fn remove_hotbar(&mut self, id: &str) -> Result<Hotbar, HotbarError> {
        let pos = self
            .hotbars
            .iter()
            .position(|h| h.id == id)
            .ok_or_else(|| HotbarError::HotbarNotFound(id.to_string()))?;

        if self.hotbars.len() <= 1 {
            return Err(HotbarError::CannotRemoveLastHotbar);
        }

        let removed = self.hotbars.remove(pos);
        if self.active_hotbar_id == removed.id {
            self.active_hotbar_id = self.hotbars[0].id.clone();
        }
        Ok(removed)
    }

    /// Renames the hotbar with `id`, rejecting empty or whitespace-only names.
    pub fn rename_hotbar(
        &mut self,
        id: &str,
        new_name: impl Into<String>,
    ) -> Result<(), HotbarError> {
        let trimmed = new_name.into().trim().to_string();
        if trimmed.is_empty() {
            return Err(HotbarError::EmptyName);
        }
        let hotbar = self
            .get_by_id_mut(id)
            .ok_or_else(|| HotbarError::HotbarNotFound(id.to_string()))?;
        hotbar.name = trimmed;
        Ok(())
    }

    /// Switches the active hotbar to `id`.
    pub fn switch_to(&mut self, id: &str) -> Result<&Hotbar, HotbarError> {
        let idx = self
            .hotbars
            .iter()
            .position(|h| h.id == id)
            .ok_or_else(|| HotbarError::HotbarNotFound(id.to_string()))?;
        self.active_hotbar_id = self.hotbars[idx].id.clone();
        Ok(&self.hotbars[idx])
    }

    /// Cycles to the next hotbar, wrapping from the last back to the first.
    pub fn switch_next(&mut self) -> &Hotbar {
        if self.hotbars.is_empty() {
            self.normalize();
        }
        let next_idx = (self.active_index() + 1) % self.hotbars.len();
        self.active_hotbar_id = self.hotbars[next_idx].id.clone();
        &self.hotbars[next_idx]
    }

    /// Cycles to the previous hotbar, wrapping from the first to the last.
    pub fn switch_prev(&mut self) -> &Hotbar {
        if self.hotbars.is_empty() {
            self.normalize();
        }
        let current = self.active_index();
        let prev_idx = if current == 0 {
            self.hotbars.len() - 1
        } else {
            current - 1
        };
        self.active_hotbar_id = self.hotbars[prev_idx].id.clone();
        &self.hotbars[prev_idx]
    }

    /// Pins `item` onto the active hotbar.
    pub fn add_item(
        &mut self,
        item: HotbarItem,
        cell_index: Option<usize>,
    ) -> Result<usize, HotbarError> {
        self.active_hotbar_mut().add_item(item, cell_index)
    }

    /// Removes the item with `uid` from the active hotbar.
    pub fn remove_item(&mut self, uid: &str) -> Option<HotbarItem> {
        self.active_hotbar_mut().remove_item_by_uid(uid)
    }

    /// Removes the item at slot `index` from the active hotbar.
    pub fn remove_at(&mut self, index: usize) -> Result<Option<HotbarItem>, HotbarError> {
        self.active_hotbar_mut().remove_at(index)
    }

    /// Restacks items on the active hotbar.
    pub fn restack(&mut self, from: usize, to: usize) -> Result<(), HotbarError> {
        self.active_hotbar_mut().restack(from, to)
    }

    /// Returns `true` if `uid` is pinned on the active hotbar.
    pub fn has_entity(&self, uid: &str) -> bool {
        self.try_active_hotbar()
            .is_some_and(|hotbar| hotbar.has_entity(uid))
    }

    /// Removes every occurrence of `uid` across ALL hotbars (e.g. on cluster deletion),
    /// returning the number of removed pins.
    pub fn remove_entity_from_all(&mut self, uid: &str) -> usize {
        let mut removed = 0;
        for hotbar in &mut self.hotbars {
            for slot in &mut hotbar.items {
                if slot.as_ref().is_some_and(|item| item.entity.uid == uid) {
                    *slot = None;
                    removed += 1;
                }
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: &str) -> HotbarItem {
        HotbarItem::new(id, format!("Name {id}"), Some("local".to_string()))
    }

    fn slot_uids(hotbar: &Hotbar) -> Vec<Option<&str>> {
        hotbar
            .items
            .iter()
            .map(|slot| slot.as_ref().map(|item| item.entity.uid.as_str()))
            .collect()
    }

    #[test]
    fn default_hotbar_initializes_with_welcome_and_catalog_in_12_slots() {
        let store = HotbarStore::default();
        assert_eq!(store.hotbars.len(), 1);
        assert!(!store.can_remove_hotbar());

        let active = store.active_hotbar();
        assert_eq!(active.name, DEFAULT_HOTBAR_NAME);
        assert_eq!(active.items.len(), HOTBAR_SLOTS);
        assert_eq!(active.count(), 2);
        assert_eq!(
            active.items[0].as_ref().map(|i| i.entity.uid.as_str()),
            Some(WELCOME_PAGE_ENTITY_UID)
        );
        assert_eq!(
            active.items[1].as_ref().map(|i| i.entity.uid.as_str()),
            Some(CATALOG_ENTITY_UID)
        );
        assert!(active.items[2..].iter().all(Option::is_none));
    }

    #[test]
    fn restack_handles_down_up_sparse_full_noop_and_bounds() {
        // Sparse move down: [A, None, B, C, D, ...] restack(0, 4) -> [None, B, C, D, A, ...]
        let mut hb = Hotbar::new_empty("Test");
        hb.items[0] = Some(item("A"));
        hb.items[2] = Some(item("B"));
        hb.items[3] = Some(item("C"));
        hb.items[4] = Some(item("D"));

        hb.restack(0, 4).expect("restack down sparse");
        assert_eq!(hb.items.len(), HOTBAR_SLOTS);
        assert_eq!(
            &slot_uids(&hb)[..6],
            &[None, Some("B"), Some("C"), Some("D"), Some("A"), None]
        );

        // Sparse move up: [A, B, C, None, D, ...] restack(4, 1) -> [A, D, B, C, None, ...]
        let mut hb_up = Hotbar::new_empty("TestUp");
        hb_up.items[0] = Some(item("A"));
        hb_up.items[1] = Some(item("B"));
        hb_up.items[2] = Some(item("C"));
        hb_up.items[4] = Some(item("D"));

        hb_up.restack(4, 1).expect("restack up sparse");
        assert_eq!(hb_up.items.len(), HOTBAR_SLOTS);
        assert_eq!(
            &slot_uids(&hb_up)[..6],
            &[Some("A"), Some("D"), Some("B"), Some("C"), None, None]
        );

        // Move into empty slot directly
        hb_up.restack(1, 10).expect("move to empty slot");
        assert_eq!(hb_up.items[1], None);
        assert_eq!(
            hb_up.items[10].as_ref().map(|i| i.entity.uid.as_str()),
            Some("D")
        );

        // No-ops: from == to and empty source
        let snapshot = hb_up.items.clone();
        hb_up.restack(10, 10).expect("from == to noop");
        assert_eq!(hb_up.items, snapshot);
        hb_up.restack(1, 0).expect("empty source noop");
        assert_eq!(hb_up.items, snapshot);

        // Full 12-slot restack
        let mut full = Hotbar::new_empty("Full");
        for (i, slot) in full.items.iter_mut().enumerate().take(HOTBAR_SLOTS) {
            *slot = Some(item(&format!("e{i}")));
        }
        full.restack(0, 11).expect("full restack down");
        assert_eq!(full.items.len(), HOTBAR_SLOTS);
        assert_eq!(
            full.items[0].as_ref().map(|i| i.entity.uid.as_str()),
            Some("e1")
        );
        assert_eq!(
            full.items[11].as_ref().map(|i| i.entity.uid.as_str()),
            Some("e0")
        );

        full.restack(11, 0).expect("full restack up");
        assert_eq!(
            full.items[0].as_ref().map(|i| i.entity.uid.as_str()),
            Some("e0")
        );
        assert_eq!(
            full.items[11].as_ref().map(|i| i.entity.uid.as_str()),
            Some("e11")
        );

        // Out-of-bounds error
        let err = full.restack(0, 12).expect_err("out of bounds");
        assert_eq!(err.to_string(), "Invalid 'from' or 'to' arguments");
        assert!(matches!(err, HotbarError::InvalidRestackArgs { from: 0, to: 12 }));
    }

    #[test]
    fn add_item_dedups_and_enforces_exact_12_item_overfill_error() {
        let mut hb = Hotbar::new_empty("Pinned");
        for i in 0..HOTBAR_SLOTS {
            let slot = hb.add_item(item(&format!("u{i}")), None).expect("pin");
            assert_eq!(slot, i);
        }
        assert!(hb.is_full());

        // Deduplication of existing item succeeds without duplicating or erroring
        let existing = hb.add_item(item("u5"), None).expect("dedup existing");
        assert_eq!(existing, 5);
        assert_eq!(hb.count(), HOTBAR_SLOTS);

        // 13th distinct item fails with exact verbatim OpenLens message
        let err = hb.add_item(item("u12"), None).expect_err("overfill");
        assert_eq!(err, HotbarError::TooManyItems);
        assert_eq!(
            err.to_string(),
            "Cannot have more than 12 items pinned to a hotbar"
        );

        // Explicit slot on full hotbar for new item also fails with TooManyItems (no silent overwrite)
        let err2 = hb.add_item(item("u13"), Some(3)).expect_err("overfill at slot");
        assert_eq!(err2, HotbarError::TooManyItems);

        // Removing preserves other slot indices
        let removed = hb.remove_item_by_uid("u4");
        assert!(removed.is_some());
        assert_eq!(hb.items[4], None);
        assert_eq!(
            hb.items[5].as_ref().map(|i| i.entity.uid.as_str()),
            Some("u5")
        );

        // Adding with explicit occupied target shifts toward nearest empty slot (slot 4)
        let placed = hb.add_item(item("new-item"), Some(6)).expect("shift into slot 6");
        assert_eq!(placed, 6);
        assert_eq!(
            hb.items[6].as_ref().map(|i| i.entity.uid.as_str()),
            Some("new-item")
        );
        assert_eq!(hb.count(), HOTBAR_SLOTS);
    }

    #[test]
    fn multi_hotbar_lifecycle_last_hotbar_guard_and_wrap_around() {
        let mut store = HotbarStore::new();
        let default_id = store.active_hotbar().id.clone();

        // Cannot delete last hotbar
        let err = store
            .remove_hotbar(&default_id)
            .expect_err("cannot remove last hotbar");
        assert_eq!(err, HotbarError::CannotRemoveLastHotbar);
        assert_eq!(err.to_string(), "Cannot remove the last hotbar");

        // Rejects empty name
        assert_eq!(store.add_hotbar("   ", true), Err(HotbarError::EmptyName));

        // Add second & third hotbars
        let dev_id = store.add_hotbar("  Dev  ", true).expect("add dev").id.clone();
        assert_eq!(store.active_hotbar().name, "Dev");
        assert!(store.can_remove_hotbar());

        let prod_id = store.add_hotbar("Prod", false).expect("add prod").id.clone();
        assert_eq!(store.active_hotbar().id, dev_id);
        assert_eq!(store.display_label(&prod_id).as_deref(), Some("3: Prod"));

        // Rename
        store.rename_hotbar(&prod_id, "Production").expect("rename");
        assert_eq!(store.get_by_id(&prod_id).unwrap().name, "Production");
        assert_eq!(
            store.rename_hotbar(&prod_id, ""),
            Err(HotbarError::EmptyName)
        );

        // Wrap-around next/prev
        assert_eq!(store.switch_next().id, prod_id);
        assert_eq!(store.switch_next().id, default_id);
        assert_eq!(store.switch_prev().id, prod_id);
        assert_eq!(store.switch_to(&dev_id).unwrap().id, dev_id);

        // Remove entity from all hotbars
        store.add_item(item("cluster-1"), None).expect("pin on dev");
        store.switch_to(&prod_id).unwrap();
        store.add_item(item("cluster-1"), None).expect("pin on prod");
        assert_eq!(store.remove_entity_from_all("cluster-1"), 2);
        assert!(!store.has_entity("cluster-1"));

        // Removing active hotbar switches cleanly to first remaining hotbar
        let removed = store.remove_hotbar(&prod_id).expect("remove prod");
        assert_eq!(removed.id, prod_id);
        assert_eq!(store.active_hotbar().id, default_id);

        store.remove_hotbar(&dev_id).expect("remove dev");
        assert!(!store.can_remove_hotbar());
        assert_eq!(
            store.remove_hotbar(&default_id),
            Err(HotbarError::CannotRemoveLastHotbar)
        );
    }

    #[test]
    fn normalize_items_handles_short_overlong_with_nulls_and_overlong_full() {
        // Short array pads with None
        let mut short = vec![Some(item("a")), Some(item("b"))];
        normalize_items(&mut short);
        assert_eq!(short.len(), HOTBAR_SLOTS);
        assert!(short[2..].iter().all(Option::is_none));

        // Overlong with nulls removes trailing nulls first, preserving items beyond index 11
        let mut with_nulls = vec![
            Some(item("0")),
            None,
            Some(item("2")),
            Some(item("3")),
            Some(item("4")),
            Some(item("5")),
            Some(item("6")),
            Some(item("7")),
            Some(item("8")),
            Some(item("9")),
            Some(item("10")),
            None,
            Some(item("12")),
            Some(item("13")),
        ];
        normalize_items(&mut with_nulls);
        assert_eq!(with_nulls.len(), HOTBAR_SLOTS);
        // Both nulls (indices 11 and 1) removed -> all 12 real items preserved!
        assert!(with_nulls.iter().all(Option::is_some));
        assert_eq!(
            with_nulls[11].as_ref().map(|i| i.entity.uid.as_str()),
            Some("13")
        );

        // Overlong all-occupied truncates to 12
        let mut full_overlong: Vec<Option<HotbarItem>> =
            (0..15).map(|i| Some(item(&format!("k{i}")))).collect();
        normalize_items(&mut full_overlong);
        assert_eq!(full_overlong.len(), HOTBAR_SLOTS);
        assert_eq!(
            full_overlong[11].as_ref().map(|i| i.entity.uid.as_str()),
            Some("k11")
        );

        // Empty HotbarStore normalizes to default hotbar
        let mut empty_store = HotbarStore {
            hotbars: Vec::new(),
            active_hotbar_id: "stale-id".to_string(),
        };
        empty_store.normalize();
        assert_eq!(empty_store.hotbars.len(), 1);
        assert_eq!(empty_store.active_hotbar_id, empty_store.hotbars[0].id);

        // Deserialized store with stale activeHotbarId & short items normalizes cleanly
        let raw = r#"{
            "activeHotbarId": "missing-id",
            "hotbars": [
                { "id": "hb-1", "name": "Short", "items": [null, null] }
            ]
        }"#;
        let mut parsed: HotbarStore = serde_json::from_str(raw).expect("parse hotbar json");
        parsed.normalize();
        assert_eq!(parsed.active_hotbar_id, "hb-1");
        assert_eq!(parsed.hotbars[0].items.len(), HOTBAR_SLOTS);
    }

    #[test]
    fn explicit_json_nulls_and_bounds_before_mutate_and_empty_store_add() {
        // 1. Explicit JSON nulls on HotbarStore, Hotbar, and HotbarItem deserialize cleanly
        let raw_nulls = r#"{
            "activeHotbarId": null,
            "hotbars": [
                {
                    "id": "hb-a",
                    "name": "Alpha",
                    "items": [
                        { "entity": { "uid": "u1", "name": "One" }, "params": null }
                    ]
                },
                {
                    "id": "hb-b",
                    "name": "Beta",
                    "items": null
                }
            ]
        }"#;
        let mut parsed: HotbarStore =
            serde_json::from_str(raw_nulls).expect("nulls in hotbar json");
        assert_eq!(parsed.active_hotbar_id, "");
        assert_eq!(parsed.hotbars.len(), 2);
        assert!(parsed.hotbars[0].items[0].as_ref().unwrap().params.is_empty());
        assert!(parsed.hotbars[1].items.is_empty());
        parsed.normalize();
        assert_eq!(parsed.active_hotbar_id, "hb-a");
        assert_eq!(parsed.hotbars[0].items.len(), HOTBAR_SLOTS);
        assert_eq!(parsed.hotbars[1].items.len(), HOTBAR_SLOTS);

        let null_hotbars: HotbarStore =
            serde_json::from_str(r#"{"hotbars": null, "activeHotbarId": null}"#)
                .expect("null hotbars");
        assert!(null_hotbars.hotbars.is_empty());
        assert_eq!(null_hotbars.active_hotbar_id, "");

        // 2. Out-of-bounds restack/add_item/remove_at must NOT mutate unnormalized items
        let mut unnormalized = Hotbar {
            id: "hb-raw".to_string(),
            name: "Raw".to_string(),
            items: vec![Some(item("only"))],
        };
        let err = unnormalized
            .restack(0, HOTBAR_SLOTS)
            .expect_err("restack OOB");
        assert!(matches!(
            err,
            HotbarError::InvalidRestackArgs {
                from: 0,
                to: HOTBAR_SLOTS
            }
        ));
        assert_eq!(
            unnormalized.items.len(),
            1,
            "restack OOB must not mutate unnormalized items"
        );

        let err_add = unnormalized
            .add_item(item("x"), Some(HOTBAR_SLOTS))
            .expect_err("add_item OOB");
        assert!(matches!(
            err_add,
            HotbarError::InvalidSlot {
                index: HOTBAR_SLOTS
            }
        ));
        assert_eq!(unnormalized.items.len(), 1);

        let err_rm = unnormalized
            .remove_at(HOTBAR_SLOTS)
            .expect_err("remove_at OOB");
        assert!(matches!(
            err_rm,
            HotbarError::InvalidSlot {
                index: HOTBAR_SLOTS
            }
        ));
        assert_eq!(unnormalized.items.len(), 1);

        // 3. add_hotbar(..., false) on an empty unnormalized store sets active_hotbar_id
        let mut empty_store: HotbarStore =
            serde_json::from_str(r#"{"hotbars": []}"#).expect("empty hotbars");
        let first_id = empty_store
            .add_hotbar("First", false)
            .expect("add first")
            .id
            .clone();
        assert_eq!(empty_store.active_hotbar_id, first_id);
        assert_eq!(empty_store.active_hotbar().id, first_id);

        // 4. add_hotbar(..., false) on a non-empty unnormalized store with activeHotbarId: null
        //    preserves existing hotbars[0] as active instead of switching to the newly added hotbar
        let mut nonempty_blank_active: HotbarStore = serde_json::from_str(
            r#"{
                "activeHotbarId": null,
                "hotbars": [
                    { "id": "hb-existing", "name": "Existing", "items": [] }
                ]
            }"#,
        )
        .expect("parse non-empty store with null activeHotbarId");
        let second_id = nonempty_blank_active
            .add_hotbar("Second", false)
            .expect("add second without activating")
            .id
            .clone();
        assert_ne!(second_id, "hb-existing");
        assert_eq!(nonempty_blank_active.hotbars.len(), 2);
        assert_eq!(nonempty_blank_active.active_hotbar_id, "hb-existing");
        assert_eq!(nonempty_blank_active.active_hotbar().id, "hb-existing");

        let third_id = nonempty_blank_active
            .add_hotbar("Third", true)
            .expect("add third with activate=true")
            .id
            .clone();
        assert_eq!(nonempty_blank_active.active_hotbar_id, third_id);
    }
}
