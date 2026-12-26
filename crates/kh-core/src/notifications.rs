//! Toast notification stack state matching upstream `@k8slens/notifications`.
//!
//! Supports exactly three severities (`Ok`, `Info`, `Error` — no `Warning`),
//! default 5,000 ms auto-hide for `Ok` and `short_info`, sticky persistence for
//! `info` and `error` (and `timeout_ms: Some(0)`), in-place replacement by ID,
//! and upstream hover pause / full-duration restart on resume.

use serde::{Deserialize, Serialize};

use crate::theme::{RgbaColor, UiPalette};

/// Default auto-dismiss timeout in milliseconds (`5_000 ms`) for `Ok` and `short_info`.
pub const DEFAULT_NOTIFICATION_TIMEOUT_MS: u64 = 5_000;

/// Default hard upper bound on simultaneously queued toast notifications.
pub const DEFAULT_MAX_NOTIFICATIONS: usize = 100;

/// Notification severity — strictly 3 variants matching upstream `@k8slens/notifications`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotificationStatus {
    /// Success feedback (`"ok"`).
    Ok,
    /// Informational feedback (`"info"`).
    Info,
    /// Error feedback (`"error"`).
    Error,
}

impl NotificationStatus {
    /// Resolves this notification severity to its Lens semantic UI color token.
    pub fn color(self, palette: &UiPalette) -> RgbaColor {
        match self {
            Self::Ok => palette.color_ok,
            Self::Info => palette.color_info,
            Self::Error => palette.color_error,
        }
    }
}

/// Optional clickable action attached to a notification toast (e.g., open Details Drawer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationAction {
    /// User-visible button or link label.
    pub label: String,
    /// Declarative navigation target, route, or resource URI.
    pub target: String,
}

/// Single notification entry managed by [`NotificationStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationItem {
    /// Stable notification ID (auto-generated as `"notification_<n>"` when blank).
    pub id: String,
    /// Notification severity (`ok`, `info`, or `error`).
    pub status: NotificationStatus,
    /// Notification message text.
    pub message: String,
    /// Configured auto-hide timeout in milliseconds (`None` = sticky / never auto-hides).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Remaining milliseconds before auto-dismiss (`None` when sticky).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_ms: Option<u64>,
    /// Whether the auto-hide countdown is currently paused (pointer hover).
    #[serde(default)]
    pub paused: bool,
    /// Optional clickable action link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<NotificationAction>,
}

impl NotificationItem {
    /// Creates a new sticky notification item with an empty ID (assigned on [`NotificationStore::add`]).
    pub fn new(status: NotificationStatus, message: impl Into<String>) -> Self {
        Self {
            id: String::new(),
            status,
            message: message.into(),
            timeout_ms: None,
            remaining_ms: None,
            paused: false,
            action: None,
        }
    }

    /// Assigns an explicit stable notification ID (enabling in-place updates).
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = id.into();
        self
    }

    /// Sets the auto-hide timeout (`None` or `Some(0)` makes the toast sticky).
    pub fn with_timeout_ms(mut self, timeout_ms: Option<u64>) -> Self {
        let normalized = timeout_ms.filter(|&ms| ms > 0);
        self.timeout_ms = normalized;
        self.remaining_ms = normalized;
        self
    }

    /// Attaches a clickable action to this notification.
    pub fn with_action(mut self, label: impl Into<String>, target: impl Into<String>) -> Self {
        self.action = Some(NotificationAction {
            label: label.into(),
            target: target.into(),
        });
        self
    }

    /// Returns `true` if this notification never auto-dismisses.
    pub fn is_sticky(&self) -> bool {
        self.timeout_ms.is_none()
    }
}

/// Bounded in-memory toast notification store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationStore {
    items: Vec<NotificationItem>,
    max_items: usize,
    next_seq: u64,
}

impl Default for NotificationStore {
    fn default() -> Self {
        Self::new()
    }
}

impl NotificationStore {
    /// Creates a store with [`DEFAULT_MAX_NOTIFICATIONS`] capacity.
    pub fn new() -> Self {
        Self::with_max_items(DEFAULT_MAX_NOTIFICATIONS)
    }

    /// Creates a store with an explicit maximum queued notification count.
    pub fn with_max_items(max_items: usize) -> Self {
        Self {
            items: Vec::new(),
            max_items,
            next_seq: 1,
        }
    }

    /// Displays an `Ok` notification that auto-hides after [`DEFAULT_NOTIFICATION_TIMEOUT_MS`].
    pub fn show_ok(&mut self, message: impl Into<String>) -> String {
        self.add(
            NotificationItem::new(NotificationStatus::Ok, message)
                .with_timeout_ms(Some(DEFAULT_NOTIFICATION_TIMEOUT_MS)),
        )
    }

    /// Displays a short `Info` notification that auto-hides after [`DEFAULT_NOTIFICATION_TIMEOUT_MS`].
    pub fn show_short_info(&mut self, message: impl Into<String>) -> String {
        self.add(
            NotificationItem::new(NotificationStatus::Info, message)
                .with_timeout_ms(Some(DEFAULT_NOTIFICATION_TIMEOUT_MS)),
        )
    }

    /// Displays a sticky `Info` notification (`timeout_ms: None`).
    pub fn show_info(&mut self, message: impl Into<String>) -> String {
        self.add(NotificationItem::new(NotificationStatus::Info, message))
    }

    /// Displays a sticky `Error` notification (`timeout_ms: None`).
    pub fn show_error(&mut self, message: impl Into<String>) -> String {
        self.add(NotificationItem::new(NotificationStatus::Error, message))
    }

    /// Adds or replaces a notification item, returning its resolved ID.
    ///
    /// - Normalizes `timeout_ms: Some(0)` to sticky `None`.
    /// - Generates a monotonic `"notification_<n>"` ID when `item.id` is blank.
    /// - If `item.id` already exists in the stack, replaces it **in-place** preserving order,
    ///   resets `remaining_ms` to the new `timeout_ms`, and clears `paused`.
    /// - Enforces `max_items` by evicting the oldest notification when full.
    pub fn add(&mut self, mut item: NotificationItem) -> String {
        let normalized_timeout = item.timeout_ms.filter(|&ms| ms > 0);
        item.timeout_ms = normalized_timeout;
        item.remaining_ms = normalized_timeout;
        item.paused = false;

        if item.id.trim().is_empty() {
            item.id = self.allocate_id();
        }
        let id = item.id.clone();

        if self.max_items == 0 {
            return id;
        }

        if let Some(pos) = self.items.iter().position(|existing| existing.id == id) {
            self.items[pos] = item;
        } else {
            while self.items.len() >= self.max_items {
                self.items.remove(0);
            }
            self.items.push(item);
        }

        id
    }

    /// Dismisses a notification by ID, returning `true` if one was removed.
    pub fn dismiss(&mut self, id: &str) -> bool {
        let Some(pos) = self.items.iter().position(|item| item.id == id) else {
            return false;
        };
        self.items.remove(pos);
        true
    }

    /// Removes all notifications from the stack.
    pub fn clear(&mut self) {
        self.items.clear();
    }

    /// Pauses the auto-hide timer for `id` (pointer hover enter).
    ///
    /// Returns `true` if a notification with `id` exists.
    pub fn pause(&mut self, id: &str) -> bool {
        let Some(item) = self.items.iter_mut().find(|n| n.id == id) else {
            return false;
        };
        item.paused = true;
        true
    }

    /// Resumes the auto-hide timer for `id` (pointer hover leave).
    ///
    /// Mirrors upstream `@k8slens/notifications` (`onMouseLeave => addAutoHideTimer(id)`)
    /// by restarting `remaining_ms` to the full `timeout_ms` duration.
    /// Returns `true` if a notification with `id` exists.
    pub fn resume(&mut self, id: &str) -> bool {
        let Some(item) = self.items.iter_mut().find(|n| n.id == id) else {
            return false;
        };
        item.paused = false;
        item.remaining_ms = item.timeout_ms;
        true
    }

    /// Advances all unpaused timed notifications by `elapsed_ms` using saturating arithmetic.
    ///
    /// Sticky (`timeout_ms == None`) and paused notifications are untouched.
    /// `tick(0)` expires nothing. Returns the IDs of all expired notifications in stack order.
    pub fn tick(&mut self, elapsed_ms: u64) -> Vec<String> {
        if elapsed_ms == 0 {
            return Vec::new();
        }

        let mut expired = Vec::new();
        let mut retained = Vec::with_capacity(self.items.len());

        for mut item in self.items.drain(..) {
            if item.paused {
                retained.push(item);
                continue;
            }
            if let Some(remaining) = item.remaining_ms {
                let next = remaining.saturating_sub(elapsed_ms);
                if next == 0 {
                    expired.push(item.id);
                    continue;
                }
                item.remaining_ms = Some(next);
            }
            retained.push(item);
        }

        self.items = retained;
        expired
    }

    /// Returns all active notifications in stack order.
    pub fn items(&self) -> &[NotificationItem] {
        &self.items
    }

    /// Looks up an active notification by ID.
    pub fn get(&self, id: &str) -> Option<&NotificationItem> {
        self.items.iter().find(|item| item.id == id)
    }

    /// Returns the number of active notifications.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns `true` when no notifications are active.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Returns the configured maximum stack capacity.
    pub fn max_items(&self) -> usize {
        self.max_items
    }

    fn allocate_id(&mut self) -> String {
        loop {
            let candidate = format!("notification_{}", self.next_seq);
            let next = self.next_seq.wrapping_add(1);
            self.next_seq = if next == 0 { 1 } else { next };
            if !self.items.iter().any(|item| item.id == candidate) {
                return candidate;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::LensTheme;

    #[test]
    fn defaults_sticky_vs_timed_and_zero_timeout_normalization() {
        let mut store = NotificationStore::new();
        assert!(store.is_empty());

        let ok_id = store.show_ok("Pod created");
        let short_id = store.show_short_info("Refreshing");
        let info_id = store.show_info("Sticky info");
        let err_id = store.show_error("Connection failed");
        let zero_id = store.add(
            NotificationItem::new(NotificationStatus::Ok, "Zero timeout sticky")
                .with_timeout_ms(Some(0)),
        );

        assert_eq!(ok_id, "notification_1");
        assert_eq!(short_id, "notification_2");
        assert_eq!(store.len(), 5);

        assert_eq!(
            store.get(&ok_id).unwrap().timeout_ms,
            Some(DEFAULT_NOTIFICATION_TIMEOUT_MS)
        );
        assert_eq!(
            store.get(&short_id).unwrap().timeout_ms,
            Some(DEFAULT_NOTIFICATION_TIMEOUT_MS)
        );
        assert!(store.get(&info_id).unwrap().is_sticky());
        assert!(store.get(&err_id).unwrap().is_sticky());
        assert!(store.get(&zero_id).unwrap().is_sticky());

        // tick(0) expires nothing.
        assert!(store.tick(0).is_empty());
        assert_eq!(store.len(), 5);

        // Partial tick decrements timed items only.
        assert!(store.tick(2_000).is_empty());
        assert_eq!(store.get(&ok_id).unwrap().remaining_ms, Some(3_000));
        assert_eq!(store.get(&short_id).unwrap().remaining_ms, Some(3_000));
        assert_eq!(store.get(&info_id).unwrap().remaining_ms, None);

        // Remaining 3_000ms expires ok and short_info in order, leaving 3 sticky items.
        let expired = store.tick(3_000);
        assert_eq!(expired, vec![ok_id, short_id]);
        assert_eq!(store.len(), 3);

        // tick(u64::MAX) is saturating and keeps all sticky items alive.
        assert!(store.tick(u64::MAX).is_empty());
        assert_eq!(store.len(), 3);

        // Theme color mappings for all 3 statuses.
        let dark = LensTheme::dark();
        assert_eq!(NotificationStatus::Ok.color(&dark.ui), dark.ui.color_ok);
        assert_eq!(NotificationStatus::Info.color(&dark.ui), dark.ui.color_info);
        assert_eq!(
            NotificationStatus::Error.color(&dark.ui),
            dark.ui.color_error
        );
    }

    #[test]
    fn duplicate_id_updates_in_place_and_resets_timer() {
        let mut store = NotificationStore::new();
        let first = store.add(
            NotificationItem::new(NotificationStatus::Info, "First")
                .with_id("sync-job")
                .with_timeout_ms(Some(4_000)),
        );
        let second = store.show_error("Second");
        let third = store.show_info("Third");

        assert!(store.tick(3_000).is_empty());
        assert_eq!(store.get(&first).unwrap().remaining_ms, Some(1_000));
        assert!(store.pause(&first));
        assert!(store.get(&first).unwrap().paused);

        // Update "sync-job" in-place with action and fresh timeout.
        store.add(
            NotificationItem::new(NotificationStatus::Ok, "Updated")
                .with_id("sync-job")
                .with_timeout_ms(Some(5_000))
                .with_action("View Details", "/pods/default/nginx"),
        );

        let ids: Vec<&str> = store.items().iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, vec!["sync-job", second.as_str(), third.as_str()]);
        let updated = store.get("sync-job").unwrap();
        assert_eq!(updated.status, NotificationStatus::Ok);
        assert_eq!(updated.message, "Updated");
        assert_eq!(updated.remaining_ms, Some(5_000));
        assert!(!updated.paused);
        assert_eq!(
            updated.action.as_ref().map(|a| a.target.as_str()),
            Some("/pods/default/nginx")
        );

        // Updating a timed item to sticky clears remaining_ms.
        store.add(
            NotificationItem::new(NotificationStatus::Error, "Now sticky").with_id("sync-job"),
        );
        assert!(store.get("sync-job").unwrap().is_sticky());
        assert_eq!(store.get("sync-job").unwrap().remaining_ms, None);
    }

    #[test]
    fn hover_pause_and_full_duration_restart_on_resume() {
        let mut store = NotificationStore::new();
        let id = store.show_ok("Hover me");

        assert!(store.tick(4_000).is_empty());
        assert_eq!(store.get(&id).unwrap().remaining_ms, Some(1_000));

        // Pointer enters: paused, survives u64::MAX tick.
        assert!(store.pause(&id));
        assert!(store.tick(u64::MAX).is_empty());
        assert_eq!(store.len(), 1);

        // Pointer leaves: full 5,000ms timer restarts from scratch!
        assert!(store.resume(&id));
        assert!(!store.get(&id).unwrap().paused);
        assert_eq!(
            store.get(&id).unwrap().remaining_ms,
            Some(DEFAULT_NOTIFICATION_TIMEOUT_MS)
        );

        assert!(store.tick(4_999).is_empty());
        assert_eq!(store.get(&id).unwrap().remaining_ms, Some(1));
        assert_eq!(store.tick(1), vec![id]);
        assert!(store.is_empty());

        // Missing ID operations return false cleanly.
        assert!(!store.pause("missing"));
        assert!(!store.resume("missing"));
        assert!(!store.dismiss("missing"));
    }

    #[test]
    fn capacity_cap_zero_cap_dismiss_and_clear() {
        let mut zero_store = NotificationStore::with_max_items(0);
        let generated = zero_store.show_ok("dropped");
        assert_eq!(generated, "notification_1");
        assert!(zero_store.is_empty());

        let mut capped = NotificationStore::with_max_items(2);
        let id1 = capped.show_info("1");
        let id2 = capped.show_info("2");
        let id3 = capped.show_info("3");
        assert_eq!(capped.len(), 2);
        assert!(capped.get(&id1).is_none());
        assert!(capped.get(&id2).is_some());
        assert!(capped.get(&id3).is_some());

        assert!(capped.dismiss(&id2));
        assert!(!capped.dismiss(&id2));
        assert_eq!(capped.len(), 1);

        capped.clear();
        assert!(capped.is_empty());
    }

    #[test]
    fn auto_id_avoids_colliding_with_explicit_notification_1_and_wraps_cleanly() {
        let mut store = NotificationStore::new();
        let explicit = store.add(
            NotificationItem::new(NotificationStatus::Error, "Explicit pinned")
                .with_id("notification_1"),
        );
        assert_eq!(explicit, "notification_1");

        let auto = store.show_ok("Auto generated");
        assert_eq!(auto, "notification_2");
        assert_eq!(store.len(), 2);
        assert_eq!(
            store.get("notification_1").unwrap().message,
            "Explicit pinned"
        );
        assert_eq!(
            store.get("notification_2").unwrap().message,
            "Auto generated"
        );

        // Verify wraparound at u64::MAX skips 0 and advances past occupied "notification_1".
        store.next_seq = u64::MAX;
        let max_id = store.show_info("At max");
        assert_eq!(max_id, format!("notification_{}", u64::MAX));
        let wrapped_id = store.show_info("After wrap");
        assert_eq!(wrapped_id, "notification_3");
        assert_eq!(store.len(), 4);
    }
}
