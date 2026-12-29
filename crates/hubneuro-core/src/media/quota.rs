use rusqlite::{Connection, OptionalExtension, params};

use crate::storage::Storage;

use super::types::{MediaError, MediaKind, MediaQuotaSnapshot, MediaQuotaState};

pub const IMAGE_DAILY_LIMIT: u32 = 5;
pub const IMAGE_COOLDOWN_SECS: i64 = 46;
pub const TTS_DAILY_LIMIT: u32 = 20;
pub const TTS_RPM_LIMIT: u32 = 6;
pub const TTS_WINDOW_SECS: i64 = 60;
const DAY_SECS: i64 = 86_400;

/// RAII guard for a `BEGIN IMMEDIATE` transaction over a shared `&Connection`.
struct ImmediateTx<'a> {
    conn: &'a Connection,
    active: bool,
}

impl<'a> ImmediateTx<'a> {
    fn begin(conn: &'a Connection) -> Result<Self, MediaError> {
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|err| MediaError::Storage(err.to_string()))?;
        Ok(Self { conn, active: true })
    }

    fn commit(mut self) -> Result<(), MediaError> {
        self.conn
            .execute_batch("COMMIT")
            .map_err(|err| MediaError::Storage(err.to_string()))?;
        self.active = false;
        Ok(())
    }
}

impl Drop for ImmediateTx<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = self.conn.execute_batch("ROLLBACK");
        }
    }
}

/// Persisted quota reservation created atomically before calling the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaReservation {
    pub event_id: i64,
    pub attempt_id: String,
    pub utc_day: String,
    pub scope: String,
    pub kind: MediaKind,
}

/// Formats a Unix timestamp as `YYYY-MM-DD` in UTC using pure calendar arithmetic.
pub fn utc_day_key(unix_secs: i64) -> String {
    let secs = unix_secs.max(0);
    let days = secs.div_euclid(DAY_SECS);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Returns the Unix timestamp for `00:00:00 UTC` of the next calendar day.
pub fn next_utc_day_start_secs(unix_secs: i64) -> i64 {
    let secs = unix_secs.max(0);
    let days = secs.div_euclid(DAY_SECS);
    days.saturating_add(1).saturating_mul(DAY_SECS)
}

/// Howard Hinnant's civil-from-days algorithm (UTC Gregorian calendar).
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    (y, m as u32, d as u32)
}

/// Atomic SQLite-backed quota enforcer for free image and speech generation slots.
pub struct MediaQuotaTracker;

impl MediaQuotaTracker {
    /// Atomically reserves one free image slot under `BEGIN IMMEDIATE`.
    pub fn reserve_image_slot(
        storage: &Storage,
        scope: &str,
        job_id: Option<i64>,
        attempt_id: &str,
        now_secs: i64,
    ) -> Result<QuotaReservation, MediaError> {
        if attempt_id.trim().is_empty() {
            return Err(MediaError::InvalidInput(
                "attempt_id для резервации слота фото не может быть пустым".to_owned(),
            ));
        }
        let tx = ImmediateTx::begin(storage.conn())?;
        let utc_day = utc_day_key(now_secs);
        let (next_allowed_at, blocked_until) = read_rate_limit(tx.conn, scope, MediaKind::Image)?;
        if now_secs < blocked_until {
            return Err(MediaError::DailyLimit {
                kind: MediaKind::Image,
                limit: IMAGE_DAILY_LIMIT,
                retry_after_secs: (blocked_until - now_secs).max(1) as u64,
            });
        }

        let used_today = count_active_daily(tx.conn, scope, MediaKind::Image, &utc_day)?;
        if used_today >= IMAGE_DAILY_LIMIT {
            let reset_at = next_utc_day_start_secs(now_secs);
            return Err(MediaError::DailyLimit {
                kind: MediaKind::Image,
                limit: IMAGE_DAILY_LIMIT,
                retry_after_secs: (reset_at - now_secs).max(1) as u64,
            });
        }

        let last_active_ts = last_active_requested_at(tx.conn, scope, MediaKind::Image)?;
        let effective_next = match last_active_ts {
            Some(ts) => next_allowed_at.max(ts.saturating_add(IMAGE_COOLDOWN_SECS)),
            None => next_allowed_at,
        };
        if now_secs < effective_next {
            let wait = (effective_next - now_secs).max(1) as u64;
            return Err(MediaError::RateLimited {
                kind: MediaKind::Image,
                retry_after_secs: wait,
                message: format!("пауза между фото {IMAGE_COOLDOWN_SECS} с"),
            });
        }

        tx.conn
            .execute(
                "INSERT INTO media_quota_events
                    (scope, kind, job_id, attempt_id, utc_day, state, requested_at, completed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
                params![
                    scope,
                    MediaKind::Image.as_str(),
                    job_id,
                    attempt_id,
                    utc_day,
                    MediaQuotaState::Reserved.as_str(),
                    now_secs,
                ],
            )
            .map_err(|err| MediaError::Storage(err.to_string()))?;
        let event_id = tx.conn.last_insert_rowid();

        let cooldown_until = now_secs.saturating_add(IMAGE_COOLDOWN_SECS);
        upsert_rate_limit(
            tx.conn,
            scope,
            MediaKind::Image,
            next_allowed_at.max(cooldown_until),
            blocked_until,
            now_secs,
        )?;
        tx.commit()?;

        Ok(QuotaReservation {
            event_id,
            attempt_id: attempt_id.to_owned(),
            utc_day,
            scope: scope.to_owned(),
            kind: MediaKind::Image,
        })
    }

    /// Atomically reserves one free speech (TTS) slot under `BEGIN IMMEDIATE`.
    pub fn reserve_speech_slot(
        storage: &Storage,
        scope: &str,
        job_id: Option<i64>,
        attempt_id: &str,
        now_secs: i64,
    ) -> Result<QuotaReservation, MediaError> {
        if attempt_id.trim().is_empty() {
            return Err(MediaError::InvalidInput(
                "attempt_id для резервации слота озвучки не может быть пустым".to_owned(),
            ));
        }
        let tx = ImmediateTx::begin(storage.conn())?;
        let utc_day = utc_day_key(now_secs);
        let (next_allowed_at, blocked_until) = read_rate_limit(tx.conn, scope, MediaKind::Speech)?;
        if now_secs < blocked_until {
            return Err(MediaError::DailyLimit {
                kind: MediaKind::Speech,
                limit: TTS_DAILY_LIMIT,
                retry_after_secs: (blocked_until - now_secs).max(1) as u64,
            });
        }

        let used_today = count_active_daily(tx.conn, scope, MediaKind::Speech, &utc_day)?;
        if used_today >= TTS_DAILY_LIMIT {
            let reset_at = next_utc_day_start_secs(now_secs);
            return Err(MediaError::DailyLimit {
                kind: MediaKind::Speech,
                limit: TTS_DAILY_LIMIT,
                retry_after_secs: (reset_at - now_secs).max(1) as u64,
            });
        }

        if now_secs < next_allowed_at {
            return Err(MediaError::RateLimited {
                kind: MediaKind::Speech,
                retry_after_secs: (next_allowed_at - now_secs).max(1) as u64,
                message: "лимит частоты озвучки".to_owned(),
            });
        }

        let (rpm_count, oldest_ts) = count_active_window(
            tx.conn,
            scope,
            MediaKind::Speech,
            now_secs.saturating_sub(TTS_WINDOW_SECS),
        )?;
        if rpm_count >= TTS_RPM_LIMIT {
            let wait = oldest_ts
                .map(|ts| ts.saturating_add(TTS_WINDOW_SECS).saturating_sub(now_secs))
                .unwrap_or(1)
                .max(1) as u64;
            return Err(MediaError::RateLimited {
                kind: MediaKind::Speech,
                retry_after_secs: wait,
                message: format!("не более {TTS_RPM_LIMIT} озвучек в минуту"),
            });
        }

        tx.conn
            .execute(
                "INSERT INTO media_quota_events
                    (scope, kind, job_id, attempt_id, utc_day, state, requested_at, completed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
                params![
                    scope,
                    MediaKind::Speech.as_str(),
                    job_id,
                    attempt_id,
                    utc_day,
                    MediaQuotaState::Reserved.as_str(),
                    now_secs,
                ],
            )
            .map_err(|err| MediaError::Storage(err.to_string()))?;
        let event_id = tx.conn.last_insert_rowid();
        tx.commit()?;

        Ok(QuotaReservation {
            event_id,
            attempt_id: attempt_id.to_owned(),
            utc_day,
            scope: scope.to_owned(),
            kind: MediaKind::Speech,
        })
    }

    pub fn mark_sent(storage: &Storage, attempt_id: &str) -> Result<(), MediaError> {
        update_quota_state(storage.conn(), attempt_id, MediaQuotaState::Sent, None)
    }

    pub fn mark_confirmed(
        storage: &Storage,
        attempt_id: &str,
        now_secs: i64,
    ) -> Result<(), MediaError> {
        update_quota_state(
            storage.conn(),
            attempt_id,
            MediaQuotaState::Confirmed,
            Some(now_secs),
        )
    }

    pub fn mark_rejected(
        storage: &Storage,
        attempt_id: &str,
        now_secs: i64,
    ) -> Result<(), MediaError> {
        update_quota_state(
            storage.conn(),
            attempt_id,
            MediaQuotaState::Rejected,
            Some(now_secs),
        )
    }

    /// Marks an attempt rejected and recalculates local image cooldown from remaining active events.
    pub fn mark_rejected_and_release_cooldown(
        storage: &Storage,
        scope: &str,
        kind: MediaKind,
        attempt_id: &str,
        now_secs: i64,
    ) -> Result<(), MediaError> {
        let tx = ImmediateTx::begin(storage.conn())?;
        update_quota_state(
            tx.conn,
            attempt_id,
            MediaQuotaState::Rejected,
            Some(now_secs),
        )?;
        if kind == MediaKind::Image {
            let (_next, blocked_until) = read_rate_limit(tx.conn, scope, kind)?;
            let recomputed = last_active_requested_at(tx.conn, scope, kind)?
                .map(|ts| ts.saturating_add(IMAGE_COOLDOWN_SECS))
                .unwrap_or(0);
            upsert_rate_limit(tx.conn, scope, kind, recomputed, blocked_until, now_secs)?;
        }
        tx.commit()
    }

    pub fn mark_uncertain(
        storage: &Storage,
        attempt_id: &str,
        now_secs: i64,
    ) -> Result<(), MediaError> {
        update_quota_state(
            storage.conn(),
            attempt_id,
            MediaQuotaState::Uncertain,
            Some(now_secs),
        )
    }

    /// Records server-reported rate limits (`Retry-After` or daily UTC block).
    pub fn record_server_rate_limit(
        storage: &Storage,
        scope: &str,
        kind: MediaKind,
        retry_after_secs: Option<u64>,
        daily_blocked_until: Option<i64>,
        now_secs: i64,
    ) -> Result<(), MediaError> {
        let tx = ImmediateTx::begin(storage.conn())?;
        let (mut next_allowed_at, mut blocked_until) = read_rate_limit(tx.conn, scope, kind)?;
        if let Some(wait) = retry_after_secs {
            let candidate = now_secs.saturating_add(wait.min(i64::MAX as u64) as i64);
            next_allowed_at = next_allowed_at.max(candidate);
        }
        if let Some(until) = daily_blocked_until {
            blocked_until = blocked_until.max(until);
        }
        upsert_rate_limit(tx.conn, scope, kind, next_allowed_at, blocked_until, now_secs)?;
        tx.commit()
    }

    /// Reads current conservative quota usage and cooldown timers for `scope` at `now_secs`.
    pub fn snapshot(
        storage: &Storage,
        scope: &str,
        now_secs: i64,
    ) -> Result<MediaQuotaSnapshot, MediaError> {
        let utc_day = utc_day_key(now_secs);
        let images_used = count_active_daily(storage.conn(), scope, MediaKind::Image, &utc_day)?;
        let (img_next, img_blocked) = read_rate_limit(storage.conn(), scope, MediaKind::Image)?;
        let img_last_ts = last_active_requested_at(storage.conn(), scope, MediaKind::Image)?;
        let img_effective_next = match img_last_ts {
            Some(ts) => img_next.max(ts.saturating_add(IMAGE_COOLDOWN_SECS)),
            None => img_next,
        };
        let image_cooldown = if img_effective_next > now_secs {
            (img_effective_next - now_secs) as u64
        } else {
            0
        };
        let images_remaining = if now_secs < img_blocked {
            0
        } else {
            IMAGE_DAILY_LIMIT.saturating_sub(images_used)
        };

        let speech_used = count_active_daily(storage.conn(), scope, MediaKind::Speech, &utc_day)?;
        let (tts_next, tts_blocked) = read_rate_limit(storage.conn(), scope, MediaKind::Speech)?;
        let (rpm_used, oldest_ts) = count_active_window(
            storage.conn(),
            scope,
            MediaKind::Speech,
            now_secs.saturating_sub(TTS_WINDOW_SECS),
        )?;
        let tts_rpm_remaining = TTS_RPM_LIMIT.saturating_sub(rpm_used);
        let mut tts_cooldown = if tts_next > now_secs {
            (tts_next - now_secs) as u64
        } else {
            0
        };
        if tts_rpm_remaining == 0
            && let Some(ts) = oldest_ts
        {
            let window_wait = ts.saturating_add(TTS_WINDOW_SECS).saturating_sub(now_secs);
            if window_wait > 0 {
                tts_cooldown = tts_cooldown.max(window_wait as u64);
            }
        }
        let speech_remaining = if now_secs < tts_blocked {
            0
        } else {
            TTS_DAILY_LIMIT.saturating_sub(speech_used)
        };

        Ok(MediaQuotaSnapshot {
            scope: scope.to_owned(),
            utc_day,
            images_used_today: images_used,
            images_limit_today: IMAGE_DAILY_LIMIT,
            images_remaining_today: images_remaining,
            image_cooldown_remaining_secs: image_cooldown,
            image_blocked_until: img_blocked,
            speech_used_today: speech_used,
            speech_limit_today: TTS_DAILY_LIMIT,
            speech_remaining_today: speech_remaining,
            tts_rpm_limit: TTS_RPM_LIMIT,
            tts_rpm_remaining,
            tts_cooldown_remaining_secs: tts_cooldown,
            tts_blocked_until: tts_blocked,
        })
    }
}

fn update_quota_state(
    conn: &Connection,
    attempt_id: &str,
    state: MediaQuotaState,
    completed_at: Option<i64>,
) -> Result<(), MediaError> {
    conn.execute(
        "UPDATE media_quota_events
         SET state = ?1, completed_at = COALESCE(?2, completed_at)
         WHERE attempt_id = ?3",
        params![state.as_str(), completed_at, attempt_id],
    )
    .map_err(|err| MediaError::Storage(err.to_string()))?;
    Ok(())
}

fn count_active_daily(
    conn: &Connection,
    scope: &str,
    kind: MediaKind,
    utc_day: &str,
) -> Result<u32, MediaError> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM media_quota_events
             WHERE scope = ?1 AND kind = ?2 AND utc_day = ?3
               AND state IN ('reserved', 'sent', 'confirmed', 'uncertain')",
            params![scope, kind.as_str(), utc_day],
            |row| row.get(0),
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    Ok(count.max(0).min(u32::MAX as i64) as u32)
}

fn count_active_window(
    conn: &Connection,
    scope: &str,
    kind: MediaKind,
    after_exclusive: i64,
) -> Result<(u32, Option<i64>), MediaError> {
    let (count, oldest): (i64, Option<i64>) = conn
        .query_row(
            "SELECT COUNT(*), MIN(requested_at) FROM media_quota_events
             WHERE scope = ?1 AND kind = ?2 AND requested_at > ?3
               AND state IN ('reserved', 'sent', 'confirmed', 'uncertain')",
            params![scope, kind.as_str(), after_exclusive],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    Ok((count.max(0).min(u32::MAX as i64) as u32, oldest))
}

fn last_active_requested_at(
    conn: &Connection,
    scope: &str,
    kind: MediaKind,
) -> Result<Option<i64>, MediaError> {
    conn.query_row(
        "SELECT MAX(requested_at) FROM media_quota_events
         WHERE scope = ?1 AND kind = ?2
           AND state IN ('reserved', 'sent', 'confirmed', 'uncertain')",
        params![scope, kind.as_str()],
        |row| row.get(0),
    )
    .map_err(|err| MediaError::Storage(err.to_string()))
}

fn read_rate_limit(
    conn: &Connection,
    scope: &str,
    kind: MediaKind,
) -> Result<(i64, i64), MediaError> {
    let row: Option<(i64, i64)> = conn
        .query_row(
            "SELECT next_allowed_at, blocked_until FROM media_rate_limits
             WHERE scope = ?1 AND kind = ?2",
            params![scope, kind.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    Ok(row.unwrap_or((0, 0)))
}

fn upsert_rate_limit(
    conn: &Connection,
    scope: &str,
    kind: MediaKind,
    next_allowed_at: i64,
    blocked_until: i64,
    now_secs: i64,
) -> Result<(), MediaError> {
    conn.execute(
        "INSERT INTO media_rate_limits (scope, kind, next_allowed_at, blocked_until, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(scope, kind) DO UPDATE SET
             next_allowed_at = excluded.next_allowed_at,
             blocked_until = excluded.blocked_until,
             updated_at = excluded.updated_at",
        params![scope, kind.as_str(), next_allowed_at, blocked_until, now_secs],
    )
    .map_err(|err| MediaError::Storage(err.to_string()))?;
    Ok(())
}
