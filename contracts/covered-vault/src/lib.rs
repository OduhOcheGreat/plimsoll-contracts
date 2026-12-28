//! Reference consumer: a single-asset deposit vault that refuses deposits
//! while the asset is not covered according to the coverage ledger. Large
//! withdrawals require a secondary approver, regardless of coverage status.
//! The vault also exposes a stake-slashing path for reports whose disputes
//! have been confirmed by the reporter registry.
#![no_std]
#![allow(clippy::too_many_arguments)]

mod audit;
mod health;

pub use audit::{AuditAction, AuditEntry};

use plimsoll_types::{
    coverage_bps, CoverageLedgerClient, RegistryClient, Tier, INSTANCE_EXTEND_TO,
    INSTANCE_THRESHOLD, PERSISTENT_EXTEND_TO, PERSISTENT_THRESHOLD,
};
use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contractmeta, contracttype,
    panic_with_error, token, Address, BytesN, Env,
};

/// Contract version. Increment on every behavioural change.
const VERSION: u32 = 2;
/// Denominator for basis-point calculations.
const BPS_DENOMINATOR: i128 = 10_000;

contractmeta!(key = "description", val = "Plimsoll Covered Vault");
contractmeta!(
    key = "repository",
    val = "https://github.com/plimsoll-protocol/plimsoll-contracts"
);
/// Largest fee the vault may charge on a deposit: 1_000 bps, or 10%.
const MAX_FEE_BPS: u32 = 1_000;

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultConfig {
    pub ledger: Address,
    pub asset: Address,
    pub min_bps: u32,
    pub max_age: u64,
    pub min_tier: Tier,
    pub approver: Address,
    pub large_withdrawal_threshold: i128,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    /// Whether this vault is frozen by an admin. Absent means operating
    /// normally; the pause is per-vault and does not pause the coverage ledger.
    Paused,
    Admin,
    /// The one emergency withdrawal awaiting its time-lock. Absent means none
    /// is scheduled.
    EmergencyWithdrawal,
    Config,
    Balance(Address),
    PendingAdmin,
    WithdrawalDelay,
    PendingWithdrawal(Address),
    SlashBps,
    Slashed(BytesN<32>),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
struct PendingWithdrawal {
    amount: i128,
    available_at: u64,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum VaultError {
    InvalidAmount = 1,
    NotCovered = 2,
    InsufficientBalance = 3,
    InvalidThreshold = 4,
    NoPendingWithdrawal = 5,
    WithdrawalDelayNotElapsed = 6,
    NoPendingAdmin = 7,
    InvalidDelay = 8,
    Unauthorized = 9,
    InvalidSlashConfig = 10,
    DisputeNotConfirmed = 11,
    InvalidSlashAmount = 12,
    AlreadySlashed = 13,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Deposited {
    #[topic]
    pub from: Address,
    pub amount: i128,
    pub balance_after: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FeeSet {
    #[topic]
    pub recipient: Address,
    pub fee_bps: u32,
}

/// The part of a deposit the vault kept for the fee recipient.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FeeCharged {
    #[topic]
    pub from: Address,
    #[topic]
    pub recipient: Address,
    pub fee: i128,
    pub net: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Withdrawn {
    #[topic]
    pub to: Address,
    pub amount: i128,
    pub balance_after: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WithdrawalQueued {
    #[topic]
    pub to: Address,
    pub amount: i128,
    pub available_at: u64,
}

/// The vault admin froze this vault. Deposits and withdrawals are rejected
/// while paused; only `unpause` (also admin-gated) restores them.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Paused {
    #[topic]
    pub by: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Unpaused {
    #[topic]
    pub by: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EmergencyWithdrawalProposed {
    #[topic]
    pub owner: Address,
    #[topic]
    pub to: Address,
    pub amount: i128,
    pub unlock_at: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EmergencyWithdrawalExecuted {
    #[topic]
    pub owner: Address,
    #[topic]
    pub to: Address,
    pub amount: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EmergencyWithdrawalCancelled {
    #[topic]
    pub owner: Address,
}

/// The asset is not covered by the vault's config after a deposit that
/// succeeded, so a keeper watching this vault can restate reserves.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoverageDropped {
    #[topic]
    pub asset: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultAdminProposed {
    #[topic]
    pub new_admin: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultAdminTransferred {
    #[topic]
    pub old_admin: Address,
    #[topic]
    pub new_admin: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ThresholdsUpdated {
    pub old_min_bps: u32,
    pub old_max_age: u64,
    pub old_min_tier: Tier,
    pub new_min_bps: u32,
    pub new_max_age: u64,
    pub new_min_tier: Tier,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlashConfigSet {
    pub slash_bps: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterSlashed {
    #[topic]
    pub reporter: Address,
    #[topic]
    pub report_id: BytesN<32>,
    pub amount: i128,
    pub remaining_stake: i128,
}

#[contract]
pub struct CoveredVault;

fn admin(env: &Env) -> Address {
    env.storage()
        .instance()
        .get(&DataKey::Admin)
        .expect("admin is set in the constructor")
}

fn bump_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_THRESHOLD, INSTANCE_EXTEND_TO);
}

fn paused_flag(env: &Env) -> bool {
    env.storage()
        .instance()
        .get(&DataKey::Paused)
        .unwrap_or(false)
}

/// Reject every fund-moving call while this vault is paused. Checked after
/// caller authentication and before any other validation or storage write, so
/// callers see `Paused` as the reason.
fn require_not_paused(env: &Env) {
    if paused_flag(env) {
        panic_with_error!(env, VaultError::Paused);
    }
}

fn config(env: &Env) -> VaultConfig {
    env.storage()
        .instance()
        .get(&DataKey::Config)
        .expect("config is set in the constructor")
}

fn pending_admin(env: &Env) -> Option<Address> {
    env.storage().instance().get(&DataKey::PendingAdmin)
}

/// The coverage check `deposit` makes, with the stored config.
fn is_open(env: &Env, cfg: &VaultConfig) -> bool {
    CoverageLedgerClient::new(env, &cfg.ledger).is_covered(
        &cfg.asset,
        &cfg.min_bps,
        &cfg.max_age,
        &cfg.min_tier,
    )
}

fn balance_of(env: &Env, who: &Address) -> i128 {
    let key = DataKey::Balance(who.clone());
    let balance = env.storage().persistent().get::<_, i128>(&key);
    if balance.is_some() {
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
    }
    balance.unwrap_or(0)
}

fn lock_until(env: &Env, account: &Address) -> Option<u64> {
    let key = DataKey::Lock(account.clone());
    let until = env.storage().persistent().get::<_, u64>(&key);
    if until.is_some() {
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
    }
    until
}

/// Panic unless the coverage ledger's admin authorised the call. Stake locks
/// are a protocol-level action, so they answer to the ledger admin rather
/// than the vault's own admin.
fn require_ledger_admin(env: &Env) {
    let cfg = config(env);
    CoverageLedgerClient::new(env, &cfg.ledger)
        .admin()
        .require_auth();
}

/// Panic when `account` is inside a stake lock. Applied wherever funds leave
/// the vault.
fn require_not_locked(env: &Env, account: &Address) {
    if let Some(until) = lock_until(env, account) {
        if env.ledger().timestamp() < until {
            panic_with_error!(env, VaultError::StakeLocked);
        }
    }
}

fn withdrawal_delay(env: &Env) -> u64 {
    env.storage()
        .instance()
        .get(&DataKey::WithdrawalDelay)
        .unwrap_or(0)
}

fn pending_withdrawal(env: &Env, who: &Address) -> Option<PendingWithdrawal> {
    let key = DataKey::PendingWithdrawal(who.clone());
    let pending = env.storage().persistent().get(&key);
    if pending.is_some() {
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
    }
    pending
}

fn set_balance(env: &Env, who: &Address, amount: i128) {
    let key = DataKey::Balance(who.clone());
    if amount == 0 {
        env.storage().persistent().remove(&key);
        return;
    }
    env.storage().persistent().set(&key, &amount);
    env.storage()
        .persistent()
        .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
}

fn require_admin(env: &Env, candidate: &Address) {
    candidate.require_auth();
    if candidate != &admin(env) {
        panic_with_error!(env, VaultError::Unauthorized);
    }
}

fn slash_bps(env: &Env) -> u32 {
    env.storage()
        .instance()
        .get(&DataKey::SlashBps)
        .unwrap_or(0)
}

#[contractimpl]
#[allow(clippy::too_many_arguments)]
impl CoveredVault {
    /// Informational only. The gate still evaluates its own policy.
    pub fn health_score(env: Env) -> Option<u32> {
        let cfg = config(&env);
        let coverage =
            CoverageLedgerClient::new(&env, &cfg.ledger).coverage(&cfg.asset, &cfg.min_tier)?;
        if coverage.supply <= 0 || coverage.reserves < 0 {
            return None;
        }
        let quality = match coverage.tier {
            Tier::AuditorSigned => 100,
            Tier::IssuerSigned => 80,
            Tier::Transcribed => 60,
        };
        health::score(
            env.ledger().timestamp(),
            cfg.max_age,
            coverage.supply_timestamp,
            coverage.report_as_of,
            coverage.bps,
            quality,
        )
    }

    /// Initialises the vault.
    pub fn __constructor(
        env: Env,
        admin: Address,
        ledger: Address,
        asset: Address,
        min_bps: u32,
        max_age: u64,
        min_tier: Tier,
        approver: Address,
        large_withdrawal_threshold: i128,
    ) {
        if large_withdrawal_threshold < 0 {
            panic_with_error!(&env, VaultError::InvalidThreshold);
        }
        let cfg = VaultConfig {
            ledger,
            asset,
            min_bps,
            max_age,
            min_tier,
            approver,
            large_withdrawal_threshold,
        };
        env.storage().instance().set(&DataKey::Config, &cfg);
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage()
            .instance()
            .set(&DataKey::WithdrawalDelay, &0u64);
        bump_instance(&env);
    }

    pub fn admin(env: Env) -> Address {
        admin(&env)
    }

    /// Replace `min_bps`, `max_age`, and `min_tier` atomically. Only the
    /// stored admin may call this.
    pub fn update_thresholds(
        env: Env,
        caller: Address,
        min_bps: u32,
        max_age: u64,
        min_tier: Tier,
    ) {
        require_admin(&env, &caller);
        let mut cfg = config(&env);
        let old_min_bps = cfg.min_bps;
        let old_max_age = cfg.max_age;
        let old_min_tier = cfg.min_tier;
        cfg.min_bps = min_bps;
        cfg.max_age = max_age;
        cfg.min_tier = min_tier;
        env.storage().instance().set(&DataKey::Config, &cfg);
        bump_instance(&env);
        ThresholdsUpdated {
            old_min_bps,
            old_max_age,
            old_min_tier,
            new_min_bps: min_bps,
            new_max_age: max_age,
            new_min_tier: min_tier,
        }
        .publish(&env);
    }

    /// Set the fee taken from each deposit, in basis points, and the address
    /// that receives it. Admin-gated; at most `MAX_FEE_BPS = 1_000` (10%).
    ///
    /// # Errors
    /// * [`VaultError::InvalidFee`] when `fee_bps` is above `MAX_FEE_BPS`
    pub fn set_fee(env: Env, fee_bps: u32, recipient: Address) {
        config(&env).admin.require_auth();
        if fee_bps > MAX_FEE_BPS {
            panic_with_error!(&env, VaultError::InvalidFee);
        }
        env.storage().instance().set(&DataKey::FeeBps, &fee_bps);
        env.storage()
            .instance()
            .set(&DataKey::FeeRecipient, &recipient);
        bump_instance(&env);
        FeeSet { recipient, fee_bps }.publish(&env);
    }

    /// The fee taken from each deposit, in basis points; `0` when it was never
    /// set.
    pub fn fee_bps(env: Env) -> u32 {
        stored_fee_bps(&env)
    }

    /// The address that receives the fee, or `None` when it was never set.
    pub fn fee_recipient(env: Env) -> Option<Address> {
        stored_fee_recipient(&env)
    }

    /// Accept a deposit from `from` while coverage is open.
    pub fn deposit(env: Env, from: Address, amount: i128) -> i128 {
        from.require_auth();
        require_not_paused(&env);
        if amount <= 0 {
            panic_with_error!(&env, VaultError::InvalidAmount);
        }
        let cfg = config(&env);
        if !reserve_asset_accepted(&env, &cfg) {
            panic_with_error!(&env, VaultError::ReserveAssetNotApproved);
        }
        if !is_open(&env, &cfg) {
            panic_with_error!(&env, VaultError::NotCovered);
        }
        // The fee is rounded down, so the depositor is never charged more than
        // the stated rate, and a fee of zero keeps the pre-fee behaviour.
        let rate = stored_fee_bps(&env);
        let fee = if rate == 0 {
            0
        } else {
            amount
                .checked_mul(rate as i128)
                .unwrap_or_else(|| panic_with_error!(&env, VaultError::InvalidAmount))
                / 10_000
        };
        let recipient = stored_fee_recipient(&env);
        token::TokenClient::new(&env, &cfg.asset).transfer(
            &from,
            env.current_contract_address(),
            &amount,
        );
        if fee > 0 {
            let recipient = recipient
                .clone()
                .unwrap_or_else(|| unreachable!("a fee rate implies a recipient"));
            token::TokenClient::new(&env, &cfg.asset).transfer(
                &env.current_contract_address(),
                &recipient,
                &fee,
            );
        }
        let net = amount - fee;
        let new_balance = balance_of(&env, &from)
            .checked_add(net)
            .unwrap_or_else(|| panic_with_error!(&env, VaultError::InvalidAmount));
        set_balance(&env, &from, new_balance);
        bump_instance(&env);
        Deposited {
            from: from.clone(),
            amount,
            balance_after,
        }
        .publish(&env);
        record_reserve_snapshot(&env, &cfg);
        if let (true, Some(recipient)) = (fee > 0, recipient) {
            FeeCharged {
                from: from.clone(),
                recipient,
                fee,
                net,
            }
            .publish(&env);
        }
        // Ask again now that the deposit is in the books. A deposit writes no
        // figure `is_covered` reads, so a ledger that behaves as SPEC.md says
        // answers as it did at the gate; this fires only when the answer moves
        // between the two reads, which is what a keeper needs to hear about.
        if !is_open(&env, &cfg) {
            CoverageDropped { asset: cfg.asset }.publish(&env);
        }
        // Keep the floor marker current when a deposit can move it: either
        // the floor is stricter than the gate just passed, or the asset was
        // already marked at-risk. The default floor equals `min_bps`, so a
        // healthy vault costs no extra ledger call here.
        if marked_at_risk(&env) || coverage_floor(&env, &cfg) > cfg.min_bps {
            refresh_at_risk(&env, &cfg);
        }
        new_balance
    }

    /// Withdraw `amount` from the caller's vault balance immediately. Never
    /// blocked by coverage — users can always exit regardless of status.
    pub fn withdraw(env: Env, to: Address, amount: i128) -> i128 {
        to.require_auth();
        require_not_paused(&env);
        if amount <= 0 {
            panic_with_error!(&env, VaultError::InvalidAmount);
        }
        require_not_locked(&env, &to);
        let cfg = config(&env);
        let current = balance_of(&env, &to);
        if amount > current {
            panic_with_error!(&env, VaultError::InsufficientBalance);
        }
        if amount > cfg.large_withdrawal_threshold {
            cfg.approver.require_auth();
        }
        // Checks-effects-interactions: decrement the internal balance before
        // the token transfer, so a re-entrant SAC callback cannot observe the
        // pre-withdrawal balance.
        let new_balance = current - amount;
        set_balance(&env, &to, new_balance);
        token::TokenClient::new(&env, &cfg.asset).transfer(
            &env.current_contract_address(),
            &to,
            &amount,
        );
        bump_instance(&env);
        Withdrawn {
            to,
            amount,
            balance_after: new_balance,
        }
        .publish(&env);
        new_balance
    }

    /// Queue a withdrawal for execution after the configured delay.
    pub fn request_withdraw(env: Env, to: Address, amount: i128) -> u64 {
        to.require_auth();
        if amount <= 0 {
            panic_with_error!(&env, VaultError::InvalidAmount);
        }
        let cfg = config(&env);
        let current = balance_of(&env, &to);
        if amount > current {
            panic_with_error!(&env, VaultError::InsufficientBalance);
        }
        if amount > cfg.large_withdrawal_threshold {
            cfg.approver.require_auth();
        }
        let available_at = match env.ledger().timestamp().checked_add(withdrawal_delay(&env)) {
            Some(available_at) => available_at,
            None => panic_with_error!(&env, VaultError::InvalidDelay),
        };
        let key = DataKey::PendingWithdrawal(to.clone());
        env.storage().persistent().set(
            &key,
            &PendingWithdrawal {
                amount,
                available_at,
            },
        );
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        bump_instance(&env);
        WithdrawalQueued {
            to,
            amount,
            available_at,
        }
        .publish(&env);
        available_at
    }

    /// Execute a queued withdrawal once its delay has elapsed.
    pub fn execute_withdraw(env: Env, to: Address) -> i128 {
        to.require_auth();
        require_not_paused(&env);
        require_not_locked(&env, &to);
        let pending = match pending_withdrawal(&env, &to) {
            Some(pending) => pending,
            None => panic_with_error!(&env, VaultError::NoPendingWithdrawal),
        };
        if env.ledger().timestamp() < pending.available_at {
            panic_with_error!(&env, VaultError::WithdrawalDelayNotElapsed);
        }
        let balance = balance_of(&env, &to);
        if pending.amount > balance {
            panic_with_error!(&env, VaultError::InsufficientBalance);
        }
        let balance_after = balance - pending.amount;
        env.storage()
            .persistent()
            .remove(&DataKey::PendingWithdrawal(to.clone()));
        set_balance(&env, &to, balance_after);
        let cfg = config(&env);
        token::TokenClient::new(&env, &cfg.asset).transfer(
            &env.current_contract_address(),
            &to,
            &pending.amount,
        );
        bump_instance(&env);
        Withdrawn {
            to,
            amount: pending.amount,
            balance_after,
        }
        .publish(&env);
        new_balance
    }

    pub fn set_withdrawal_delay(env: Env, delay_seconds: u64) {
        admin(&env).require_auth();
        if env
            .ledger()
            .timestamp()
            .checked_add(delay_seconds)
            .is_none()
        {
            panic_with_error!(&env, VaultError::InvalidDelay);
        }
        env.storage()
            .instance()
            .set(&DataKey::WithdrawalDelay, &delay_seconds);
        bump_instance(&env);
    }

    pub fn withdrawal_delay_seconds(env: Env) -> u64 {
        withdrawal_delay(&env)
    }

    pub fn balance(env: Env, of: Address) -> i128 {
        balance_of(&env, &of)
    }

    /// The vault's actual on-chain token balance, read straight from the
    /// asset's SAC rather than the internally tracked per-depositor sum.
    pub fn get_balance(env: Env) -> i128 {
        let cfg = config(&env);
        token::TokenClient::new(&env, &cfg.asset).balance(&env.current_contract_address())
    }

    pub fn config(env: Env) -> VaultConfig {
        config(&env)
    }

    /// Return `true` when a positive deposit would pass the denomination
    /// whitelist and the coverage gate right now.
    pub fn can_deposit(env: Env) -> bool {
        let cfg = config(&env);
        reserve_asset_accepted(&env, &cfg) && is_open(&env, &cfg)
    }

    /// Approve or remove `asset` as a reserve denomination. Admin only.
    /// Setting the state it already has is a no-op; returns whether the
    /// set changed. Approval alone does not gate deposits: see
    /// [`CoveredVault::set_reserve_whitelist_enabled`]. Removal never
    /// affects existing balances or withdrawals.
    pub fn set_approved_reserve(env: Env, asset: Address, approved: bool) -> bool {
        admin(&env).require_auth();
        if is_approved_reserve(&env, &asset) == approved {
            return false;
        }
        let key = DataKey::ApprovedReserve(asset.clone());
        if approved {
            env.storage().persistent().set(&key, &true);
            env.storage()
                .persistent()
                .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        } else {
            env.storage().persistent().remove(&key);
        }
        bump_instance(&env);
        ReserveApprovalChanged { asset, approved }.publish(&env);
        true
    }

    /// Whether `asset` is an approved reserve denomination, regardless of
    /// whether the whitelist currently gates deposits.
    pub fn is_approved_reserve(env: Env, asset: Address) -> bool {
        is_approved_reserve(&env, &asset)
    }

    /// Turn the reserve denomination whitelist on or off. Admin only. It is
    /// off by default, including on vaults deployed before it existed, so
    /// enabling it is the deliberate step that starts refusing deposits of
    /// an unapproved configured asset with
    /// [`VaultError::ReserveAssetNotApproved`].
    pub fn set_reserve_whitelist_enabled(env: Env, enabled: bool) {
        admin(&env).require_auth();
        env.storage()
            .instance()
            .set(&DataKey::ReserveWhitelistEnabled, &enabled);
        bump_instance(&env);
        ReserveWhitelistToggled { enabled }.publish(&env);
    }

    pub fn reserve_whitelist_enabled(env: Env) -> bool {
        reserve_whitelist_enabled(&env)
    }

    /// Record a reserve snapshot of the vault's current token balance.
    /// Admin only, so the bounded ring cannot be churned by anyone else;
    /// deposits and withdrawals record one automatically.
    pub fn record_reserve_snapshot(env: Env) -> ReserveSnapshot {
        admin(&env).require_auth();
        let snapshot = record_reserve_snapshot(&env, &config(&env));
        bump_instance(&env);
        snapshot
    }

    /// The reserve snapshot recorded at or before `ledger`, or `None` when
    /// the ring holds nothing that old. Soroban cannot reconstruct state at
    /// a past ledger, so this answers only from snapshots recorded since
    /// this feature was deployed, at most `MAX_RESERVE_SNAPSHOTS` of them;
    /// older history lives in events, off-chain.
    pub fn reserve_snapshot_at(env: Env, ledger: u32) -> Option<ReserveSnapshot> {
        let mut best: Option<ReserveSnapshot> = None;
        for entry in read_reserve_snapshots(&env).iter() {
            if entry.ledger <= ledger
                && best
                    .as_ref()
                    .is_none_or(|current| entry.ledger >= current.ledger)
            {
                best = Some(entry);
            }
        }
        best
    }

    pub fn latest_reserve_snapshot(env: Env) -> Option<ReserveSnapshot> {
        read_reserve_snapshots(&env).last()
    }

    /// Every retained reserve snapshot, oldest first.
    pub fn reserve_snapshots(env: Env) -> Vec<ReserveSnapshot> {
        read_reserve_snapshots(&env)
    }

    /// Audit entries from sequence `start`, oldest first, at most 50 per call.
    pub fn get_audit_log(env: Env, start: u64, limit: u32) -> soroban_sdk::Vec<AuditEntry> {
        audit::page(&env, start, limit)
    }

    /// Number of audit entries written so far.
    pub fn audit_log_count(env: Env) -> u64 {
        audit::count(&env)
    }

    /// Set the minimum coverage ratio (bps) the asset must maintain to stay
    /// healthy. A value of zero is rejected; the floor is always positive.
    /// Changing the floor affects the next `sync_at_risk` call, not past
    /// events or deposit results.
    pub fn set_coverage_floor(env: Env, floor_bps: u32) {
        admin(&env).require_auth();
        if floor_bps == 0 {
            panic_with_error!(&env, VaultError::InvalidCoverageFloor);
        }
        let cfg = config(&env);
        let old_floor_bps = coverage_floor(&env, &cfg);
        env.storage()
            .instance()
            .set(&DataKey::CoverageFloor, &floor_bps);
        bump_instance(&env);
        CoverageFloorUpdated {
            old_floor_bps,
            new_floor_bps: floor_bps,
        }
        .publish(&env);
    }

    /// The coverage floor in bps. Defaults to the deposit gate's `min_bps`
    /// until an admin sets a separate floor.
    pub fn coverage_floor_bps(env: Env) -> u32 {
        coverage_floor(&env, &config(&env))
    }

    /// Whether the asset is currently marked at-risk. The marker changes only
    /// through `sync_at_risk`, so it is an on-chain state a keeper or UI can
    /// read without calling the ledger.
    pub fn is_at_risk(env: Env) -> bool {
        marked_at_risk(&env)
    }

    /// Permissionless keeper hook: evaluate the asset's current coverage
    /// against the configured floor, mark it at-risk when coverage is below
    /// the floor (or missing), and clear the marker when coverage recovers.
    /// Returns the resulting at-risk state. Emits `asset_at_risk` or
    /// `asset_recovered` only on a change of state.
    pub fn sync_at_risk(env: Env) -> bool {
        let cfg = config(&env);
        bump_instance(&env);
        refresh_at_risk(&env, &cfg)
    }

    pub fn version(_env: Env) -> u32 {
        VERSION
    }

    /// Pure view returning the coverage bps if `proposed_reserve` were added
    /// to current reserves against the current on-chain supply, without
    /// modifying vault state.
    pub fn simulate_coverage(env: Env, proposed_reserve: i128) -> u128 {
        let cfg = config(&env);
        let ledger = CoverageLedgerClient::new(&env, &cfg.ledger);
        let supply = match ledger.get_supply(&cfg.asset) {
            Some(supply) => supply.amount,
            None => return u32::MAX as u128,
        };
        let current_reserves = ledger
            .coverage(&cfg.asset, &Tier::Transcribed)
            .map(|c| c.reserves)
            .unwrap_or(0);
        let new_reserves = current_reserves.saturating_add(proposed_reserve);
        coverage_bps(new_reserves, supply) as u128
    }

    pub fn pending_admin(env: Env) -> Option<Address> {
        pending_admin(&env)
    }

    pub fn propose_admin(env: Env, new_admin: Address) {
        admin(&env).require_auth();
        env.storage()
            .instance()
            .set(&DataKey::PendingAdmin, &new_admin);
        bump_instance(&env);
        audit::record(&env, AuditAction::AdminProposed, &admin(&env), 0);
        VaultAdminProposed { new_admin }.publish(&env);
    }

    /// Accept a pending admin proposal, transferring the admin role.
    pub fn accept_admin(env: Env) {
        let new_admin = match pending_admin(&env) {
            Some(new_admin) => new_admin,
            None => panic_with_error!(&env, VaultError::NoPendingAdmin),
        };
        new_admin.require_auth();
        let old_admin = admin(&env);
        env.storage().instance().set(&DataKey::Admin, &new_admin);
        let mut cfg = config(&env);
        cfg.admin = new_admin.clone();
        env.storage().instance().set(&DataKey::Config, &cfg);
        env.storage().instance().remove(&DataKey::PendingAdmin);
        bump_instance(&env);
        audit::record(&env, AuditAction::AdminTransferred, &new_admin, 0);
        VaultAdminTransferred {
            old_admin,
            new_admin,
        }
        .publish(&env);
    }

    /// Alias of `propose_admin` kept for clients that use the vault-qualified name.
    pub fn propose_vault_admin(env: Env, new_admin: Address) {
        Self::propose_admin(env, new_admin);
    }

    /// Alias of `accept_admin` kept for clients that use the vault-qualified name.
    pub fn accept_vault_admin(env: Env) {
        Self::accept_admin(env);
    }

    /// Alias of `pending_admin` kept for clients that use the vault-qualified name.
    pub fn pending_vault_admin(env: Env) -> Option<Address> {
        pending_admin(&env)
    }

    /// Configure the fraction of a reporter's tracked stake slashed after a
    /// confirmed dispute, in basis points (1..=10_000).
    pub fn set_slash_config(env: Env, slash_bps: u32) {
        admin(&env).require_auth();
        if slash_bps == 0 || slash_bps > BPS_DENOMINATOR as u32 {
            panic_with_error!(&env, VaultError::InvalidSlashConfig);
        }
        env.storage().instance().set(&DataKey::SlashBps, &slash_bps);
        bump_instance(&env);
        SlashConfigSet { slash_bps }.publish(&env);
    }

    /// The configured slash fraction in basis points, or `0` when unset.
    pub fn get_slash_bps(env: Env) -> u32 {
        slash_bps(&env)
    }

    /// Slash a reporter's registry-tracked stake after their report's dispute
    /// has reached the registry's rejection quorum. Only the vault admin may
    /// call this, and each report id can be slashed once.
    pub fn slash_reporter(env: Env, reporter: Address, report_id: BytesN<32>) -> i128 {
        admin(&env).require_auth();
        let bps = slash_bps(&env);
        if bps == 0 {
            panic_with_error!(&env, VaultError::InvalidSlashConfig);
        }
        let slashed_key = DataKey::Slashed(report_id.clone());
        if env.storage().persistent().has(&slashed_key) {
            panic_with_error!(&env, VaultError::AlreadySlashed);
        }
        let cfg = config(&env);
        let registry_id = CoverageLedgerClient::new(&env, &cfg.ledger).registry();
        let registry = RegistryClient::new(&env, &registry_id);
        if !registry.dispute_confirmed(&report_id) {
            panic_with_error!(&env, VaultError::DisputeNotConfirmed);
        }
        let stake = registry.stake_of(&reporter);
        let amount = stake
            .checked_mul(bps as i128)
            .unwrap_or_else(|| panic_with_error!(&env, VaultError::InvalidSlashAmount))
            / BPS_DENOMINATOR;
        if amount <= 0 {
            panic_with_error!(&env, VaultError::InvalidSlashAmount);
        }
        let remaining_stake =
            registry.slash_stake(&env.current_contract_address(), &reporter, &amount);
        env.storage().persistent().set(&slashed_key, &true);
        env.storage().persistent().extend_ttl(
            &slashed_key,
            PERSISTENT_THRESHOLD,
            PERSISTENT_EXTEND_TO,
        );
        bump_instance(&env);
        ReporterSlashed {
            reporter,
            report_id,
            amount,
            remaining_stake,
        }
        .publish(&env);
        remaining_stake
    }
}

#[cfg(test)]
mod test;
