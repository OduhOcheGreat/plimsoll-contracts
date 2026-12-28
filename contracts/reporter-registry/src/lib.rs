//! Reporter registry: decides which addresses may post reserve reports and
//! supply snapshots to the coverage ledger, and in which role.
#![no_std]

use plimsoll_types::{
    PendingReporter, PendingUpgrade, ReporterEntry, ReporterInfo, ReporterMetadata, Role,
    DEFAULT_MAX_REPORTERS_PER_ASSET, INSTANCE_EXTEND_TO, INSTANCE_THRESHOLD, PERSISTENT_EXTEND_TO,
    PERSISTENT_THRESHOLD, UPGRADE_DELAY_LEDGERS,
};
use plimsoll_types::RegistryRole;
use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, panic_with_error,
    token::TokenClient, Address, Bytes, BytesN, ContractExecutable, Env, String, Symbol,
};

const MAX_NAME_LEN: u32 = 64;
const MAX_WEBSITE_URI_LEN: u32 = 256;
const MAX_CONTACT_HASH_LEN: u32 = 64;
/// Holding period (in seconds) within which distinct watcher disputes accrue
/// toward `dispute_quorum` (24 hours).
pub const DISPUTE_HOLDING_PERIOD_SECS: u64 = 86_400;
/// Most category tags a reporter may self-assign at once.
const MAX_TAGS: u32 = 5;

/// Contract version. Increment on every behavioural change.
const VERSION: u32 = 1;

// Contract metadata for `stellar contract info meta`
contractmeta!(key = "description", val = "Plimsoll Reporter Registry");
contractmeta!(
    key = "repository",
    val = "https://github.com/plimsoll-protocol/plimsoll-contracts"
);

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Admin,
    StakeAsset,
    MinStakeStroops,
    Reporter(Address),
    /// Every registered reporter, in the order they were first indexed.
    ReporterIndex,
    /// Unix-timestamp at which the reporter's registration expires.
    Expiry(Address),
    Metadata(Address),
    /// SHA-256 of the metadata document a reporter pins on IPFS.
    MetadataHash(Address),
    Stake(Address),
    PendingReporter(Address),
    PendingUpgrade,
    AccessRole(Address),
    MaxReporters,
    DisputeQuorum,
    Dispute(BytesN<32>),
    PendingReporter(Address),
    /// A reporter's self-assigned category tags.
    Tags(Address),
    /// Reverse index: reporters currently holding a given category tag.
    Category(Symbol),
    /// The coverage-ledger contract trusted for reputation reporting.
    Ledger,
    /// A reporter's reputation score.
    Score(Address),
    /// A reporter's on-chain display name.
    DisplayName(Address),
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum DisputeStatus {
    Held = 1,
    Rejected = 2,
}

/// An open governance vote to admit `candidate` as a registry admin.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdminProposal {
    pub proposer: Address,
    pub candidate: Address,
    pub votes: Vec<Address>,
    pub created_at_ledger: u32,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum RegistryError {
    ReporterNotFound = 1,
    InvalidName = 2,
    UpgradeNotProposed = 3,
    UpgradeDelayNotElapsed = 4,
    InvalidMetadata = 5,
    InvalidStakeAmount = 6,
    ReporterAlreadyRegistered = 7,
    InvalidMetadata = 8,
    InvalidQuorum = 9,
    DuplicateDispute = 10,
    DisputeAlreadyRejected = 11,
    HoldingPeriodElapsed = 12,
    InvalidConfirmWindow = 13,
    PendingRegistrationNotFound = 14,
    RegistrationExpired = 15,
    InvalidMaxReporters = 16,
    EmptyBatch = 17,
    TooManyTags = 18,
    UntrustedLedger = 19,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterExpirySet {
    #[topic]
    pub reporter: Address,
    pub expires_at: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterSet {
    #[topic]
    pub reporter: Address,
    pub role: Role,
    pub name: String,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterMetadataUpdated {
    #[topic]
    pub reporter: Address,
    pub name: Option<Symbol>,
    pub website_uri: Option<String>,
    pub contact_hash: Option<Bytes>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterMetadataHashSet {
    #[topic]
    pub reporter: Address,
    pub metadata_hash: Option<BytesN<32>>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterRevoked {
    #[topic]
    pub reporter: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterIdentityTransferred {
    #[topic]
    pub from: Address,
    #[topic]
    pub to: Address,
    pub stake: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StakeRequirementSet {
    #[topic]
    pub stake_asset: Address,
    pub min_stake_stroops: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StakeChanged {
    #[topic]
    pub reporter: Address,
    pub old_stake: i128,
    pub new_stake: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceiptMinted {
    #[topic]
    pub reporter: Address,
    pub amount: i128,
    pub balance: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceiptBurned {
    #[topic]
    pub reporter: Address,
    pub amount: i128,
    pub balance: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdminTransferred {
    #[topic]
    pub new_admin: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpgradeProposed {
    #[topic]
    pub wasm_hash: BytesN<32>,
    pub executable_at_ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpgradeExecuted {
    #[topic]
    pub wasm_hash: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpgradeCancelled {
    #[topic]
    pub wasm_hash: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdminActionProposed {
    #[topic]
    pub action_id: u64,
    pub executable_at_ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoleRevoked {
    #[topic]
    pub assignee: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisputeQuorumSet {
    pub quorum: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReportDisputed {
    #[topic]
    pub report_id: BytesN<32>,
    pub watcher: Address,
    pub dispute_count: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReportRejected {
    #[topic]
    pub report_id: BytesN<32>,
    pub dispute_count: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterEndorsed {
    #[topic]
    pub applicant: Address,
    #[topic]
    pub endorser: Address,
    pub endorsement_count: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InactivityPolicySet {
    pub threshold_secs: u64,
    pub warning_secs: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndorsementWithdrawn {
    #[topic]
    pub applicant: Address,
    #[topic]
    pub endorser: Address,
    pub endorsement_count: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterInactivityWarning {
    #[topic]
    pub reporter: Address,
    pub last_active_at: u64,
    pub suspend_at: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterInactivitySuspended {
    #[topic]
    pub reporter: Address,
    pub last_active_at: u64,
    pub suspended_at: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndorsementThresholdSet {
    #[topic]
    pub threshold: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterActivityRecorded {
    #[topic]
    pub reporter: Address,
    pub last_active_at: u64,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum InactivityStatus {
    Active = 0,
    Warning = 1,
    Suspended = 2,
}

#[contract]
pub struct ReporterRegistry;

fn admin_vote_quorum(env: &Env) -> u32 {
    env.storage()
        .instance()
        .get(&DataKey::AdminVoteQuorum)
        .unwrap_or(1)
}

fn reporter_is_active(env: &Env, reporter: &Address) -> bool {
    if !env
        .storage()
        .persistent()
        .has(&DataKey::Reporter(reporter.clone()))
    {
        return false;
    }
    if let Some(expires_at) = env
        .storage()
        .persistent()
        .get::<_, u64>(&DataKey::Expiry(reporter.clone()))
    {
        return env.ledger().timestamp() < expires_at;
    }
    true
}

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

fn pending(env: &Env) -> Option<PendingUpgrade> {
    env.storage().instance().get(&DataKey::PendingUpgrade)
}

/// Addresses with a live registration, in the order they were first indexed.
/// Reading an existing index extends its TTL like `get_reporter`.
fn read_index(env: &Env) -> Vec<Address> {
    let key = DataKey::ReporterIndex;
    let index = env.storage().persistent().get::<_, Vec<Address>>(&key);
    if index.is_some() {
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
    }
    index.unwrap_or_else(|| Vec::new(env))
}

/// Store the index, or remove it when the last reporter is revoked so an empty
/// registry leaves nothing behind.
fn write_index(env: &Env, index: &Vec<Address>) {
    let key = DataKey::ReporterIndex;
    if index.is_empty() {
        env.storage().persistent().remove(&key);
        return;
    }
    env.storage().persistent().set(&key, index);
    env.storage()
        .persistent()
        .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
}

fn index_add(env: &Env, reporter: &Address) {
    let mut index = reporters(env);
    if !index.contains(reporter) {
        index.push_back(reporter.clone());
        write_reporters(env, &index);
    }
}

fn index_remove(env: &Env, reporter: &Address) {
    let mut index = reporters(env);
    if let Some(position) = index.first_index_of(reporter) {
        index.remove(position);
        write_reporters(env, &index);
    }
}

fn meets_minimum_stake(env: &Env, reporter: &Address) -> bool {
    let minimum = env
        .storage()
        .instance()
        .get::<_, i128>(&DataKey::MinStakeStroops)
        .unwrap_or(0);
    if minimum == 0 {
        return true;
    }
    let asset = match env
        .storage()
        .instance()
        .get::<_, Address>(&DataKey::StakeAsset)
    {
        Some(asset) => asset,
        None => return false,
    };
    TokenClient::new(env, &asset).balance(reporter) >= minimum
}

/// The admin's per-asset reporter cap, or `DEFAULT_MAX_REPORTERS_PER_ASSET`
/// while it has not been set.
fn configured_max_reporters(env: &Env) -> u32 {
    env.storage()
        .instance()
        .get(&DataKey::MaxReporters)
        .unwrap_or(DEFAULT_MAX_REPORTERS_PER_ASSET)
}

fn inactivity_threshold_secs(env: &Env) -> u64 {
    env.storage()
        .instance()
        .get(&DataKey::InactivityThreshold)
        .unwrap_or(0)
}

fn inactivity_warning_secs(env: &Env) -> u64 {
    env.storage()
        .instance()
        .get(&DataKey::InactivityWarning)
        .unwrap_or(0)
}

fn read_last_activity(env: &Env, reporter: &Address) -> Option<u64> {
    let key = DataKey::LastActivity(reporter.clone());
    let at = env.storage().persistent().get::<_, u64>(&key);
    if at.is_some() {
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
    }
    at
}

/// Record `reporter` as active now and clear any warning or inactivity
/// suspension left from an earlier idle period.
fn touch_reporter_activity(env: &Env, reporter: &Address) {
    let key = DataKey::LastActivity(reporter.clone());
    env.storage()
        .persistent()
        .set(&key, &env.ledger().timestamp());
    env.storage()
        .persistent()
        .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
    env.storage()
        .persistent()
        .remove(&DataKey::InactivityWarned(reporter.clone()));
    env.storage()
        .persistent()
        .remove(&DataKey::InactivitySuspended(reporter.clone()));
}

/// A reporter's last activity, falling back to `added_at` for a reporter
/// registered before activity tracking existed.
fn last_activity_for(env: &Env, reporter: &Address) -> u64 {
    if let Some(at) = read_last_activity(env, reporter) {
        return at;
    }
    env.storage()
        .persistent()
        .get::<_, ReporterInfo>(&DataKey::Reporter(reporter.clone()))
        .map(|info| info.added_at)
        .unwrap_or(0)
}

fn require_registered(env: &Env, reporter: &Address) {
    if !env
        .storage()
        .persistent()
        .has(&DataKey::Reporter(reporter.clone()))
    {
        panic_with_error!(env, RegistryError::ReporterNotFound);
    }
}

/// Remove every entry that hangs off a reporter's registration and emit the
/// events `revoke` documents. Caller checks auth and registration.
fn deregister_one(env: &Env, reporter: Address) {
    env.storage()
        .persistent()
        .remove(&DataKey::Reporter(reporter.clone()));
    env.storage()
        .persistent()
        .remove(&DataKey::Metadata(reporter.clone()));
    env.storage()
        .persistent()
        .remove(&DataKey::DisplayName(reporter.clone()));
    env.storage()
        .persistent()
        .remove(&DataKey::PendingReporter(reporter.clone()));
    env.storage()
        .persistent()
        .remove(&DataKey::Expiry(reporter.clone()));
    if let Some(tags) = env
        .storage()
        .persistent()
        .get::<_, Vec<Symbol>>(&DataKey::Tags(reporter.clone()))
    {
        for tag in tags.iter() {
            remove_from_category(env, &tag, &reporter);
        }
    }
    env.storage()
        .persistent()
        .remove(&DataKey::Tags(reporter.clone()));
    let stake_key = DataKey::Stake(reporter.clone());
    if let Some(old_stake) = env.storage().persistent().get::<_, i128>(&stake_key) {
        env.storage().persistent().remove(&stake_key);
        if old_stake > 0 {
            StakeChanged {
                reporter: reporter.clone(),
                old_stake,
                new_stake: 0,
            }
            .publish(env);
        }
    }
    index_remove(env, &reporter);
    bump_instance(env);
    ReporterRevoked { reporter }.publish(env);
}

fn apply_top_up_stake(env: &Env, reporter: Address, amount: i128) -> i128 {
    require_registered(env, &reporter);
    if amount <= 0 {
        panic_with_error!(env, RegistryError::InvalidStakeAmount);
    }
    let old_stake = read_stake(env, &reporter);
    let new_stake = old_stake
        .checked_add(amount)
        .unwrap_or_else(|| panic_with_error!(env, RegistryError::InvalidStakeAmount));
    write_stake(env, &reporter, old_stake, new_stake);
    new_stake
}

fn apply_reduce_stake(env: &Env, reporter: Address, amount: i128) -> i128 {
    require_registered(env, &reporter);
    if amount <= 0 {
        panic_with_error!(env, RegistryError::InvalidStakeAmount);
    }
    let old_stake = read_stake(env, &reporter);
    if amount > old_stake {
        panic_with_error!(env, RegistryError::InsufficientStake);
    }
    .publish(env);
    settle_receipt(env, reporter, new_stake);
}

fn require_valid_name(env: &Env, name: &String) {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        panic_with_error!(env, RegistryError::InvalidName);
    }
}

/// Add a reporter, or change an existing reporter's role and name.
fn write_reporter(env: &Env, reporter: &Address, role: Role, name: &String) {
    let key = DataKey::Reporter(reporter.clone());
    // Whitelist mode gates new registrations only: an existing reporter's
    // role or name can still be corrected. Gating here rather than in
    // `set_reporter` keeps `batch_register` from registering past the
    // whitelist, since both write through this function.
    if !env.storage().persistent().has(&key)
        && whitelist_mode_enabled(env)
        && !is_whitelisted_inner(env, reporter)
    {
        panic_with_error!(env, RegistryError::NotWhitelisted);
    }
    // A ban outranks the whitelist and applies to an existing entry too: a
    // banned address must not keep a registration by being updated.
    if banned(env, reporter) {
        panic_with_error!(env, RegistryError::ReporterBanned);
    }
    let added_at = env
        .storage()
        .persistent()
        .get::<_, ReporterInfo>(&key)
        .map(|existing| existing.added_at)
        .unwrap_or_else(|| env.ledger().timestamp());
    let info = ReporterInfo {
        role,
        name: name.clone(),
        added_at,
    };
    env.storage().persistent().set(&key, &info);
    env.storage()
        .persistent()
        .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
    // Indexing on every call, not only for new reporters, lets the admin add
    // reporters registered before the index existed by re-setting them.
    index_add(env, reporter);
    ReporterSet {
        reporter: reporter.clone(),
        role,
        name: name.clone(),
    }
    .publish(env);
}

/// Remove one reporter's entries and publish its events. The caller checks
/// the admin authority.
fn deregister_one(env: &Env, reporter: Address) {
    env.storage()
        .persistent()
        .remove(&DataKey::Reporter(reporter.clone()));
    env.storage()
        .persistent()
        .remove(&DataKey::Metadata(reporter.clone()));
    env.storage()
        .persistent()
        .remove(&DataKey::Expiry(reporter.clone()));
    env.storage()
        .persistent()
        .remove(&DataKey::PendingReporter(reporter.clone()));
    env.storage()
        .persistent()
        .remove(&DataKey::ReporterDisplayName(reporter.clone()));

    let tag_key = DataKey::Tags(reporter.clone());
    if let Some(tags) = env.storage().persistent().get::<_, Vec<Symbol>>(&tag_key) {
        for tag in tags.iter() {
            remove_from_category(env, &tag, &reporter);
        }
        env.storage().persistent().remove(&tag_key);
    }

    let stake_key = DataKey::Stake(reporter.clone());
    if let Some(old_stake) = env.storage().persistent().get::<_, i128>(&stake_key) {
        env.storage().persistent().remove(&stake_key);
        if old_stake > 0 {
            StakeChanged {
                reporter: reporter.clone(),
                old_stake,
                new_stake: 0,
            }
            .publish(env);
        }
    }

    index_remove(env, &reporter);
    bump_instance(env);
    ReporterRevoked { reporter }.publish(env);
}

#[contractimpl]
impl ReporterRegistry {
    pub fn __constructor(env: Env, admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &admin);
        bump_instance(&env);
    }

    pub fn admin(env: Env) -> Address {
        admin(&env)
    }

    /// The contract version, raised on every behavioural change.
    pub fn version(_env: Env) -> u32 {
        VERSION
    }

    /// Configure the native XLM Stellar Asset Contract and the minimum balance
    /// a reporter must hold. Non-negative, in stroops.
    pub fn set_stake_requirement(env: Env, stake_asset: Address, min_stake_stroops: i128) {
        admin(&env).require_auth();
        apply_set_stake_requirement(&env, stake_asset, min_stake_stroops);
    }

    pub fn min_stake_stroops(env: Env) -> i128 {
        env.storage()
            .instance()
            .get(&DataKey::MinStakeStroops)
            .unwrap_or(0)
    }

    pub fn has_minimum_stake(env: Env, reporter: Address) -> bool {
        meets_minimum_stake(&env, &reporter)
    }

    /// Let an address register itself as a `SupplyPoster`. Requires the
    /// reporter's auth and the configured minimum XLM balance.
    pub fn register_reporter(env: Env, reporter: Address, name: String) {
        reporter.require_auth();
        require_valid_name(&env, &name);
        if env
            .storage()
            .persistent()
            .has(&DataKey::Reporter(reporter.clone()))
        {
            panic_with_error!(&env, RegistryError::ReporterAlreadyRegistered);
        }
        if !meets_minimum_stake(&env, &reporter) {
            panic_with_error!(&env, RegistryError::InsufficientStake);
        }
        write_reporter(&env, &reporter, Role::SupplyPoster, &name);
        bump_instance(&env);
    }

    /// Add a reporter, or change an existing reporter's role and name. Requires
    /// admin auth. An existing reporter keeps its `added_at` and index position.
    pub fn set_reporter(env: Env, reporter: Address, role: Role, name: String) {
        admin(&env).require_auth();
        require_valid_name(&env, &name);
        write_reporter(&env, &reporter, role, &name);
        index_add(&env, &reporter);
        bump_instance(&env);
    }

    /// Add or change many reporters in one transaction. Every entry is
    /// validated before the first one is written.
    pub fn batch_register(env: Env, reporters: Vec<ReporterEntry>) {
        admin(&env).require_auth();
        if reporters.is_empty() {
            panic_with_error!(&env, RegistryError::EmptyBatch);
        }
        for entry in reporters.iter() {
            require_valid_name(&env, &entry.name);
        }
        for entry in reporters.iter() {
            write_reporter(&env, &entry.reporter, entry.role, &entry.name);
            index_add(&env, &entry.reporter);
        }
        bump_instance(&env);
    }

    /// Create a pending reporter registration that the reporter must confirm
    /// within `confirm_window_ledgers` before becoming active.
    pub fn propose_registration(
        env: Env,
        reporter: Address,
        role: Role,
        name: String,
        confirm_window_ledgers: u32,
    ) {
        admin(&env).require_auth();
        require_valid_name(&env, &name);
        if confirm_window_ledgers == 0 {
            panic_with_error!(&env, RegistryError::InvalidConfirmWindow);
        }
        let expires_at_ledger = env
            .ledger()
            .sequence()
            .saturating_add(confirm_window_ledgers);
        let key = DataKey::PendingReporter(reporter.clone());
        let entry = PendingReporter {
            role,
            name: name.clone(),
            expires_at_ledger,
        };
        env.storage().persistent().set(&key, &entry);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        bump_instance(&env);
        ReporterRegistrationProposed {
            reporter,
            role,
            name,
            expires_at_ledger,
        }
        .publish(&env);
    }

    /// Confirm a pending reporter registration.
    pub fn confirm_registration(env: Env, reporter: Address) {
        reporter.require_auth();
        let pending_key = DataKey::PendingReporter(reporter.clone());
        let pending = env
            .storage()
            .persistent()
            .get::<_, PendingReporter>(&pending_key)
            .unwrap_or_else(|| panic_with_error!(&env, RegistryError::PendingRegistrationNotFound));
        if env.ledger().sequence() > pending.expires_at_ledger {
            panic_with_error!(&env, RegistryError::RegistrationExpired);
        }
        let threshold = endorsement_threshold_value(&env);
        if threshold > 0 && Self::endorsement_count(env.clone(), reporter.clone()) < threshold {
            panic_with_error!(&env, RegistryError::InsufficientEndorsements);
        }
        env.storage().persistent().remove(&pending_key);

        let key = DataKey::Reporter(reporter.clone());
        if env.storage().persistent().has(&key) {
            panic_with_error!(&env, RegistryError::ReporterAlreadyRegistered);
        }
        if !meets_minimum_stake(&env, &reporter) {
            panic_with_error!(&env, RegistryError::InsufficientStake);
        }
        let info = ReporterInfo {
            role: Role::SupplyPoster,
            name: name.clone(),
            added_at: env.ledger().timestamp(),
        };
        env.storage().persistent().set(&key, &info);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        // A role or name change for an existing reporter is not a new entry.
        index_add(&env, &reporter);
        bump_instance(&env);
        ReporterSet {
            reporter,
            role: Role::SupplyPoster,
            name,
        }
        .publish(&env);
    }

    /// Remove an expired pending registration. Returns true if one was removed.
    pub fn cleanup_expired_registration(env: Env, reporter: Address) -> bool {
        let key = DataKey::PendingReporter(reporter.clone());
        let Some(pending) = env.storage().persistent().get::<_, PendingReporter>(&key) else {
            return false;
        };
        if env.ledger().sequence() <= pending.expires_at_ledger {
            return false;
        }
        env.storage().persistent().remove(&key);
        bump_instance(&env);
        ReporterRegistrationExpired { reporter }.publish(&env);
        true
    }

    /// Read a pending reporter registration if one exists and has not expired.
    pub fn get_pending_reporter(env: Env, reporter: Address) -> Option<PendingReporter> {
        let key = DataKey::PendingReporter(reporter);
        let pending = env.storage().persistent().get::<_, PendingReporter>(&key)?;
        if env.ledger().sequence() > pending.expires_at_ledger {
            return None;
        }
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        Some(pending)
    }

    /// Remove a reporter from the registry. Requires admin auth.
    pub fn revoke(env: Env, reporter: Address) {
        admin(&env).require_auth();
        require_registered(&env, &reporter);
        deregister_one(&env, reporter);
    }

    /// Permanently block `reporter` from registering again. Admin-gated and
    /// idempotent. A registered address is removed first, exactly as `revoke`
    /// would. There is no unban: the entry can only be read back with
    /// `is_banned`.
    ///
    /// # Events
    /// * [`ReporterRevoked`] when the address was registered, then
    ///   [`ReporterBanned`]
    pub fn ban_reporter(env: Env, reporter: Address) {
        admin(&env).require_auth();
        if env
            .storage()
            .persistent()
            .has(&DataKey::Reporter(reporter.clone()))
        {
            deregister_one(&env, reporter.clone());
        }
        let key = DataKey::Banned(reporter.clone());
        env.storage().persistent().set(&key, &true);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        bump_instance(&env);
        ReporterBanned { reporter }.publish(&env);
    }

    /// Whether `reporter` is on the permanent ban list.
    pub fn is_banned(env: Env, reporter: Address) -> bool {
        banned(&env, &reporter)
    }

    /// Move a reporter's registration, and every piece of state keyed to it,
    /// from one address to another. Used when a reporter rotates keys: the
    /// registration keeps its `added_at`, stake, score and tags, so no
    /// standing is lost.
    ///
    /// Both addresses must authorise the call, as `transfer_admin` does: `from`
    /// because the registration and its stake are theirs to move, and `to`
    /// because the stake and any slashing exposure that comes with it must not
    /// be forced onto an unwilling address.
    ///
    /// # Arguments
    /// * `from` - the registered address to move the identity off
    /// * `to` - the address to move it to
    ///
    /// # Errors
    /// * [`RegistryError::ReporterNotFound`] when `from` is not registered
    /// * [`RegistryError::SelfTransfer`] when `from` == `to`
    /// * [`RegistryError::TransferToAlreadyRegisteredReporter`] when `to` is
    ///   already registered
    ///
    /// # Events
    /// * [`ReporterIdentityTransferred`] on success
    pub fn transfer_identity(env: Env, from: Address, to: Address) {
        // Checked before the auth calls: `require_auth` on one address twice
        // in a row is itself an invalid auth context, which would mask the
        // real reason the call is refused.
        if from == to {
            panic_with_error!(&env, RegistryError::SelfTransfer);
        }
        from.require_auth();
        to.require_auth();
        require_registered(&env, &from);
        if env
            .storage()
            .persistent()
            .has(&DataKey::Reporter(to.clone()))
        {
            panic_with_error!(&env, RegistryError::TransferToAlreadyRegisteredReporter);
        }

        // The registration itself, carrying `added_at` across so seniority is
        // preserved.
        let info: ReporterInfo = env
            .storage()
            .persistent()
            .get(&DataKey::Reporter(from.clone()))
            .expect("require_registered checked the registration exists");
        env.storage()
            .persistent()
            .remove(&DataKey::Reporter(from.clone()));
        env.storage()
            .persistent()
            .set(&DataKey::Reporter(to.clone()), &info);

        // Tags move with the reporter, so the category reverse index has to be
        // re-pointed one tag at a time.
        if let Some(tags) = env
            .storage()
            .persistent()
            .get::<_, Vec<Symbol>>(&DataKey::Tags(from.clone()))
        {
            for tag in tags.iter() {
                remove_from_category(&env, &tag, &from);
                add_to_category(&env, &tag, &to);
            }
            env.storage()
                .persistent()
                .remove(&DataKey::Tags(from.clone()));
            env.storage()
                .persistent()
                .set(&DataKey::Tags(to.clone()), &tags);
        }

        // Everything else keyed to the address, moved only when present so the
        // target does not gain empty entries. `Metadata` is deliberately not
        // moved: nothing in the contract writes it.
        move_entry::<_, i128>(
            &env,
            &DataKey::Stake(from.clone()),
            &DataKey::Stake(to.clone()),
        );
        move_entry::<_, i32>(
            &env,
            &DataKey::Score(from.clone()),
            &DataKey::Score(to.clone()),
        );
        move_entry::<_, u64>(
            &env,
            &DataKey::Expiry(from.clone()),
            &DataKey::Expiry(to.clone()),
        );
        move_entry::<_, Symbol>(
            &env,
            &DataKey::DisplayName(from.clone()),
            &DataKey::DisplayName(to.clone()),
        );
        move_entry::<_, BytesN<32>>(
            &env,
            &DataKey::MetadataHash(from.clone()),
            &DataKey::MetadataHash(to.clone()),
        );
        move_entry::<_, RegistryRole>(
            &env,
            &DataKey::AccessRole(from.clone()),
            &DataKey::AccessRole(to.clone()),
        );
        move_entry::<_, String>(
            &env,
            &(soroban_sdk::symbol_short!("contact"), from.clone()),
            &(soroban_sdk::symbol_short!("contact"), to.clone()),
        );
        // A half-finished registration on the old address is meaningless once
        // the identity has moved.
        env.storage()
            .persistent()
            .remove(&DataKey::PendingReporter(from.clone()));

        index_remove(&env, &from);
        index_add(&env, &to);
        bump_instance(&env);
        let stake = env
            .storage()
            .persistent()
            .get::<_, i128>(&DataKey::Stake(to.clone()))
            .unwrap_or(0);
        ReporterIdentityTransferred { from, to, stake }.publish(&env);
    }

    /// Revoke every reporter in `addresses` that is currently registered.
    /// Addresses that are not registered are skipped rather than erroring, so a
    /// batch can be retried after a partial run without failing.
    pub fn batch_deregister(env: Env, addresses: Vec<Address>) {
        admin(&env).require_auth();
        for reporter in addresses.iter() {
            if env
                .storage()
                .persistent()
                .has(&DataKey::Reporter(reporter.clone()))
            {
                deregister_one(&env, reporter);
            }
        }
    }

    /// How many reporters are currently active: every indexed address whose
    /// `Reporter(Address)` entry is still present.
    pub fn reporter_count(env: Env) -> u32 {
        let mut count = 0u32;
        for reporter in read_index(&env).iter() {
            if env
                .storage()
                .persistent()
                .has(&DataKey::Reporter(reporter))
            {
                count += 1;
            }
        }
        count
    }

    /// Up to `min(limit, 100)` indexed reporters from position `start`, in
    /// first-indexed order. Empty when `start` is past the end.
    pub fn reporters(env: Env, start: u32, limit: u32) -> Vec<Address> {
        let index = read_index(&env);
        let len = index.len();
        if start >= len {
            return Vec::new(&env);
        }
        let end = start
            .saturating_add(limit.min(MAX_REPORTERS_PAGE_LIMIT))
            .min(len);
        index.slice(start..end)
    }

    /// The registry-level cap on how many reporters one asset may hold. The
    /// coverage ledger reads it when a reporter posts for an asset for the
    /// first time.
    pub fn max_reporters(env: Env) -> u32 {
        configured_max_reporters(&env)
    }

    /// Set the per-asset reporter cap. Zero would stop every asset taking a
    /// new reporter, so it is refused.
    pub fn set_max_reporters(env: Env, max: u32) {
        admin(&env).require_auth();
        if max == 0 {
            panic_with_error!(&env, RegistryError::InvalidMaxReporters);
        }
        env.storage().instance().set(&DataKey::MaxReporters, &max);
        bump_instance(&env);
        MaxReportersSet { max }.publish(&env);
    }

    /// Top up a registered reporter's tracked stake by `amount`.
    pub fn top_up_stake(env: Env, reporter: Address, amount: i128) -> i128 {
        admin(&env).require_auth();
        apply_top_up_stake(&env, reporter, amount)
    }

    /// Reduce a registered reporter's tracked stake by `amount`.
    pub fn reduce_stake(env: Env, reporter: Address, amount: i128) -> i128 {
        admin(&env).require_auth();
        apply_reduce_stake(&env, reporter, amount)
    }

    /// A reporter's tracked stake, or `0` when none is recorded.
    /// Turn reporter whitelist mode on or off. When on, registering an
    /// address that is not whitelisted is refused; existing reporters are
    /// unaffected.
    pub fn set_whitelist_mode(env: Env, enabled: bool) {
        admin(&env).require_auth();
        env.storage()
            .instance()
            .set(&DataKey::WhitelistMode, &enabled);
        bump_instance(&env);
        WhitelistModeSet { enabled }.publish(&env);
    }

    /// Whether whitelist mode is on. Off until an admin turns it on, so an
    /// upgraded registry keeps registering as before without a migration.
    pub fn whitelist_mode(env: Env) -> bool {
        whitelist_mode_enabled(&env)
    }

    /// Pre-approve an address so it may be registered while whitelist mode is
    /// on. Approving does not register the address.
    pub fn whitelist_reporter(env: Env, reporter: Address) {
        admin(&env).require_auth();
        let key = DataKey::Whitelisted(reporter.clone());
        env.storage().persistent().set(&key, &true);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        bump_instance(&env);
        ReporterWhitelisted { reporter }.publish(&env);
    }

    /// Remove an address from the whitelist. An existing registration is not
    /// revoked; this only blocks future registration of the address.
    ///
    /// # Errors
    /// * [`RegistryError::NotWhitelisted`] when the address is not listed
    pub fn unwhitelist_reporter(env: Env, reporter: Address) {
        admin(&env).require_auth();
        let key = DataKey::Whitelisted(reporter.clone());
        if !env.storage().persistent().has(&key) {
            panic_with_error!(&env, RegistryError::NotWhitelisted);
        }
        env.storage().persistent().remove(&key);
        bump_instance(&env);
        ReporterUnwhitelisted { reporter }.publish(&env);
    }

    pub fn is_whitelisted(env: Env, reporter: Address) -> bool {
        is_whitelisted_inner(&env, &reporter)
    }

    /// Lock tracked stake on a registered reporter's behalf. The delegator
    /// authorises the call and cannot withdraw more than it locked.
    ///
    /// # Errors
    /// * [`RegistryError::ReporterNotFound`] when `reporter` has no entry
    /// * [`RegistryError::InvalidStakeAmount`] when `amount` is not positive,
    ///   or the stake or delegation would overflow
    ///
    /// # Events
    /// * [`StakeChanged`] then [`DelegationChanged`]
    pub fn delegate_stake(env: Env, delegator: Address, reporter: Address, amount: i128) -> i128 {
        delegator.require_auth();
        if !env
            .storage()
            .persistent()
            .has(&DataKey::Reporter(reporter.clone()))
        {
            panic_with_error!(&env, RegistryError::ReporterNotFound);
        }
        if amount <= 0 {
            panic_with_error!(&env, RegistryError::InvalidStakeAmount);
        }
        let old_stake = read_stake(&env, &reporter);
        let new_stake = old_stake
            .checked_add(amount)
            .unwrap_or_else(|| panic_with_error!(&env, RegistryError::InvalidStakeAmount));
        let old_delegation = read_delegation(&env, &reporter, &delegator);
        let new_delegation = old_delegation
            .checked_add(amount)
            .unwrap_or_else(|| panic_with_error!(&env, RegistryError::InvalidStakeAmount));
        write_value(&env, &DataKey::Stake(reporter.clone()), new_stake);
        settle_receipt(&env, &reporter, new_stake);
        write_value(
            &env,
            &DataKey::Delegation(reporter.clone(), delegator.clone()),
            new_delegation,
        );
        bump_instance(&env);
        StakeChanged {
            reporter: reporter.clone(),
            old_stake,
            new_stake,
        }
        .publish(&env);
        DelegationChanged {
            reporter,
            delegator,
            new_amount: new_delegation,
        }
        .publish(&env);
        new_stake
    }

    /// Withdraw tracked stake that `delegator` locked on `reporter`'s behalf.
    /// A delegator can only take back what it locked, so one delegator cannot
    /// withdraw another's contribution.
    ///
    /// # Errors
    /// * [`RegistryError::InvalidStakeAmount`] when `amount` is not positive
    /// * [`RegistryError::InsufficientStake`] when `amount` is more than this
    ///   delegator locked, or more than the reporter's tracked stake
    ///
    /// # Events
    /// * [`StakeChanged`] then [`DelegationChanged`]
    pub fn withdraw_delegated_stake(
        env: Env,
        delegator: Address,
        reporter: Address,
        amount: i128,
    ) -> i128 {
        delegator.require_auth();
        if amount <= 0 {
            panic_with_error!(&env, RegistryError::InvalidStakeAmount);
        }
        let old_delegation = read_delegation(&env, &reporter, &delegator);
        if amount > old_delegation {
            panic_with_error!(&env, RegistryError::InsufficientStake);
        }
        // `revoke` zeroes a reporter's tracked stake but cannot find and clear
        // their delegations, so a delegation can outlive the stake it added
        // to. Clamping at zero lets the delegator still clear their own
        // record without driving the tracked stake negative.
        let old_stake = read_stake(&env, &reporter);
        let new_stake = old_stake.saturating_sub(amount).max(0);
        let new_delegation = old_delegation - amount;
        write_value(&env, &DataKey::Stake(reporter.clone()), new_stake);
        settle_receipt(&env, &reporter, new_stake);
        write_value(
            &env,
            &DataKey::Delegation(reporter.clone(), delegator.clone()),
            new_delegation,
        );
        bump_instance(&env);
        StakeChanged {
            reporter: reporter.clone(),
            old_stake,
            new_stake,
        }
        .publish(&env);
        DelegationChanged {
            reporter,
            delegator,
            new_amount: new_delegation,
        }
        .publish(&env);
        new_stake
    }

    /// The stake `delegator` currently has locked on `reporter`'s behalf.
    pub fn delegated_stake_of(env: Env, reporter: Address, delegator: Address) -> i128 {
        read_delegation(&env, &reporter, &delegator)
    }

    /// Deposit receipts `reporter` holds: one per unit of tracked stake, or
    /// `0` when none. Receipts are proof of a stake record, not a claim on
    /// funds: there is no transfer and the registry holds no money.
    pub fn receipt_balance(env: Env, reporter: Address) -> i128 {
        read_receipt(&env, &reporter)
    }

    /// Receipts outstanding across every reporter.
    pub fn receipt_supply(env: Env) -> i128 {
        read_receipt_supply(&env)
    }

    pub fn stake_of(env: Env, reporter: Address) -> i128 {
        read_stake(&env, &reporter)
    }

    /// Replace a registered reporter's optional public metadata. The reporter
    /// authorises the change. A `None` field clears that field.
    pub fn update_reporter_metadata(
        env: Env,
        reporter: Address,
        name: Option<Symbol>,
        website_uri: Option<String>,
        contact_hash: Option<Bytes>,
    ) {
        reporter.require_auth();
        require_registered(&env, &reporter);
        if let Some(uri) = website_uri.as_ref() {
            if uri.is_empty() || uri.len() > MAX_WEBSITE_URI_LEN {
                panic_with_error!(&env, RegistryError::InvalidMetadata);
            }
        }
        if let Some(hash) = contact_hash.as_ref() {
            if hash.is_empty() || hash.len() > MAX_CONTACT_HASH_LEN {
                panic_with_error!(&env, RegistryError::InvalidMetadata);
            }
        }
        let key = DataKey::Metadata(reporter.clone());
        if name.is_none() && website_uri.is_none() && contact_hash.is_none() {
            env.storage().persistent().remove(&key);
        } else {
            let metadata = ReporterMetadata {
                name: name.clone(),
                website_uri: website_uri.clone(),
                contact_hash: contact_hash.clone(),
            };
            env.storage().persistent().set(&key, &metadata);
            env.storage()
                .persistent()
                .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        }
        bump_instance(&env);
        ReporterMetadataUpdated {
            reporter,
            name,
            website_uri,
            contact_hash,
        }
        .publish(&env);
    }

    /// A reporter's optional metadata, or `None` when they have published none.
    pub fn get_reporter_metadata(env: Env, reporter: Address) -> Option<ReporterMetadata> {
        let key = DataKey::Metadata(reporter);
        let metadata = env.storage().persistent().get::<_, ReporterMetadata>(&key);
        if metadata.is_some() {
            env.storage()
                .persistent()
                .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        }
        metadata
    }

    /// Rotate a registered reporter's published website URI without disturbing
    /// their other metadata fields.
    pub fn update_reporter_uri(env: Env, reporter: Address, new_uri: String) {
        reporter.require_auth();
        require_registered(&env, &reporter);
        if new_uri.is_empty() || new_uri.len() > MAX_WEBSITE_URI_LEN {
            panic_with_error!(&env, RegistryError::InvalidMetadata);
        }
        let key = DataKey::Metadata(reporter.clone());
        let existing = env.storage().persistent().get::<_, ReporterMetadata>(&key);
        let (name, contact_hash) = existing
            .map(|m| (m.name, m.contact_hash))
            .unwrap_or((None, None));
        let metadata = ReporterMetadata {
            name: name.clone(),
            website_uri: Some(new_uri.clone()),
            contact_hash: contact_hash.clone(),
        };
        env.storage().persistent().set(&key, &metadata);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        bump_instance(&env);
        ReporterMetadataUpdated {
            reporter,
            name,
            website_uri: Some(new_uri),
            contact_hash,
        }
        .publish(&env);
    }

    /// Replace a registered reporter's self-assigned category tags, capped at
    /// `MAX_TAGS`. Duplicate tags are collapsed to one entry.
    pub fn update_reporter_tags(env: Env, reporter: Address, tags: Vec<Symbol>) {
        reporter.require_auth();
        require_registered(&env, &reporter);
        if tags.len() > MAX_TAGS {
            panic_with_error!(&env, RegistryError::TooManyTags);
        }
        let mut deduped: Vec<Symbol> = Vec::new(&env);
        for tag in tags.iter() {
            if !deduped.contains(&tag) {
                deduped.push_back(tag);
            }
        }
        let key = DataKey::Tags(reporter.clone());
        let old_tags: Vec<Symbol> = env
            .storage()
            .persistent()
            .get::<_, Vec<Symbol>>(&key)
            .unwrap_or_else(|| Vec::new(&env));
        for tag in old_tags.iter() {
            if !deduped.contains(&tag) {
                remove_from_category(&env, &tag, &reporter);
            }
        }
        for tag in deduped.iter() {
            if !old_tags.contains(&tag) {
                add_to_category(&env, &tag, &reporter);
            }
        }
        if deduped.is_empty() {
            env.storage().persistent().remove(&key);
        } else {
            env.storage().persistent().set(&key, &deduped);
            env.storage()
                .persistent()
                .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        }
        bump_instance(&env);
        ReporterTagsUpdated {
            reporter,
            tags: deduped,
        }
        .publish(&env);
    }

    /// A reporter's self-assigned category tags, or an empty list.
    pub fn get_reporter_tags(env: Env, reporter: Address) -> Vec<Symbol> {
        let key = DataKey::Tags(reporter);
        let tags = env.storage().persistent().get::<_, Vec<Symbol>>(&key);
        if tags.is_some() {
            env.storage()
                .persistent()
                .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        }
        tags.unwrap_or_else(|| Vec::new(&env))
    }

    /// Every reporter address currently self-assigned to `tag`.
    pub fn get_reporters_by_category(env: Env, tag: Symbol) -> Vec<Address> {
        let key = DataKey::Category(tag);
        let index = env.storage().persistent().get::<_, Vec<Address>>(&key);
        if index.is_some() {
            env.storage()
                .persistent()
                .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        }
        index.unwrap_or_else(|| Vec::new(&env))
    }

    /// Set a registered reporter's on-chain display name. Only the reporter can
    /// set it; a later call replaces it. `Symbol` caps it at 32 characters.
    pub fn set_reporter_name(env: Env, reporter: Address, name: Symbol) {
        reporter.require_auth();
        let reporter_key = DataKey::Reporter(reporter.clone());
        if !env.storage().persistent().has(&reporter_key) {
            panic_with_error!(&env, RegistryError::ReporterNotFound);
        }
        // Soroban symbols are limited to 32 bytes, which bounds this name at
        // 32 single-byte characters before the contract receives it.
        env.storage().persistent().extend_ttl(
            &reporter_key,
            PERSISTENT_THRESHOLD,
            PERSISTENT_EXTEND_TO,
        );
        let key = DataKey::DisplayName(reporter.clone());
        env.storage().persistent().set(&key, &name);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        bump_instance(&env);
    }

    /// A reporter's display name, or `None` when they have not set one.
    pub fn get_reporter_name(env: Env, reporter: Address) -> Option<Symbol> {
        let key = DataKey::ReporterDisplayName(reporter);
        let name = env.storage().persistent().get::<_, Symbol>(&key);
        if name.is_some() {
            env.storage()
                .persistent()
                .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        }
        name
    }

    /// Returns the reporter's role only while the reporter is still active.
    /// A trial reporter whose approval has expired (see `set_expiry` /
    /// `is_reporter_active`) no longer holds a role, so it cannot post
    /// supply snapshots or reserve reports and its figures stop counting.
    pub fn role_of(env: Env, reporter: Address) -> Option<Role> {
        if !Self::is_reporter_active(env.clone(), reporter.clone()) {
            return None;
        }
        Self::get_reporter(env, reporter).map(|info| info.role)
    }

    /// Return the full reporter record for `reporter`, or `None` when the
    /// address is not registered.
    pub fn get_reporter(env: Env, reporter: Address) -> Option<ReporterInfo> {
        let key = DataKey::Reporter(reporter);
        let info = env.storage().persistent().get::<_, ReporterInfo>(&key);
        if info.is_some() {
            env.storage()
                .persistent()
                .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        }
        info
    }

    /// Set or update the Unix-timestamp after which `reporter` is inactive.
    /// The comparison in `is_reporter_active` is against `ledger().timestamp()`.
    pub fn set_expiry(env: Env, reporter: Address, expires_at: u64) {
        admin(&env).require_auth();
        require_registered(&env, &reporter);
        let key = DataKey::Expiry(reporter.clone());
        env.storage().persistent().set(&key, &expires_at);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        // Renewal is an explicit reinstatement: clear an inactivity suspension
        // and restart the inactivity clock.
        touch_reporter_activity(&env, &reporter);
        bump_instance(&env);
        AdminActionProposed {
            action_id,
            executable_at_ledger,
        }
        .publish(&env);
        action_id
    }

    /// `true` when `reporter` exists and either has no expiry or its expiry has
    /// not yet been reached on the current ledger timestamp.
    pub fn is_reporter_active(env: Env, reporter: Address) -> bool {
        Self::reporter_status(env, reporter) != ReporterStatus::Inactive
    }

    /// Whether `reporter` is `Active`, inside its post-expiry `GracePeriod`,
    /// or `Inactive`.
    ///
    /// A reporter with no expiry is `Active`; an unregistered, revoked or
    /// inactivity-suspended one is `Inactive`. From the expiry timestamp
    /// (inclusive) until `expires_at` plus the grace window set by
    /// [`ReporterRegistry::set_reporter_grace_ledgers`] (exclusive) it is
    /// `GracePeriod`, and `Inactive` thereafter. With no grace window set the
    /// expiry still locks the reporter out the moment it passes.
    pub fn reporter_status(env: Env, reporter: Address) -> ReporterStatus {
        if !env
            .storage()
            .persistent()
            .get::<_, PendingAdminAction>(&key)
        {
            Some(pending) => pending,
            None => panic_with_error!(&env, RegistryError::AdminActionNotFound),
        };
        if env.ledger().sequence() < pending.executable_at_ledger {
            panic_with_error!(&env, RegistryError::AdminActionDelayNotElapsed);
        }
        match pending.action.clone() {
            AdminAction::SetReporter(reporter, role, name) => {
                apply_set_reporter(&env, reporter, role, name)
            }
            AdminAction::Revoke(reporter) => apply_revoke(&env, reporter),
            AdminAction::SetStakeRequirement(stake_asset, min_stake_stroops) => {
                apply_set_stake_requirement(&env, stake_asset, min_stake_stroops)
            }
            AdminAction::TopUpStake(reporter, amount) => {
                apply_top_up_stake(&env, reporter, amount);
            }
            AdminAction::ReduceStake(reporter, amount) => {
                apply_reduce_stake(&env, reporter, amount);
            }
            AdminAction::TransferAdmin(new_admin) => {
                new_admin.require_auth();
                env.storage().instance().set(&DataKey::Admin, &new_admin);
                bump_instance(&env);
                AdminTransferred { new_admin }.publish(&env);
            }
        }
        env.storage().persistent().remove(&key);
        bump_instance(&env);
        AdminActionExecuted { action_id }.publish(&env);
    }

    /// Transfer admin rights to `new_admin`. Requires both admins to authorise.
    pub fn transfer_admin(env: Env, new_admin: Address) {
        admin(&env).require_auth();
        new_admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &new_admin);
        bump_instance(&env);
        AdminTransferred { new_admin }.publish(&env);
    }

    /// Propose a wasm hash for installation after the upgrade delay. A new
    /// proposal replaces any pending one and restarts the clock.
    pub fn propose_upgrade(env: Env, wasm_hash: BytesN<32>) {
        admin(&env).require_auth();
        let executable_at_ledger = env
            .ledger()
            .sequence()
            .saturating_add(UPGRADE_DELAY_LEDGERS);
        env.storage().instance().set(
            &DataKey::PendingUpgrade,
            &PendingUpgrade {
                wasm_hash: wasm_hash.clone(),
                executable_at_ledger,
            },
        );
        bump_instance(&env);
        UpgradeProposed {
            wasm_hash,
            executable_at_ledger,
        }
        .publish(&env);
    }

    /// Install the pending wasm once its delay has elapsed.
    pub fn execute_upgrade(env: Env) {
        admin(&env).require_auth();
        let proposed = match pending(&env) {
            Some(proposed) => proposed,
            None => panic_with_error!(&env, RegistryError::UpgradeNotProposed),
        };
        if env.ledger().sequence() < proposed.executable_at_ledger {
            panic_with_error!(&env, RegistryError::UpgradeDelayNotElapsed);
        }
        env.storage().instance().remove(&DataKey::PendingUpgrade);
        bump_instance(&env);
        UpgradeExecuted {
            wasm_hash: proposed.wasm_hash.clone(),
        }
        .publish(&env);
        env.deployer()
            .update_current_contract(ContractExecutable::Wasm(proposed.wasm_hash));
    }

    /// Cancel the pending upgrade.
    pub fn cancel_upgrade(env: Env) {
        admin(&env).require_auth();
        let proposed = match pending(&env) {
            Some(proposed) => proposed,
            None => panic_with_error!(&env, RegistryError::UpgradeNotProposed),
        };
        env.storage().instance().remove(&DataKey::PendingUpgrade);
        bump_instance(&env);
        UpgradeCancelled {
            wasm_hash: proposed.wasm_hash,
        }
        .publish(&env);
    }

    /// The pending upgrade, if any.
    pub fn pending_upgrade(env: Env) -> Option<PendingUpgrade> {
        let proposed = pending(&env);
        if proposed.is_some() {
            bump_instance(&env);
        }
        proposed
    }

    /// Assign an explicit access tier to `assignee`. Requires admin auth.
    pub fn assign_role(env: Env, assignee: Address, tier: RegistryRole) {
        admin(&env).require_auth();
        let key = DataKey::AccessRole(assignee.clone());
        env.storage().persistent().set(&key, &tier);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        bump_instance(&env);
        RoleAssigned { assignee, tier }.publish(&env);
    }

    /// Remove the explicit access tier of `assignee`. Requires admin auth.
    pub fn revoke_role(env: Env, assignee: Address) {
        admin(&env).require_auth();
        env.storage()
            .persistent()
            .remove(&DataKey::AccessRole(assignee.clone()));
        bump_instance(&env);
        RoleRevoked { assignee }.publish(&env);
    }

    /// Return the access tier of `address`: an explicit tier, else `Reporter`
    /// for a registered reporter, else `None`.
    pub fn access_tier(env: Env, address: Address) -> Option<RegistryRole> {
        let key = DataKey::AccessRole(address.clone());
        if let Some(tier) = env
            .storage()
            .persistent()
            .get::<_, RegistryRole>(&key)
        {
            env.storage()
                .persistent()
                .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
            return Some(tier);
        }
        if env
            .storage()
            .persistent()
            .has(&DataKey::Reporter(address))
        {
            return Some(RegistryRole::Reporter);
        }
        None
    }

    /// Set the number of distinct watchers that must dispute a report within
    /// the holding period to automatically reject it. Must be at least 1.
    pub fn set_dispute_quorum(env: Env, quorum: u32) {
        admin(&env).require_auth();
        if quorum == 0 {
            panic_with_error!(&env, RegistryError::InvalidQuorum);
        }
        env.storage()
            .instance()
            .set(&DataKey::DisputeQuorum, &quorum);
        bump_instance(&env);
        DisputeQuorumSet { quorum }.publish(&env);
    }

    /// Current dispute quorum (defaults to 1).
    pub fn dispute_quorum(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::DisputeQuorum)
            .unwrap_or(1)
    }

    /// Record a watcher's dispute against `report_id`. When `dispute_quorum`
    /// distinct watchers have disputed the same report within the holding
    /// period, the report is automatically rejected.
    pub fn dispute_report(env: Env, watcher: Address, report_id: BytesN<32>) -> DisputeStatus {
        watcher.require_auth();
        let now = env.ledger().timestamp();
        let key = DataKey::Dispute(report_id.clone());
        let mut record = match env.storage().persistent().get::<_, DisputeRecord>(&key) {
            Some(existing) => {
                if existing.status == DisputeStatus::Rejected {
                    panic_with_error!(&env, RegistryError::DisputeAlreadyRejected);
                }
                if now
                    > existing
                        .opened_at
                        .saturating_add(DISPUTE_HOLDING_PERIOD_SECS)
                {
                    panic_with_error!(&env, RegistryError::HoldingPeriodElapsed);
                }
                if existing.watchers.contains(&watcher) {
                    panic_with_error!(&env, RegistryError::DuplicateDispute);
                }
                existing
            }
            None => DisputeRecord {
                report_id: report_id.clone(),
                watchers: Vec::new(&env),
                opened_at: now,
                status: DisputeStatus::Held,
            },
        };
        record.watchers.push_back(watcher.clone());
        let dispute_count = record.watchers.len();
        let quorum = Self::dispute_quorum(env.clone());
        if dispute_count >= quorum {
            record.status = DisputeStatus::Rejected;
        }
        env.storage().persistent().set(&key, &record);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        if accepted {
            // Decay runs from the last report the ledger accepted, so only a
            // successful post restarts the clock.
            let seen = DataKey::LastReportLedger(reporter.clone());
            env.storage()
                .persistent()
                .set(&seen, &env.ledger().sequence());
            env.storage().persistent().extend_ttl(
                &seen,
                PERSISTENT_THRESHOLD,
                PERSISTENT_EXTEND_TO,
            );
        }
        bump_instance(&env);

        ReportDisputed {
            report_id: report_id.clone(),
            watcher,
            dispute_count,
        }
        .publish(&env);

        if record.status == DisputeStatus::Rejected {
            ReportRejected {
                report_id,
                dispute_count,
            }
            .publish(&env);
        }

        record.status
    }

    /// Return the dispute record for `report_id`, if any.
    pub fn get_dispute(env: Env, report_id: BytesN<32>) -> Option<DisputeRecord> {
        let key = DataKey::Dispute(report_id);
        let record = env.storage().persistent().get::<_, DisputeRecord>(&key);
        if record.is_some() {
            env.storage()
                .persistent()
                .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        }
        record
    }

    /// Name the coverage-ledger contract trusted to report post/retract
    /// outcomes. One ledger at a time; setting a new one replaces it.
    pub fn set_ledger(env: Env, ledger: Address) {
        admin(&env).require_auth();
        env.storage().instance().set(&DataKey::Ledger, &ledger);
        bump_instance(&env);
        LedgerSet { ledger }.publish(&env);
    }

    /// The coverage-ledger contract trusted for reputation reporting, if set.
    pub fn ledger(env: Env) -> Option<Address> {
        env.storage().instance().get(&DataKey::Ledger)
    }

    /// Adjust a reporter's reputation score: `+1` for an accepted report, `-1`
    /// for a disputed or retracted one. Callable only by the trusted
    /// coverage-ledger contract, which authorises itself as the direct caller.
    pub fn record_report_outcome(env: Env, ledger: Address, reporter: Address, accepted: bool) {
        let trusted: Option<Address> = env.storage().instance().get(&DataKey::Ledger);
        if trusted != Some(ledger.clone()) {
            panic_with_error!(&env, RegistryError::UntrustedLedger);
        }
        ledger.require_auth();
        require_registered(&env, &reporter);

        let old_score = read_score(&env, &reporter);
        let new_score = if accepted {
            old_score.saturating_add(1)
        } else {
            old_score.saturating_sub(1)
        };
        let key = DataKey::Score(reporter.clone());
        env.storage().persistent().set(&key, &new_score);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        bump_instance(&env);
        ReputationChanged {
            reporter,
            old_score,
            new_score,
        }
        .publish(&env);
    }

    /// A reporter's reputation score, or `0` when no outcome has ever been
    /// recorded for them.
    pub fn get_reporter_score(env: Env, reporter: Address) -> i32 {
        effective_score(&env, &reporter)
    }

    /// The reporter's score as stored, before any decay. `get_reporter_score`
    /// is what callers should judge a reporter by; this is here to show where
    /// a decayed figure came from.
    pub fn stored_reporter_score(env: Env, reporter: Address) -> i32 {
        read_score(&env, &reporter)
    }

    /// The ledger at which the reporter's last report was accepted, if the
    /// registry has seen one.
    pub fn last_report_ledger(env: Env, reporter: Address) -> Option<u32> {
        read_last_report_ledger(&env, &reporter)
    }

    /// Set how many ledgers of inactivity cost a reporter one point of
    /// reputation. Zero disables decay. Stored scores are untouched: the
    /// window only changes what `get_reporter_score` computes.
    pub fn set_score_decay_ledgers(env: Env, decay_ledgers: u32) {
        admin(&env).require_auth();
        env.storage()
            .instance()
            .set(&DataKey::ScoreDecayLedgers, &decay_ledgers);
        bump_instance(&env);
        ScoreDecayUpdated { decay_ledgers }.publish(&env);
    }

    /// The configured decay window in ledgers. Zero means decay is off.
    pub fn score_decay_ledgers(env: Env) -> u32 {
        configured_score_decay(&env)
    }
}

#[cfg(test)]
mod test;
