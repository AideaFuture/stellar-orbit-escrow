#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, symbol_short, token, Address, BytesN, Env,
    String, Vec,
};

// Persistent storage TTL constants (~30 days bump when below ~7 days threshold).
const TTL_THRESHOLD_LEDGERS: u32 = 120_960;
const TTL_BUMP_LEDGERS: u32 = 518_400;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    InvalidAmount = 1,
    InvalidDeadline = 2,
    InvalidRecipients = 3,
    SplitSumMismatch = 4,
    EscrowNotFound = 5,
    InvalidStatus = 6,
    Unauthorized = 7,
    InvalidCommitment = 8,
    DeadlinePassed = 9,
    NotExpired = 10,
    InvalidClaims = 11,
    InvalidDuration = 12,
    PoolNotFound = 13,
    PoolExpired = 14,
    AllClaimed = 15,
    AlreadyClaimed = 16,
    NothingToReclaim = 17,
    Overflow = 18,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecipientShare {
    pub address: Address,
    pub amount: i128,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum EscrowStatus {
    Funded = 0,
    Committed = 1,
    Released = 2,
    Refunded = 3,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Escrow {
    pub id: u32,
    pub client: Address,
    pub token: Address,
    pub total_amount: i128,
    pub recipients: Vec<RecipientShare>,
    pub spec_hash: BytesN<32>,
    pub deadline: u64,
    pub status: EscrowStatus,
    pub committed_by: Option<Address>,
    pub artifact_sha256: Option<BytesN<32>>,
    pub encrypted_envelope_cid: Option<String>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnvelopePool {
    pub id: u32,
    pub creator: Address,
    pub token: Address,
    pub total_amount: i128,
    pub claimed_amount: i128,
    pub total_claims: u32,
    pub claimed_count: u32,
    pub expires_at: u64,
    pub spec_hash: BytesN<32>,
    pub reclaimed: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    NextEscrowId,
    NextPoolId,
    Escrow(u32),
    Pool(u32),
    PoolClaimed(u32, Address),
}

fn bump_persistent(env: &Env, key: &DataKey) {
    env.storage()
        .persistent()
        .extend_ttl(key, TTL_THRESHOLD_LEDGERS, TTL_BUMP_LEDGERS);
}

fn next_id(env: &Env, key: &DataKey) -> Result<u32, Error> {
    let current: u32 = env.storage().persistent().get(key).unwrap_or(0);
    let next = current.checked_add(1).ok_or(Error::Overflow)?;
    env.storage().persistent().set(key, &next);
    bump_persistent(env, key);
    Ok(next)
}

fn is_recipient(recipients: &Vec<RecipientShare>, candidate: &Address) -> bool {
    for i in 0..recipients.len() {
        if let Some(share) = recipients.get(i) {
            if &share.address == candidate {
                return true;
            }
        }
    }
    false
}

#[contract]
pub struct OrbitEscrowContract;

#[contractimpl]
impl OrbitEscrowContract {
    /// Create a funded multi-recipient split-escrow anchored to a SHA-256 spec hash.
    /// Enforces exact conservation: sum(recipients[i].amount) == total_amount.
    pub fn create_escrow(
        env: Env,
        client: Address,
        recipients: Vec<RecipientShare>,
        token: Address,
        total_amount: i128,
        spec_hash: BytesN<32>,
        deadline: u64,
    ) -> Result<u32, Error> {
        client.require_auth();

        if total_amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        if deadline <= env.ledger().timestamp() {
            return Err(Error::InvalidDeadline);
        }
        if recipients.len() == 0 {
            return Err(Error::InvalidRecipients);
        }

        let mut sum: i128 = 0;
        for i in 0..recipients.len() {
            let share = recipients.get(i).ok_or(Error::InvalidRecipients)?;
            if share.amount <= 0 {
                return Err(Error::InvalidAmount);
            }
            sum = sum.checked_add(share.amount).ok_or(Error::Overflow)?;
        }
        if sum != total_amount {
            return Err(Error::SplitSumMismatch);
        }

        let token_client = token::Client::new(&env, &token);
        token_client.transfer(&client, &env.current_contract_address(), &total_amount);

        let escrow_id = next_id(&env, &DataKey::NextEscrowId)?;
        let escrow = Escrow {
            id: escrow_id,
            client: client.clone(),
            token,
            total_amount,
            recipients,
            spec_hash,
            deadline,
            status: EscrowStatus::Funded,
            committed_by: None,
            artifact_sha256: None,
            encrypted_envelope_cid: None,
        };

        let key = DataKey::Escrow(escrow_id);
        env.storage().persistent().set(&key, &escrow);
        bump_persistent(&env, &key);

        env.events()
            .publish((symbol_short!("esc_new"), escrow_id), (client, total_amount));

        Ok(escrow_id)
    }

    /// Commit a worker deliverable digest (SHA-256) and E2EE NaCl box envelope pointer/CID.
    /// Caller must be listed in the escrow's recipient shares.
    pub fn commit_deliverable(
        env: Env,
        worker: Address,
        escrow_id: u32,
        artifact_sha256: BytesN<32>,
        encrypted_envelope_cid: String,
    ) -> Result<(), Error> {
        worker.require_auth();

        let key = DataKey::Escrow(escrow_id);
        let mut escrow: Escrow = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(Error::EscrowNotFound)?;

        if escrow.status != EscrowStatus::Funded {
            return Err(Error::InvalidStatus);
        }
        if env.ledger().timestamp() > escrow.deadline {
            return Err(Error::DeadlinePassed);
        }
        if !is_recipient(&escrow.recipients, &worker) {
            return Err(Error::Unauthorized);
        }
        if encrypted_envelope_cid.len() == 0 {
            return Err(Error::InvalidCommitment);
        }

        escrow.status = EscrowStatus::Committed;
        escrow.committed_by = Some(worker.clone());
        escrow.artifact_sha256 = Some(artifact_sha256.clone());
        escrow.encrypted_envelope_cid = Some(encrypted_envelope_cid);

        env.storage().persistent().set(&key, &escrow);
        bump_persistent(&env, &key);

        env.events()
            .publish((symbol_short!("commit"), escrow_id), (worker, artifact_sha256));

        Ok(())
    }

    /// Atomically distribute the exact escrowed balance across all recipients.
    /// Requires prior deliverable commitment and client authorization.
    pub fn release_split(env: Env, client: Address, escrow_id: u32) -> Result<(), Error> {
        client.require_auth();

        let key = DataKey::Escrow(escrow_id);
        let mut escrow: Escrow = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(Error::EscrowNotFound)?;

        if escrow.client != client {
            return Err(Error::Unauthorized);
        }
        if escrow.status != EscrowStatus::Committed {
            return Err(Error::InvalidStatus);
        }

        // Defensive balance conservation check prior to transfers.
        let mut sum: i128 = 0;
        for i in 0..escrow.recipients.len() {
            let share = escrow.recipients.get(i).ok_or(Error::InvalidRecipients)?;
            if share.amount <= 0 {
                return Err(Error::InvalidAmount);
            }
            sum = sum.checked_add(share.amount).ok_or(Error::Overflow)?;
        }
        if sum != escrow.total_amount {
            return Err(Error::SplitSumMismatch);
        }

        let token_client = token::Client::new(&env, &escrow.token);
        let self_addr = env.current_contract_address();
        for i in 0..escrow.recipients.len() {
            if let Some(share) = escrow.recipients.get(i) {
                token_client.transfer(&self_addr, &share.address, &share.amount);
            }
        }

        escrow.status = EscrowStatus::Released;
        env.storage().persistent().set(&key, &escrow);
        bump_persistent(&env, &key);

        env.events()
            .publish((symbol_short!("release"), escrow_id), escrow.total_amount);

        Ok(())
    }

    /// Refund the full escrowed balance back to the client after the deadline has passed.
    pub fn refund_expired(env: Env, client: Address, escrow_id: u32) -> Result<i128, Error> {
        client.require_auth();

        let key = DataKey::Escrow(escrow_id);
        let mut escrow: Escrow = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(Error::EscrowNotFound)?;

        if escrow.client != client {
            return Err(Error::Unauthorized);
        }
        if escrow.status != EscrowStatus::Funded && escrow.status != EscrowStatus::Committed {
            return Err(Error::InvalidStatus);
        }
        if env.ledger().timestamp() <= escrow.deadline {
            return Err(Error::NotExpired);
        }

        let refund_amount = escrow.total_amount;
        let token_client = token::Client::new(&env, &escrow.token);
        token_client.transfer(&env.current_contract_address(), &escrow.client, &refund_amount);

        escrow.status = EscrowStatus::Refunded;
        env.storage().persistent().set(&key, &escrow);
        bump_persistent(&env, &key);

        env.events()
            .publish((symbol_short!("refund"), escrow_id), (client, refund_amount));

        Ok(refund_amount)
    }

    /// Create an envelope-drop pool split deterministically across `total_claims` shares.
    /// Remainder stroops are assigned (+1 each) to the earliest claims so total payout is exact.
    pub fn create_envelope_pool(
        env: Env,
        creator: Address,
        token: Address,
        total_amount: i128,
        total_claims: u32,
        duration_seconds: u64,
        spec_hash: BytesN<32>,
    ) -> Result<u32, Error> {
        creator.require_auth();

        if total_amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        if total_claims == 0 {
            return Err(Error::InvalidClaims);
        }
        if duration_seconds == 0 {
            return Err(Error::InvalidDuration);
        }
        if total_amount / (total_claims as i128) <= 0 {
            return Err(Error::InvalidAmount);
        }

        let expires_at = env
            .ledger()
            .timestamp()
            .checked_add(duration_seconds)
            .ok_or(Error::Overflow)?;

        let token_client = token::Client::new(&env, &token);
        token_client.transfer(&creator, &env.current_contract_address(), &total_amount);

        let pool_id = next_id(&env, &DataKey::NextPoolId)?;
        let pool = EnvelopePool {
            id: pool_id,
            creator: creator.clone(),
            token,
            total_amount,
            claimed_amount: 0,
            total_claims,
            claimed_count: 0,
            expires_at,
            spec_hash,
            reclaimed: false,
        };

        let key = DataKey::Pool(pool_id);
        env.storage().persistent().set(&key, &pool);
        bump_persistent(&env, &key);

        env.events()
            .publish((symbol_short!("pool_new"), pool_id), (creator, total_amount));

        Ok(pool_id)
    }

    /// Claim one deterministic share from an envelope-drop pool. Rejects double claims & expiry.
    pub fn claim_envelope(env: Env, claimer: Address, pool_id: u32) -> Result<i128, Error> {
        claimer.require_auth();

        let key = DataKey::Pool(pool_id);
        let mut pool: EnvelopePool = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(Error::PoolNotFound)?;

        if env.ledger().timestamp() > pool.expires_at {
            return Err(Error::PoolExpired);
        }
        if pool.claimed_count >= pool.total_claims {
            return Err(Error::AllClaimed);
        }

        let claim_key = DataKey::PoolClaimed(pool_id, claimer.clone());
        if env.storage().persistent().has(&claim_key) {
            return Err(Error::AlreadyClaimed);
        }

        let claims_i128 = pool.total_claims as i128;
        let base = pool.total_amount / claims_i128;
        let remainder = pool.total_amount % claims_i128;
        let payout = if (pool.claimed_count as i128) < remainder {
            base.checked_add(1).ok_or(Error::Overflow)?
        } else {
            base
        };

        pool.claimed_count = pool.claimed_count.checked_add(1).ok_or(Error::Overflow)?;
        pool.claimed_amount = pool.claimed_amount.checked_add(payout).ok_or(Error::Overflow)?;

        let token_client = token::Client::new(&env, &pool.token);
        token_client.transfer(&env.current_contract_address(), &claimer, &payout);

        env.storage().persistent().set(&claim_key, &true);
        bump_persistent(&env, &claim_key);
        env.storage().persistent().set(&key, &pool);
        bump_persistent(&env, &key);

        env.events()
            .publish((symbol_short!("claim"), pool_id), (claimer, payout));

        Ok(payout)
    }

    /// Reclaim any unclaimed envelope-drop balance after expiration.
    pub fn reclaim_envelope(env: Env, creator: Address, pool_id: u32) -> Result<i128, Error> {
        creator.require_auth();

        let key = DataKey::Pool(pool_id);
        let mut pool: EnvelopePool = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(Error::PoolNotFound)?;

        if pool.creator != creator {
            return Err(Error::Unauthorized);
        }
        if env.ledger().timestamp() <= pool.expires_at {
            return Err(Error::NotExpired);
        }
        if pool.reclaimed {
            return Err(Error::NothingToReclaim);
        }

        let remaining = pool
            .total_amount
            .checked_sub(pool.claimed_amount)
            .ok_or(Error::Overflow)?;
        if remaining <= 0 {
            return Err(Error::NothingToReclaim);
        }

        pool.reclaimed = true;
        pool.claimed_amount = pool.total_amount;

        let token_client = token::Client::new(&env, &pool.token);
        token_client.transfer(&env.current_contract_address(), &pool.creator, &remaining);

        env.storage().persistent().set(&key, &pool);
        bump_persistent(&env, &key);

        env.events()
            .publish((symbol_short!("reclaim"), pool_id), (creator, remaining));

        Ok(remaining)
    }

    pub fn get_escrow(env: Env, escrow_id: u32) -> Result<Escrow, Error> {
        env.storage()
            .persistent()
            .get(&DataKey::Escrow(escrow_id))
            .ok_or(Error::EscrowNotFound)
    }

    pub fn get_pool(env: Env, pool_id: u32) -> Result<EnvelopePool, Error> {
        env.storage()
            .persistent()
            .get(&DataKey::Pool(pool_id))
            .ok_or(Error::PoolNotFound)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::{Address as _, Ledger as _};

    fn setup_env() -> (Env, Address, Address, OrbitEscrowContractClient<'static>) {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1_766_500_000;
        });
        let admin = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(admin);
        let token_addr = sac.address();
        let contract_id = env.register(OrbitEscrowContract, ());
        let client = OrbitEscrowContractClient::new(&env, &contract_id);
        (env, token_addr, contract_id, client)
    }

    #[test]
    fn test_split_escrow_commit_and_atomic_release() {
        let (env, token_addr, contract_id, contract) = setup_env();
        let token_admin = token::StellarAssetClient::new(&env, &token_addr);
        let token = token::Client::new(&env, &token_addr);

        let buyer = Address::generate(&env);
        let worker = Address::generate(&env);
        let auditor = Address::generate(&env);
        token_admin.mint(&buyer, &500_0000000);

        let mut recipients = Vec::new(&env);
        recipients.push_back(RecipientShare {
            address: worker.clone(),
            amount: 425_0000000,
        });
        recipients.push_back(RecipientShare {
            address: auditor.clone(),
            amount: 75_0000000,
        });

        let spec_hash = BytesN::from_array(&env, &[0x11; 32]);
        let artifact_hash = BytesN::from_array(&env, &[0x22; 32]);
        let cid = String::from_str(&env, "orbit-e2ee://sha256/22222222");

        let escrow_id = contract.create_escrow(
            &buyer,
            &recipients,
            &token_addr,
            &500_0000000,
            &spec_hash,
            &(1_766_500_000 + 3600),
        );
        assert_eq!(escrow_id, 1);
        assert_eq!(token.balance(&contract_id), 500_0000000);

        contract.commit_deliverable(&worker, &escrow_id, &artifact_hash, &cid);
        contract.release_split(&buyer, &escrow_id);

        assert_eq!(token.balance(&buyer), 0);
        assert_eq!(token.balance(&worker), 425_0000000);
        assert_eq!(token.balance(&auditor), 75_0000000);
        assert_eq!(token.balance(&contract_id), 0);
        assert_eq!(contract.get_escrow(&escrow_id).status, EscrowStatus::Released);
    }

    #[test]
    fn test_envelope_pool_conservation_and_double_claim_guard() {
        let (env, token_addr, contract_id, contract) = setup_env();
        let token_admin = token::StellarAssetClient::new(&env, &token_addr);
        let token = token::Client::new(&env, &token_addr);

        let creator = Address::generate(&env);
        let a1 = Address::generate(&env);
        let a2 = Address::generate(&env);
        let a3 = Address::generate(&env);
        token_admin.mint(&creator, &10_0000001);

        let spec_hash = BytesN::from_array(&env, &[0x33; 32]);
        let pool_id = contract.create_envelope_pool(
            &creator,
            &token_addr,
            &10_0000001,
            &3,
            &600,
            &spec_hash,
        );

        let p1 = contract.claim_envelope(&a1, &pool_id);
        let p2 = contract.claim_envelope(&a2, &pool_id);
        let p3 = contract.claim_envelope(&a3, &pool_id);

        assert_eq!(p1 + p2 + p3, 10_0000001);
        assert_eq!(token.balance(&contract_id), 0);

        let dup = contract.try_claim_envelope(&a1, &pool_id);
        assert!(dup.is_err());
    }

    #[test]
    fn test_refund_expired_escrow() {
        let (env, token_addr, contract_id, contract) = setup_env();
        let token_admin = token::StellarAssetClient::new(&env, &token_addr);
        let token = token::Client::new(&env, &token_addr);

        let buyer = Address::generate(&env);
        let worker = Address::generate(&env);
        token_admin.mint(&buyer, &100_0000000);

        let mut recipients = Vec::new(&env);
        recipients.push_back(RecipientShare {
            address: worker,
            amount: 100_0000000,
        });

        let spec_hash = BytesN::from_array(&env, &[0x44; 32]);
        let escrow_id = contract.create_escrow(
            &buyer,
            &recipients,
            &token_addr,
            &100_0000000,
            &spec_hash,
            &(1_766_500_000 + 300),
        );

        // Before deadline: refund must fail.
        assert!(contract.try_refund_expired(&buyer, &escrow_id).is_err());

        // Advance ledger past deadline.
        env.ledger().with_mut(|li| {
            li.timestamp = 1_766_500_301;
        });

        let refunded = contract.refund_expired(&buyer, &escrow_id);
        assert_eq!(refunded, 100_0000000);
        assert_eq!(token.balance(&buyer), 100_0000000);
        assert_eq!(token.balance(&contract_id), 0);
        assert_eq!(contract.get_escrow(&escrow_id).status, EscrowStatus::Refunded);
    }

    #[test]
    fn test_rejects_sum_mismatch_and_uncommitted_release() {
        let (env, token_addr, _contract_id, contract) = setup_env();
        let token_admin = token::StellarAssetClient::new(&env, &token_addr);

        let buyer = Address::generate(&env);
        let worker = Address::generate(&env);
        token_admin.mint(&buyer, &200_0000000);

        let mut bad_recipients = Vec::new(&env);
        bad_recipients.push_back(RecipientShare {
            address: worker.clone(),
            amount: 199_0000000,
        });
        let spec_hash = BytesN::from_array(&env, &[0x55; 32]);
        assert!(contract
            .try_create_escrow(
                &buyer,
                &bad_recipients,
                &token_addr,
                &200_0000000,
                &spec_hash,
                &(1_766_500_000 + 600),
            )
            .is_err());

        let mut good_recipients = Vec::new(&env);
        good_recipients.push_back(RecipientShare {
            address: worker,
            amount: 200_0000000,
        });
        let escrow_id = contract.create_escrow(
            &buyer,
            &good_recipients,
            &token_addr,
            &200_0000000,
            &spec_hash,
            &(1_766_500_000 + 600),
        );
        // Releasing before commit_deliverable must fail.
        assert!(contract.try_release_split(&buyer, &escrow_id).is_err());
    }
}
