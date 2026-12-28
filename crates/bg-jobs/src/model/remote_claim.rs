use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{ExecutionContext, constants::REMOTE_CLAIM_VERSION};
use crate::{
    error::StoreDataError,
    ids::{ExecutionId, JobId, LeaseToken, Namespace, OwnerId},
    keys,
    store::StoreKey,
};

/// A versioned claim descriptor for a remote destination registry.
///
/// This is not a credential or the native transactional `JobEffectAuthority`.
/// An authenticated scheduler publishes it before exposing a usable claim.
/// The destination must commit publication durably, then compare the exact
/// registered descriptor atomically with each effect and its replay receipt.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RemoteClaimWire", into = "RemoteClaimWire")]
pub struct RemoteJobClaim {
    namespace: Namespace,
    job_id: JobId,
    execution_id: ExecutionId,
    owner: OwnerId,
    token: LeaseToken,
    generation: u32,
    fence: NonZeroU64,
}

impl RemoteJobClaim {
    /// Stable whole-job registry key; never derive authority from a chunk ID.
    pub fn job_key(&self) -> Result<StoreKey, StoreDataError> {
        keys::job_key(&self.namespace, &self.job_id)
    }

    /// A replacement must belong to this same job and advance its durable
    /// fence. Equal fences with different tokens or owners are rejected.
    pub fn is_replacement_of(&self, current: &Self) -> bool {
        self.namespace == current.namespace
            && self.job_id == current.job_id
            && self.fence > current.fence
    }

    /// Binds receipts to the logical execution while allowing a replacement
    /// claim to recover an already committed response.
    pub fn bind_request_identity(&self, identity: &mut Vec<u8>) {
        let namespace = self.namespace.as_bytes();
        identity.extend_from_slice(&(namespace.len() as u64).to_be_bytes());
        identity.extend_from_slice(namespace);
        identity.extend_from_slice(self.job_id.as_bytes());
        identity.extend_from_slice(self.execution_id.as_bytes());
    }
}

impl RemoteJobClaim {
    /// A claim for an effect owned by a durable row rather than a scheduler
    /// execution, such as a work-pointer handler. The owner row's revision is
    /// the fence. Every other field derives from the namespace and job, so a
    /// replay at the same fence presents the identical descriptor, a newer
    /// revision replaces it, and receipts stay bound to the job across fences.
    pub fn for_owner_effect(namespace: Namespace, job_id: JobId, fence: NonZeroU64) -> Self {
        let execution_id =
            ExecutionId::from(owner_effect_bytes(b"execution", &namespace, &job_id, None));
        let owner = OwnerId::from(owner_effect_bytes(b"owner", &namespace, &job_id, None));
        let token = LeaseToken::from(owner_effect_bytes(
            b"token",
            &namespace,
            &job_id,
            Some(fence),
        ));
        Self {
            namespace,
            job_id,
            execution_id,
            owner,
            token,
            generation: 1,
            fence,
        }
    }
}

fn owner_effect_bytes(
    label: &[u8],
    namespace: &Namespace,
    job_id: &JobId,
    fence: Option<NonZeroU64>,
) -> [u8; 16] {
    let mut digest = Sha256::new();
    digest.update(b"bg-jobs/owner-effect-claim/");
    digest.update(label);
    let namespace = namespace.as_bytes();
    digest.update((namespace.len() as u64).to_be_bytes());
    digest.update(namespace);
    digest.update(job_id.as_bytes());
    if let Some(fence) = fence {
        digest.update(fence.get().to_be_bytes());
    }
    let digest = digest.finalize();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes
}

impl From<&ExecutionContext<'_>> for RemoteJobClaim {
    fn from(context: &ExecutionContext<'_>) -> Self {
        Self {
            namespace: context.namespace().clone(),
            job_id: context.job_id(),
            execution_id: context.execution_id(),
            owner: context.owner(),
            token: *context.token(),
            generation: context.generation(),
            fence: context.fence(),
        }
    }
}

impl std::fmt::Debug for RemoteJobClaim {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RemoteJobClaim(<redacted>)")
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteClaimWire {
    version: u8,
    namespace: Vec<u8>,
    job_id: [u8; 16],
    execution_id: [u8; 16],
    owner: [u8; 16],
    token: [u8; 16],
    generation: u32,
    fence: NonZeroU64,
}

impl TryFrom<RemoteClaimWire> for RemoteJobClaim {
    type Error = StoreDataError;

    fn try_from(wire: RemoteClaimWire) -> Result<Self, Self::Error> {
        if wire.version != REMOTE_CLAIM_VERSION {
            return Err(StoreDataError::UnknownVersion(wire.version));
        }
        if wire.generation == 0 {
            return Err(StoreDataError::Malformed("claim generation"));
        }
        Ok(Self {
            namespace: Namespace::try_new(wire.namespace)?,
            job_id: JobId::from(wire.job_id),
            execution_id: ExecutionId::from(wire.execution_id),
            owner: OwnerId::from(wire.owner),
            token: LeaseToken::from(wire.token),
            generation: wire.generation,
            fence: wire.fence,
        })
    }
}

impl From<RemoteJobClaim> for RemoteClaimWire {
    fn from(claim: RemoteJobClaim) -> Self {
        Self {
            version: REMOTE_CLAIM_VERSION,
            namespace: claim.namespace.as_bytes().to_vec(),
            job_id: claim.job_id.into_bytes(),
            execution_id: claim.execution_id.into_bytes(),
            owner: claim.owner.into_bytes(),
            token: claim.token.into_bytes(),
            generation: claim.generation,
            fence: claim.fence,
        }
    }
}
