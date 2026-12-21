/// Typed custom program errors for the Solana PQ Oracle & Bridge Guardian Quorum Verifier.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleQuorumError {
    InvalidInstructionData = 1,
    InvalidGuardianSetConfig = 2,
    ZeroGuardianRoot = 3,
    InvalidPda = 4,
    AccountAlreadyInitialized = 5,
    InvalidAccountOwner = 6,
    InvalidAccountData = 7,
    GuardianIndexOutOfRange = 8,
    OtsIndexOutOfRange = 9,
    OtsKeyAlreadyUsed = 10,
    DuplicateGuardian = 11,
    InvalidPqSignature = 12,
    ThresholdNotMet = 13,
    StalePublishTime = 14,
    GuardianSetMismatch = 15,
    VaaAlreadyFinalized = 16,
    VaaHashMismatch = 17,
    EmptySignatureBatch = 18,
    UnauthorizedPayer = 19,
    GuardianSetEpochRegression = 20,
}

impl From<OracleQuorumError> for u32 {
    fn from(e: OracleQuorumError) -> u32 {
        e as u32
    }
}
