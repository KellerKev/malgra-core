//! **Malgra Core**: the code of the Malgra gateway that does everything a receipt makes a claim
//! about, open to read, to run and to rebuild. It holds the instance signing key and the model
//! providers' keys, keeps the hash-chained ledger, signs the posture, receipts and witness
//! checkpoints, masks personal data before a model sees it and forwards the request to the model.
//!
//! Run on its own ([`http`]), it is a small gateway to try what Open Agent Attestation (OAA)
//! describes: send a request, read the signed receipt, verify the ledger. In Malgra the same code
//! runs inside the gateway, which decides *which* policy applies (profiles, tenant rules, the
//! control plane) and hands it to Core; Core puts that policy's hash in every receipt.
//!
//! Licensed under Apache-2.0 (see LICENSE in this crate).

pub mod attest;
pub mod caller;
pub mod cli;
pub mod client;
pub mod cose;
pub mod headers;
pub mod audit;
pub mod build;
pub mod forward;
pub mod http;
pub mod pii;
pub mod policy;
pub mod proto;
pub mod receipt;
pub mod server;
pub mod tree;
pub mod treelog;
pub mod upstream;
pub mod verify;
pub mod witness;

/// The ledger: the name the Core design uses for [`audit`].
pub use audit as ledger;
