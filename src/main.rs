// openvm-k256-guest: prove a secp256k1 ECDSA signature is valid, inside OpenVM.
//
// This is the same check Ethereum performs on every transaction signature,
// but done inside a zero-knowledge proof: the guest verifies the signature
// and reveals 1 as public output 0. A valid proof attests that the
// signature is valid for the given message hash and public key.
//
// Input: three streams (see input.json), one per read_vec() call:
//   stream 0: 32-byte SHA-256 message hash (prehash)
//   stream 1: 64-byte signature (r || s, low-S)
//   stream 2: 33-byte compressed secp256k1 public key
//
// If the signature is invalid, the guest aborts and no proof can be made.
// See bad-input.json for the negative test (last byte of s flipped).

use openvm as _;
use openvm::io::{read_vec, reveal_u32};
use openvm_k256::ecdsa::{Signature, VerifyingKey};
use openvm_k256::ecdsa::signature::hazmat::PrehashVerifier;
// clippy thinks this is unused, but it is used by the init! macro below.
#[allow(unused)]
use openvm_k256::Secp256k1Point;

openvm::init!();

fn main() {
    let msg_hash = read_vec();
    let sig_bytes = read_vec();
    let pk_bytes = read_vec();

    let msg_hash: [u8; 32] = msg_hash
        .try_into()
        .expect("message hash must be 32 bytes");
    let sig_bytes: [u8; 64] = sig_bytes
        .try_into()
        .expect("signature must be 64 bytes");

    let vk = VerifyingKey::from_sec1_bytes(&pk_bytes).expect("invalid public key");
    let sig = Signature::try_from(sig_bytes.as_slice()).expect("invalid signature");
    vk.verify_prehash(&msg_hash, &sig)
        .expect("signature verification failed");

    // Reveal 1 as public output 0: the proof attests the signature is valid.
    reveal_u32(1, 0);
}
