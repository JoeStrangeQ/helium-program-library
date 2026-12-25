use anchor_lang::{
  prelude::*,
  solana_program::{ed25519_program::ID as ED25519_ID, instruction::Instruction},
};

use crate::error::ErrorCode;

/// Verify Ed25519Program instruction and get the data from it
pub fn verify_ed25519_ix(ix: &Instruction, pubkey: &[u8]) -> Result<Vec<u8>> {
  if ix.program_id != ED25519_ID {
    return Err(error!(ErrorCode::SigVerificationFailed));
  }

  check_ed25519_data(&ix.data, pubkey)
}

/// Verify serialized Ed25519Program instruction data
pub fn check_ed25519_data(data: &[u8], pubkey: &[u8]) -> Result<Vec<u8>> {
  // According to this layout used by the Ed25519Program
  // https://github.com/solana-labs/solana-web3.js/blob/master/src/ed25519-program.ts#L33

  const HEADER_LEN: usize = 16; // 2*u8 + 7*u16
  const PUBKEY_LEN: usize = 32;

  if pubkey.len() != PUBKEY_LEN || data.len() < HEADER_LEN + PUBKEY_LEN {
    return Err(error!(ErrorCode::SigVerificationFailed));
  }

  let num_signatures = &data[0..1]; // Byte  0
  let padding = &data[1..2]; // Byte  1
  let signature_offset = &data[2..=3]; // Bytes 2,3
  let signature_instruction_index = &data[4..=5]; // Bytes 4,5
  let public_key_offset = &data[6..=7]; // Bytes 6,7
  let public_key_instruction_index = &data[8..=9]; // Bytes 8,9
  let message_data_offset = u16::from_le_bytes([data[10], data[11]]) as usize;
  let message_data_size = u16::from_le_bytes([data[12], data[13]]) as usize;
  let message_instruction_index = &data[14..=15]; // Bytes 14,15

  let exp_public_key_offset: u16 = HEADER_LEN as u16;
  let exp_signature_offset: u16 = exp_public_key_offset + PUBKEY_LEN as u16;
  let exp_num_signatures: u8 = 1;

  // Header
  if num_signatures != &[exp_num_signatures]
    || padding != &[0u8]
    || signature_offset != exp_signature_offset.to_le_bytes()
    || signature_instruction_index != u16::MAX.to_le_bytes()
    || public_key_offset != exp_public_key_offset.to_le_bytes()
    || public_key_instruction_index != u16::MAX.to_le_bytes()
    || message_instruction_index != u16::MAX.to_le_bytes()
  {
    return Err(error!(ErrorCode::SigVerificationFailed));
  }

  // Arguments
  let data_pubkey = &data[HEADER_LEN..HEADER_LEN + PUBKEY_LEN]; // Bytes 16..48
  if data_pubkey != pubkey {
    return Err(error!(ErrorCode::SigVerificationFailed));
  }

  let message_end = message_data_offset
    .checked_add(message_data_size)
    .ok_or_else(|| error!(ErrorCode::SigVerificationFailed))?;
  let data_msg = data
    .get(message_data_offset..message_end)
    .ok_or_else(|| error!(ErrorCode::SigVerificationFailed))?;

  Ok(data_msg.to_vec())
}

#[cfg(test)]
mod tests {
  use super::*;

  fn build_ed25519_ix_data(pubkey: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(16 + 32 + 64 + msg.len());
    data.push(1u8); // num_signatures
    data.push(0u8); // padding
    data.extend_from_slice(&48u16.to_le_bytes()); // signature_offset
    data.extend_from_slice(&u16::MAX.to_le_bytes()); // signature_instruction_index
    data.extend_from_slice(&16u16.to_le_bytes()); // public_key_offset
    data.extend_from_slice(&u16::MAX.to_le_bytes()); // public_key_instruction_index
    data.extend_from_slice(&112u16.to_le_bytes()); // message_data_offset
    data.extend_from_slice(&(msg.len() as u16).to_le_bytes()); // message_data_size
    data.extend_from_slice(&u16::MAX.to_le_bytes()); // message_instruction_index
    data.extend_from_slice(pubkey);
    data.extend_from_slice(&[0xAAu8; 64]); // signature placeholder
    data.extend_from_slice(msg);
    data
  }

  #[test]
  fn rejects_short_and_empty_slices_without_panicking() {
    let pk = [7u8; 32];
    assert!(check_ed25519_data(&[], &pk).is_err());
    assert!(check_ed25519_data(&[0u8, 0u8], &pk).is_err());
    assert!(check_ed25519_data(&[1u8; 47], &pk).is_err());
  }

  #[test]
  fn rejects_out_of_bounds_message_offsets_without_panicking() {
    let pk = [7u8; 32];
    let mut data = build_ed25519_ix_data(&pk, b"hello");
    // Point message_data_offset past end of slice (e.g., cross-instruction offset)
    data[10..12].copy_from_slice(&500u16.to_le_bytes());
    data[12..14].copy_from_slice(&64u16.to_le_bytes());
    assert!(check_ed25519_data(&data, &pk).is_err());

    // Extreme u16::MAX offset + size
    data[10..12].copy_from_slice(&u16::MAX.to_le_bytes());
    data[12..14].copy_from_slice(&u16::MAX.to_le_bytes());
    assert!(check_ed25519_data(&data, &pk).is_err());
  }

  #[test]
  fn accepts_valid_ed25519_instruction_data() {
    let pk = [9u8; 32];
    let msg = b"set_current_rewards";
    let data = build_ed25519_ix_data(&pk, msg);
    assert_eq!(check_ed25519_data(&data, &pk).unwrap(), msg.to_vec());
  }
}
