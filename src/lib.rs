pub mod prover;
pub mod verifier;

pub const FIB_SEQUENCE_LENGTH: usize = 100;
pub const LOG_N_INSTANCES: u32 = 4;

#[cfg(test)]
mod tests {
    use crate::prover::prove_wide_fibonacci;
    use crate::verifier::custom_verify_wide_fibonacci;
    use stwo::core::channel::Blake2sChannel;
    use stwo::core::pcs::PcsConfig;

    #[test]
    fn test_custom_wide_fibonacci_prove_and_verify() {
        let config = PcsConfig::default();
        let prover_channel = &mut Blake2sChannel::default();

        // Use our custom proof generation function
        let proof_result = prove_wide_fibonacci(prover_channel, config);

        // Test that our scaffold handles the complete prove and verify flow
        match proof_result {
            Ok(proof) => {
                let verify_result = custom_verify_wide_fibonacci(proof);
                match verify_result {
                    Ok(_) => println!("Custom prove and verify flow succeeded"),
                    Err(_) => panic!("Custom verifier failed"),
                }
            }
            Err(_) => panic!("Proof generation failed"),
        }
    }
}
