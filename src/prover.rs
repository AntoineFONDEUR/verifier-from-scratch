use num_traits::Zero;
use stwo::core::channel::Blake2sChannel;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::core::pcs::PcsConfig;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof::StarkProof;
use stwo::core::vcs::blake2_merkle::{Blake2sMerkleChannel, Blake2sMerkleHasher};
use stwo::prover::backend::{simd::SimdBackend, Column};
use stwo::prover::poly::circle::PolyOps;
use stwo::prover::{prove, CommitmentSchemeProver, ProvingError};
use stwo_constraint_framework::TraceLocationAllocator;
use stwo_examples::wide_fibonacci::{WideFibonacciComponent, WideFibonacciEval};

pub const FIB_SEQUENCE_LENGTH: usize = 100;
pub const LOG_N_INSTANCES: u32 = 4;

/// Custom proof generation function for wide fibonacci
/// This will be extended to trace the proving steps
pub fn prove_wide_fibonacci(
    channel: &mut Blake2sChannel,
    config: PcsConfig,
) -> Result<StarkProof<Blake2sMerkleHasher>, ProvingError> {
    // Precompute twiddles
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(LOG_N_INSTANCES + 1 + config.fri_config.log_blowup_factor)
            .circle_domain()
            .half_coset,
    );

    // Setup protocol
    let mut commitment_scheme =
        CommitmentSchemeProver::<SimdBackend, Blake2sMerkleChannel>::new(config, &twiddles);

    // Preprocessed trace (empty for wide fibonacci)
    let mut tree_builder = commitment_scheme.tree_builder();
    tree_builder.extend_evals([]);
    tree_builder.commit(channel);

    // Create a simple trace with basic data
    let trace = (0..FIB_SEQUENCE_LENGTH)
        .map(|_| {
            let col =
                stwo::prover::backend::Col::<SimdBackend, BaseField>::zeros(1 << LOG_N_INSTANCES);
            let domain = CanonicCoset::new(LOG_N_INSTANCES).circle_domain();
            stwo::prover::poly::circle::CircleEvaluation::<
                SimdBackend,
                BaseField,
                stwo::prover::poly::BitReversedOrder,
            >::new(domain, col)
        })
        .collect::<Vec<_>>();

    let mut tree_builder = commitment_scheme.tree_builder();
    tree_builder.extend_evals(trace);
    tree_builder.commit(channel);

    // Create component
    let component = WideFibonacciComponent::new(
        &mut TraceLocationAllocator::default(),
        WideFibonacciEval::<FIB_SEQUENCE_LENGTH> {
            log_n_rows: LOG_N_INSTANCES,
        },
        SecureField::zero(),
    );

    // Generate proof
    let proof =
        prove::<SimdBackend, Blake2sMerkleChannel>(&[&component], channel, commitment_scheme)?;

    Ok(proof)
}
