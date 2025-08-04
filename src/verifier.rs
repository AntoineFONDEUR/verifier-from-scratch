use core::iter::zip;
use itertools::Itertools;
use num_traits::Zero;
use stwo::core::air::{Component, Components};
use stwo::core::channel::{Blake2sChannel, Channel};
use stwo::core::circle::CirclePoint;
use stwo::core::fields::qm31::{SecureField, SECURE_EXTENSION_DEGREE};
use stwo::core::fri::{CirclePolyDegreeBound, FriVerifier};
use stwo::core::pcs::{
    quotients::{fri_answers, PointSample},
    CommitmentSchemeVerifier,
};
use stwo::core::proof::StarkProof;
use stwo::core::vcs::blake2_merkle::{Blake2sMerkleChannel, Blake2sMerkleHasher};
use stwo::core::verifier::VerificationError;
use stwo_constraint_framework::TraceLocationAllocator;
use stwo_examples::wide_fibonacci::{WideFibonacciComponent, WideFibonacciEval};

pub const FIB_SEQUENCE_LENGTH: usize = 100;
pub const LOG_N_INSTANCES: u32 = 4;
pub const PREPROCESSED_TRACE_IDX: usize = 0;

/// Custom verifier scaffold that mirrors the wide fibonacci verification flow
/// This will be extended to retrace the verification steps
pub fn custom_verify_wide_fibonacci(
    proof: StarkProof<Blake2sMerkleHasher>,
) -> Result<(), VerificationError> {
    let channel = &mut Blake2sChannel::default();

    let pcs_config = proof.0.config;
    let commitment_scheme = &mut CommitmentSchemeVerifier::<Blake2sMerkleChannel>::new(pcs_config);

    let component = WideFibonacciComponent::new(
        &mut TraceLocationAllocator::default(),
        WideFibonacciEval::<FIB_SEQUENCE_LENGTH> {
            log_n_rows: LOG_N_INSTANCES,
        },
        SecureField::zero(),
    );

    // Retrieve the expected column sizes in each commitment interaction, from the AIR.
    let sizes = component.trace_log_degree_bounds();

    // Preprocessed columns commitment
    commitment_scheme.commit(proof.0.commitments[0], &sizes[0], channel);

    // Trace columns commitment
    commitment_scheme.commit(proof.0.commitments[1], &sizes[1], channel);

    // Unfolded verify function implementation
    let n_preprocessed_columns = commitment_scheme.trees[PREPROCESSED_TRACE_IDX]
        .column_log_sizes
        .len();

    let components = Components {
        components: vec![&component],
        n_preprocessed_columns,
    };

    let random_coeff = channel.draw_secure_felt();

    // Read composition polynomial commitment.
    commitment_scheme.commit(
        *proof.0.commitments.last().unwrap(),
        &[components.composition_log_degree_bound(); SECURE_EXTENSION_DEGREE],
        channel,
    );

    // Draw OODS point.
    let oods_point = CirclePoint::<SecureField>::get_random_point(channel);

    // Get mask sample points relative to oods point.
    let mut sample_points = components.mask_points(oods_point);
    // Add the composition polynomial mask points.
    sample_points.push(vec![vec![oods_point]; SECURE_EXTENSION_DEGREE]);

    let _sample_points_by_column = sample_points.as_cols_ref().flatten();

    // Extract composition trace Out-Of-Domain-Sample evaluation from the mask
    // Inlined from StarkProof::extract_composition_oods_eval
    let composition_oods_eval = {
        let [.., composition_mask] = &**proof.sampled_values else {
            return Err(VerificationError::InvalidStructure(
                "Unexpected sampled_values structure".to_string(),
            ));
        };
        let coordinate_evals: [SecureField; SECURE_EXTENSION_DEGREE] = composition_mask
            .iter()
            .map(|columns| {
                let &[eval] = &columns[..] else {
                    return None;
                };
                Some(eval)
            })
            .collect::<Option<Vec<_>>>()
            .ok_or(VerificationError::InvalidStructure(
                "Invalid composition mask structure".to_string(),
            ))?
            .try_into()
            .map_err(|_| {
                VerificationError::InvalidStructure(
                    "Wrong number of coordinate evaluations".to_string(),
                )
            })?;
        SecureField::from_partial_evals(coordinate_evals)
    };

    if composition_oods_eval
        != components.eval_composition_polynomial_at_point(
            oods_point,
            &proof.sampled_values,
            random_coeff,
        )
    {
        return Err(VerificationError::OodsNotMatching);
    }

    // Unfolded verify_values function implementation
    channel.mix_felts(&proof.sampled_values.clone().flatten_cols());
    let random_coeff = channel.draw_secure_felt();

    let bounds = commitment_scheme
        .trees
        .as_ref()
        .map(|tree| tree.column_log_sizes.clone())
        .flatten()
        .into_iter()
        .sorted()
        .rev()
        .dedup()
        .map(|log_size| {
            CirclePolyDegreeBound::new(
                log_size - commitment_scheme.config.fri_config.log_blowup_factor,
            )
        })
        .collect_vec();

    // FRI commitment phase on OODS quotients.
    let mut fri_verifier = FriVerifier::<Blake2sMerkleChannel>::commit(
        channel,
        commitment_scheme.config.fri_config,
        proof.fri_proof.clone(),
        bounds,
    )?;

    // Verify proof of work.
    channel.mix_u64(proof.proof_of_work);
    if channel.trailing_zeros() < commitment_scheme.config.pow_bits {
        return Err(VerificationError::ProofOfWork);
    }

    // Get FRI query positions.
    let query_positions_per_log_size = fri_verifier.sample_query_positions(channel);

    // Verify merkle decommitments.
    commitment_scheme
        .trees
        .as_ref()
        .zip_eq(proof.decommitments.clone())
        .zip_eq(proof.queried_values.clone())
        .map(|((tree, decommitment), queried_values)| {
            tree.verify(&query_positions_per_log_size, queried_values, decommitment)
        })
        .0
        .into_iter()
        .collect::<Result<(), _>>()?;

    // Answer FRI queries.
    let samples = sample_points
        .zip_cols(proof.sampled_values.clone())
        .map_cols(|(sampled_points, sampled_values)| {
            zip(sampled_points, sampled_values)
                .map(|(point, value)| PointSample { point, value })
                .collect_vec()
        });

    let n_columns_per_log_size = commitment_scheme
        .trees
        .as_ref()
        .map(|tree| &tree.n_columns_per_log_size);

    let fri_answers = fri_answers(
        commitment_scheme
            .trees
            .as_ref()
            .map(|tree| tree.column_log_sizes.clone()),
        samples,
        random_coeff,
        &query_positions_per_log_size,
        proof.queried_values.clone(),
        n_columns_per_log_size,
    )?;

    fri_verifier.decommit(fri_answers)?;

    Ok(())
}
