//! Test-only access to the existing neutral CFE assertions.
//!
//! Integration targets compile the library as a normal dependency, so this
//! opt-in facade does not enable `cfg(test)` or load historical evidence files.
//! No production route calls this module; the feature is off by default.

/// Stable names of the eleven existing neutral assertions exposed here.
pub const CHECK_NAMES: &[&str] = &[
    "opt_in_omits_only_unknown_empty_ref_and_keeps_source_and_all_other_xml",
    "known_default_is_identical_with_and_without_the_opt_in",
    "known_different_owner_is_not_relabelled_as_unknown",
    "ambiguous_owner_or_pattern_is_never_omitted",
    "absent_or_case_ambiguous_pattern_type_is_not_a_supported_projection",
    "object_reference_binding_prevents_unknown_owner_classification",
    "nonempty_unresolved_reference_cannot_use_the_empty_ref_policy",
    "malformed_wrapper_and_duplicate_attribute_identity_fail_closed",
    "malformed_and_duplicate_pattern_identifiers_are_not_omissions",
    "missing_target_or_a_second_omission_does_not_pass_the_attribute_join",
    "unresolved_defaults_xml_binding_requires_one_metadata_attribute_and_no_value",
];

/// Run the original assertion body. A failed assertion panics into the normal
/// integration-test harness; unknown names fail rather than skipping a check.
pub fn run_check(name: &str) -> Result<(), &'static str> {
    match name {
        "opt_in_omits_only_unknown_empty_ref_and_keeps_source_and_all_other_xml" => crate::mssql_dump::unresolved_defaults::tests::opt_in_omits_only_unknown_empty_ref_and_keeps_source_and_all_other_xml(),
        "known_default_is_identical_with_and_without_the_opt_in" => crate::mssql_dump::unresolved_defaults::tests::known_default_is_identical_with_and_without_the_opt_in(),
        "known_different_owner_is_not_relabelled_as_unknown" => crate::mssql_dump::unresolved_defaults::tests::known_different_owner_is_not_relabelled_as_unknown(),
        "ambiguous_owner_or_pattern_is_never_omitted" => crate::mssql_dump::unresolved_defaults::tests::ambiguous_owner_or_pattern_is_never_omitted(),
        "absent_or_case_ambiguous_pattern_type_is_not_a_supported_projection" => crate::mssql_dump::unresolved_defaults::tests::absent_or_case_ambiguous_pattern_type_is_not_a_supported_projection(),
        "object_reference_binding_prevents_unknown_owner_classification" => crate::mssql_dump::unresolved_defaults::tests::object_reference_binding_prevents_unknown_owner_classification(),
        "nonempty_unresolved_reference_cannot_use_the_empty_ref_policy" => crate::mssql_dump::unresolved_defaults::tests::nonempty_unresolved_reference_cannot_use_the_empty_ref_policy(),
        "malformed_wrapper_and_duplicate_attribute_identity_fail_closed" => crate::mssql_dump::unresolved_defaults::tests::malformed_wrapper_and_duplicate_attribute_identity_fail_closed(),
        "malformed_and_duplicate_pattern_identifiers_are_not_omissions" => crate::mssql_dump::unresolved_defaults::tests::malformed_and_duplicate_pattern_identifiers_are_not_omissions(),
        "missing_target_or_a_second_omission_does_not_pass_the_attribute_join" => crate::mssql_dump::unresolved_defaults::tests::missing_target_or_a_second_omission_does_not_pass_the_attribute_join(),
        "unresolved_defaults_xml_binding_requires_one_metadata_attribute_and_no_value" => crate::extension::metadata_only::unresolved_defaults_tests::unresolved_defaults_xml_binding_requires_one_metadata_attribute_and_no_value(),
        _ => return Err("unknown neutral CFE contract check"),
    }
    Ok(())
}
