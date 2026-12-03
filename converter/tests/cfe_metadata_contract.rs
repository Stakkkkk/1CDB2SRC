//! Existing neutral CFE checks, independent of historical lib-test inputs.
//! Requires the explicitly opt-in, non-production `cfe-metadata-test-support`.
use ibcmd_rs::cfe_metadata_test_support;

#[test]
fn opt_in_omits_only_unknown_empty_ref_and_keeps_source_and_all_other_xml() {
    cfe_metadata_test_support::run_check("opt_in_omits_only_unknown_empty_ref_and_keeps_source_and_all_other_xml").expect("registered neutral check");
}

#[test]
fn known_default_is_identical_with_and_without_the_opt_in() {
    cfe_metadata_test_support::run_check("known_default_is_identical_with_and_without_the_opt_in").expect("registered neutral check");
}

#[test]
fn known_different_owner_is_not_relabelled_as_unknown() {
    cfe_metadata_test_support::run_check("known_different_owner_is_not_relabelled_as_unknown").expect("registered neutral check");
}

#[test]
fn ambiguous_owner_or_pattern_is_never_omitted() {
    cfe_metadata_test_support::run_check("ambiguous_owner_or_pattern_is_never_omitted").expect("registered neutral check");
}

#[test]
fn absent_or_case_ambiguous_pattern_type_is_not_a_supported_projection() {
    cfe_metadata_test_support::run_check("absent_or_case_ambiguous_pattern_type_is_not_a_supported_projection").expect("registered neutral check");
}

#[test]
fn object_reference_binding_prevents_unknown_owner_classification() {
    cfe_metadata_test_support::run_check("object_reference_binding_prevents_unknown_owner_classification").expect("registered neutral check");
}

#[test]
fn nonempty_unresolved_reference_cannot_use_the_empty_ref_policy() {
    cfe_metadata_test_support::run_check("nonempty_unresolved_reference_cannot_use_the_empty_ref_policy").expect("registered neutral check");
}

#[test]
fn malformed_wrapper_and_duplicate_attribute_identity_fail_closed() {
    cfe_metadata_test_support::run_check("malformed_wrapper_and_duplicate_attribute_identity_fail_closed").expect("registered neutral check");
}

#[test]
fn malformed_and_duplicate_pattern_identifiers_are_not_omissions() {
    cfe_metadata_test_support::run_check("malformed_and_duplicate_pattern_identifiers_are_not_omissions").expect("registered neutral check");
}

#[test]
fn missing_target_or_a_second_omission_does_not_pass_the_attribute_join() {
    cfe_metadata_test_support::run_check("missing_target_or_a_second_omission_does_not_pass_the_attribute_join").expect("registered neutral check");
}

#[test]
fn unresolved_defaults_xml_binding_requires_one_metadata_attribute_and_no_value() {
    cfe_metadata_test_support::run_check("unresolved_defaults_xml_binding_requires_one_metadata_attribute_and_no_value").expect("registered neutral check");
}
