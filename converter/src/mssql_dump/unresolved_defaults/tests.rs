//! Neutral grammar fixtures: no platform, CFE oracle or application bodies.
use super::*;

const OWNER: &str = "11111111-1111-4111-8111-111111111111";
const ATTRIBUTE: &str = "22222222-2222-4222-8222-222222222222";
const SECTION: &str = "33333333-3333-4333-8333-333333333333";
const PATTERN: &str = "44444444-4444-4444-8444-444444444444";
const UNRESOLVED: &str = "55555555-5555-4555-8555-555555555555";
const NIL: &str = "00000000-0000-0000-0000-000000000000";

fn fixture(fill_owner: &str, value: &str, outer_tail: &str, copies: usize) -> String {
    let header = format!("{{3,{{1,0,{ATTRIBUTE}}},\"Target\",{{1,\"en\",\"Target\"}},\"\",0,0,{NIL},0}}");
    let pattern = format!(r##"{{"Pattern",{{"#",{PATTERN}}}}}"##);
    let fill = format!(r##"{{"#",{DESIGN_TIME_REF_TYPE_UUID},{{0,{fill_owner},{value}}}}}"##);
    let payload = format!(
        "{{27,{{2,{header},{pattern}}},0,{{0}},{{0}},0,\"\",0,\
{{\"U\"}},{{\"U\"}},0,{NIL},0,0,{{5006,0}},{{3,0,0}},{{0,0}},0,{{0}},\
{fill},0,2,0}}"
    );
    let item = format!("{{{{0,{payload}}},{outer_tail}}}");
    let items = std::iter::repeat_n(item, copies).collect::<Vec<_>>().join(",");
    let section = format!(
        "{{11,66666666-6666-4666-8666-666666666666,77777777-7777-4777-8777-777777777777,\
88888888-8888-4888-8888-888888888888,99999999-9999-4999-8999-999999999999,\
{{0,{{3,{{1,0,{SECTION}}},\"Rows\",{{1,\"en\",\"Rows\"}},\"\",0,0,{NIL},0}},0,{{0}}}},0}},\
{{5d24a9d1-098e-11d6-b9b8-0050bae0a95d,{copies},{items}}}"
    );
    format!(
        "{{1,{{17,aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa,bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb,\
{{0,{{3,{{1,0,{OWNER}}},\"NeutralLoader\",{{1,\"en\",\"NeutralLoader\"}},\"\"}}}},\
{NIL},1,0,cccccccc-cccc-4ccc-8ccc-cccccccccccc,dddddddd-dddd-4ddd-8ddd-dddddddddddd,\
{NIL},{{0}},{{0}}}},{section},{{\"Pattern\"}}}}"
    )
}

fn known_types() -> BTreeMap<String, String> {
    BTreeMap::from([(PATTERN.to_string(), "cfg:CatalogRef.Items".to_string())])
}

fn parse(
    raw: &str,
    policy: UnresolvedDefaultsPolicy,
    types: &BTreeMap<String, String>,
    collisions: &BTreeSet<String>,
    objects: &BTreeMap<String, String>,
) -> Option<(DataProcessorProperties, Vec<UnresolvedDefaultProperty>)> {
    parse_data_processor_properties_from_text_with_defaults(
        raw, OWNER, types, collisions, objects, &BTreeMap::new(),
        &BTreeMap::new(), &BTreeMap::new(), policy,
    )
}

fn xml(raw: &str, properties: &DataProcessorProperties, edition: InfobaseConfigSourceVersion) -> String {
    let header = parse_metadata_header_from_text(raw, OWNER).unwrap();
    format_data_processor_source_xml(&header, properties, edition, &MetadataTypeSetLeafIndex::new())
}

#[cfg_attr(test, test)]
pub(crate) fn opt_in_omits_only_unknown_empty_ref_and_keeps_source_and_all_other_xml() {
    let raw = fixture(UNRESOLVED, NIL, "0", 1);
    let before = raw.clone();
    assert!(parse(&raw, UnresolvedDefaultsPolicy::Strict, &known_types(), &BTreeSet::new(), &BTreeMap::new()).is_none());
    let (partial, ledger) = parse(&raw, UnresolvedDefaultsPolicy::AllowUnresolvedDefaults, &known_types(), &BTreeSet::new(), &BTreeMap::new()).unwrap();
    assert_eq!(raw, before, "the decoder must not rewrite input UUIDs");
    assert_eq!(ledger.len(), 1);
    let omission = &ledger[0];
    assert_eq!(omission.owner_storage_uuid, OWNER);
    assert_eq!(omission.attribute_uuid, ATTRIBUTE);
    assert_eq!(omission.pattern_type_uuids, [PATTERN]);
    assert_eq!(omission.unresolved_owner_type_uuid, UNRESOLVED);
    assert_eq!(omission.value_uuid, NIL);
    assert_eq!(omission.property, "FillValue");
    assert_eq!(omission.reason, "UNRESOLVED_EMPTY_REFERENCE_OWNER");
    assert!(omission.xml_path.is_empty(), "CFE caller supplies its unique report binding");
    assert!(!omission.substitution);
    let known_raw = fixture(PATTERN, NIL, "0", 1);
    let (known, known_ledger) = parse(&known_raw, UnresolvedDefaultsPolicy::Strict, &known_types(), &BTreeSet::new(), &BTreeMap::new()).unwrap();
    assert!(known_ledger.is_empty());
    for edition in [InfobaseConfigSourceVersion::V2_20, InfobaseConfigSourceVersion::V2_21] {
        let original = xml(&known_raw, &known, edition);
        assert_eq!(original.matches("<FillValue").count(), 1);
        let expected = original.split_inclusive('\n').filter(|line| !line.contains("<FillValue")).collect::<String>();
        let actual = xml(&raw, &partial, edition);
        assert_eq!(actual, expected, "only the audited FillValue element may disappear");
        assert!(actual.contains(&format!(r#"<Attribute uuid="{ATTRIBUTE}">"#)));
        assert!(actual.contains("<v8:Type>cfg:CatalogRef.Items</v8:Type>"));
    }
}

#[cfg_attr(test, test)]
pub(crate) fn known_default_is_identical_with_and_without_the_opt_in() {
    let raw = fixture(PATTERN, NIL, "0", 1);
    let (strict, _) = parse(&raw, UnresolvedDefaultsPolicy::Strict, &known_types(), &BTreeSet::new(), &BTreeMap::new()).unwrap();
    let (opted, omissions) = parse(&raw, UnresolvedDefaultsPolicy::AllowUnresolvedDefaults, &known_types(), &BTreeSet::new(), &BTreeMap::new()).unwrap();
    assert!(omissions.is_empty());
    assert_eq!(xml(&raw, &strict, InfobaseConfigSourceVersion::V2_20), xml(&raw, &opted, InfobaseConfigSourceVersion::V2_20));
}

#[cfg_attr(test, test)]
pub(crate) fn known_different_owner_is_not_relabelled_as_unknown() {
    let raw = fixture(UNRESOLVED, NIL, "0", 1);
    let mut types = known_types();
    types.insert(UNRESOLVED.to_string(), "cfg:CatalogRef.OtherItems".to_string());
    assert!(parse(&raw, UnresolvedDefaultsPolicy::AllowUnresolvedDefaults, &types, &BTreeSet::new(), &BTreeMap::new()).is_none());
}

#[cfg_attr(test, test)]
pub(crate) fn ambiguous_owner_or_pattern_is_never_omitted() {
    let raw = fixture(UNRESOLVED, NIL, "0", 1);
    for collision in [UNRESOLVED, PATTERN] {
        assert!(parse(&raw, UnresolvedDefaultsPolicy::AllowUnresolvedDefaults, &known_types(), &BTreeSet::from([collision.to_string()]), &BTreeMap::new()).is_none());
    }
}

#[cfg_attr(test, test)]
pub(crate) fn absent_or_case_ambiguous_pattern_type_is_not_a_supported_projection() {
    let raw = fixture(UNRESOLVED, NIL, "0", 1);
    assert!(parse(&raw, UnresolvedDefaultsPolicy::AllowUnresolvedDefaults, &BTreeMap::new(), &BTreeSet::new(), &BTreeMap::new()).is_none());
    let mut types = known_types();
    // Two distinct keys of the same UUID must not pick one QName by map order.
    let key = "abcdefab-cdef-4abc-8def-abcdefabcdef";
    types.clear();
    types.insert(key.to_string(), "cfg:CatalogRef.Items".to_string());
    types.insert(key.to_uppercase(), "cfg:CatalogRef.OtherItems".to_string());
    assert!(unresolved_empty_reference(OWNER, ATTRIBUTE, &[key.to_string()], UNRESOLVED, NIL, &types, &BTreeSet::new(), &BTreeMap::new()).is_none());
}

#[cfg_attr(test, test)]
pub(crate) fn object_reference_binding_prevents_unknown_owner_classification() {
    let raw = fixture(UNRESOLVED, NIL, "0", 1);
    let objects = BTreeMap::from([(UNRESOLVED.to_string(), "Catalog.OtherItems".to_string())]);
    assert!(parse(&raw, UnresolvedDefaultsPolicy::AllowUnresolvedDefaults, &known_types(), &BTreeSet::new(), &objects).is_none());
}

#[cfg_attr(test, test)]
pub(crate) fn nonempty_unresolved_reference_cannot_use_the_empty_ref_policy() {
    let raw = fixture(UNRESOLVED, "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", "0", 1);
    assert!(parse(&raw, UnresolvedDefaultsPolicy::AllowUnresolvedDefaults, &known_types(), &BTreeSet::new(), &BTreeMap::new()).is_none());
    assert!(unresolved_empty_reference(OWNER, ATTRIBUTE, &[PATTERN.to_string()], UNRESOLVED, "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", &known_types(), &BTreeSet::new(), &BTreeMap::new()).is_none());
}

#[cfg_attr(test, test)]
pub(crate) fn malformed_wrapper_and_duplicate_attribute_identity_fail_closed() {
    for raw in [fixture(UNRESOLVED, NIL, "1", 1), fixture(UNRESOLVED, NIL, "0", 2)] {
        assert!(parse(&raw, UnresolvedDefaultsPolicy::AllowUnresolvedDefaults, &known_types(), &BTreeSet::new(), &BTreeMap::new()).is_none());
    }
}

#[cfg_attr(test, test)]
pub(crate) fn malformed_and_duplicate_pattern_identifiers_are_not_omissions() {
    for pattern in [vec!["not-a-uuid".to_string()], vec![PATTERN.to_string(), PATTERN.to_string()]] {
        assert!(unresolved_empty_reference(OWNER, ATTRIBUTE, &pattern, UNRESOLVED, NIL, &known_types(), &BTreeSet::new(), &BTreeMap::new()).is_none());
    }
}

#[cfg_attr(test, test)]
pub(crate) fn missing_target_or_a_second_omission_does_not_pass_the_attribute_join() {
    let omission = unresolved_empty_reference(OWNER, ATTRIBUTE, &[PATTERN.to_string()], UNRESOLVED, NIL, &known_types(), &BTreeSet::new(), &BTreeMap::new()).unwrap();
    assert!(!apply_omissions(&mut [], &[omission.clone()], &known_types(), &BTreeSet::new()));
    assert!(!apply_omissions(&mut [], &[omission.clone(), omission], &known_types(), &BTreeSet::new()));
}
