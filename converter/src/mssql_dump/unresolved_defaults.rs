//! Explicitly partial projection of an unresolved empty-reference default.
//!
//! This policy never guesses an alias and never edits packed or textual UUIDs.
//! Only a known code27 tabular-attribute grammar can reach this module. All
//! ordinary source/CF callers retain `Strict` and the original report shape.

use super::*;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum UnresolvedDefaultsPolicy {
    #[default]
    Strict,
    AllowUnresolvedDefaults,
}

/// One omitted XML property, not a supported or reconstructed default value.
/// The CFE caller must bind `xml_path` to its unique final descriptor output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UnresolvedDefaultProperty {
    pub owner_storage_uuid: String,
    pub attribute_uuid: String,
    pub xml_path: String,
    pub property: String,
    pub pattern_type_uuids: Vec<String>,
    pub unresolved_owner_type_uuid: String,
    pub value_uuid: String,
    pub reason: String,
    pub substitution: bool,
}

/// A missing owner is not a known different owner and not an ambiguous owner.
/// Every Pattern type must itself name a unique generated reference type.
pub(super) fn unresolved_empty_reference(
    owner_storage_uuid: &str,
    attribute_uuid: &str,
    pattern_type_uuids: &[String],
    fill_owner_type_uuid: &str,
    value_uuid: &str,
    type_index: &BTreeMap<String, String>,
    collisions: &BTreeSet<String>,
    object_refs: &BTreeMap<String, String>,
) -> Option<UnresolvedDefaultProperty> {
    if !information_register_uuid_is_zero(value_uuid)
        || !is_uuid_text(owner_storage_uuid)
        || !is_uuid_text(attribute_uuid)
        || !is_uuid_text(fill_owner_type_uuid)
        || information_register_uuid_is_zero(fill_owner_type_uuid)
        || pattern_type_uuids.is_empty()
        || collisions.iter().any(|id| id.eq_ignore_ascii_case(fill_owner_type_uuid))
        || type_index.keys().any(|id| id.eq_ignore_ascii_case(fill_owner_type_uuid))
        || object_refs.keys().any(|id| id.eq_ignore_ascii_case(fill_owner_type_uuid))
    {
        return None;
    }
    let mut seen = BTreeSet::new();
    for type_id in pattern_type_uuids {
        if !is_uuid_text(type_id)
            || !seen.insert(type_id.to_ascii_lowercase())
            || type_id.eq_ignore_ascii_case(fill_owner_type_uuid)
        {
            return None;
        }
        let reference = unique_metadata_type_reference(type_index, collisions, type_id)?;
        parse_generated_metadata_reference_owner(reference)?;
    }
    Some(UnresolvedDefaultProperty {
        owner_storage_uuid: owner_storage_uuid.to_ascii_lowercase(),
        attribute_uuid: attribute_uuid.to_ascii_lowercase(),
        xml_path: String::new(),
        property: "FillValue".to_string(),
        pattern_type_uuids: pattern_type_uuids.iter().map(|id| id.to_ascii_lowercase()).collect(),
        unresolved_owner_type_uuid: fill_owner_type_uuid.to_ascii_lowercase(),
        value_uuid: "00000000-0000-0000-0000-000000000000".to_string(),
        reason: "UNRESOLVED_EMPTY_REFERENCE_OWNER".to_string(),
        substitution: false,
    })
}

/// Omit precisely the audited field, only after the normal child decoder has
/// preserved the attribute and its unique supported reference types. Existing
/// values, duplicate identities, missing properties and missing children fail.
pub(super) fn apply_omissions(
    children: &mut [MetadataChildObject],
    omissions: &[UnresolvedDefaultProperty],
    type_index: &BTreeMap<String, String>,
    collisions: &BTreeSet<String>,
) -> bool {
    let by_uuid = omissions.iter().map(|entry| (entry.attribute_uuid.as_str(), entry)).collect::<BTreeMap<_, _>>();
    if by_uuid.len() != omissions.len() {
        return false;
    }
    fn visit(
        children: &mut [MetadataChildObject],
        by_uuid: &BTreeMap<&str, &UnresolvedDefaultProperty>,
        matched: &mut BTreeSet<String>,
        type_index: &BTreeMap<String, String>,
        collisions: &BTreeSet<String>,
    ) -> bool {
        for child in children {
            let uuid = child.header.uuid.to_ascii_lowercase();
            if let Some(omission) = by_uuid.get(uuid.as_str()) {
                let expected = omission.pattern_type_uuids.iter().map(|id| {
                    unique_metadata_type_reference(type_index, collisions, id).map(str::to_owned)
                }).collect::<Option<Vec<_>>>();
                let actual = child.value_types.iter().map(|value| match value {
                    ConstantValueType::Reference { reference } => Some(reference.clone()),
                    _ => None,
                }).collect::<Option<Vec<_>>>();
                let Some(properties) = child.properties.as_mut() else { return false };
                if child.tag != "Attribute" || expected.is_none() || expected != actual
                    || !properties.emit_fill_value || properties.fill_value.is_some()
                    || !matched.insert(uuid)
                {
                    return false;
                }
                properties.emit_fill_value = false;
            }
            if !visit(&mut child.child_objects, by_uuid, matched, type_index, collisions) {
                return false;
            }
        }
        true
    }
    let mut matched = BTreeSet::new();
    visit(children, &by_uuid, &mut matched, type_index, collisions) && matched.len() == omissions.len()
}

#[cfg(any(test, feature = "cfe-metadata-test-support"))]
pub(crate) mod tests;
