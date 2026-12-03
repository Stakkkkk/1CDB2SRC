//! A deliberately partial CFE projection: definition XML, never body payloads.
//!
//! The CF archive reader has already read the packed bytes. This boundary
//! excludes suffixed module/form/resource entries before any family decoder;
//! it does not claim to avoid physical reads or container structural validation.

use std::{collections::BTreeSet, path::{Component, Path}};

use anyhow::{Context, Result, ensure};
use quick_xml::{NsReader, name::ResolveResult, events::Event};
use ibcmd_cf::archive::PackedCfArchive;
use serde::Serialize;

use crate::{legacy_version::InfobaseConfigSourceVersion, mssql_dump};
use crate::mssql_dump::unresolved_defaults::{UnresolvedDefaultProperty, UnresolvedDefaultsPolicy};

#[derive(Debug, Serialize)]
pub struct SkippedEntry {
    pub logical_name: String,
    pub packed_bytes: usize,
    pub reason: &'static str,
}

/// Omission by policy is separate from an opaque/failed metadata descriptor.
/// An accepted metadata-only projection is never a full source/load tree.
#[derive(Debug, Serialize)]
pub struct MetadataOnlyScope {
    pub mode: &'static str,
    pub partial_tree: bool,
    pub config_dump_info: &'static str,
    pub module_bodies: &'static str,
    pub resource_bodies: &'static str,
    pub packed_payloads_read: bool,
    pub skipped_entries: Vec<SkippedEntry>,
    pub unresolved_default_properties: Vec<UnresolvedDefaultProperty>,
}

pub fn export(
    archive: PackedCfArchive,
    output_dir: &Path,
    overwrite: bool,
    source_version: InfobaseConfigSourceVersion,
) -> Result<(mssql_dump::StorageImageSourceExportReport, MetadataOnlyScope)> {
    export_with_defaults(archive, output_dir, overwrite, source_version, false)
}

pub fn export_with_defaults(
    archive: PackedCfArchive,
    output_dir: &Path,
    overwrite: bool,
    source_version: InfobaseConfigSourceVersion,
    allow_unresolved_defaults: bool,
) -> Result<(mssql_dump::StorageImageSourceExportReport, MetadataOnlyScope)> {
    ensure!(super::is_extension(&archive), "--metadata-only requires a CFE (configinfo present, root absent)");
    // Never leave a prior full tree's BSL/assets beside a metadata-only tree.
    // In particular --overwrite is not permission to delete unrelated files.
    ensure!(!output_dir.exists() || std::fs::read_dir(output_dir)?.next().is_none(),
        "metadata-only export requires a new or empty output directory");
    let physical_entries = archive.entries().len();
    let (_, profile, entries) = archive.into_parts();
    let mut definitions = Vec::new();
    let mut skipped_entries = Vec::new();
    for entry in entries {
        let (name, payload) = entry.into_parts();
        // A definition is the bare UUID record. A body's owner UUID plus a
        // suffix is not a descriptor, even if its contents happen to be XML
        // or BSL. In particular, never probe a .0 body to guess its kind.
        if name.len() == 36 && uuid::Uuid::parse_str(&name).is_ok() {
            definitions.push((name, payload));
        } else {
            skipped_entries.push(SkippedEntry {
                logical_name: name,
                packed_bytes: payload.len(),
                reason: "not_metadata_definition",
            });
        }
    }
    ensure!(!definitions.is_empty(), "CFE contains no metadata definition records");
    // Root/adoption rewrites read descriptor rows only. No predefined-data,
    // form or module body is retained for a post-export rewrite.
    let extension_definitions = definitions.clone();
    let policy = if allow_unresolved_defaults {
        UnresolvedDefaultsPolicy::AllowUnresolvedDefaults
    } else { UnresolvedDefaultsPolicy::Strict };
    let (report, mut unresolved_default_properties) = mssql_dump::export_metadata_definition_entries_to_source_with_defaults(
        profile.as_str(), definitions, output_dir, overwrite, source_version, policy,
    )?;
    let mut report = super::finish_extension_with_policy(
        report, Some(extension_definitions), output_dir, source_version,
        super::AdoptionPolicy::MetadataOnly,
    )?;
    report.storage.physical_entries = physical_entries;
    ensure!(allow_unresolved_defaults || unresolved_default_properties.is_empty(),
        "strict metadata export returned unresolved default properties");
    bind_unresolved_properties(&report, &mut unresolved_default_properties, output_dir)?;
    Ok((report, MetadataOnlyScope {
        mode: "definitions_only",
        partial_tree: true,
        config_dump_info: "omitted",
        module_bodies: "not_decoded_or_emitted",
        resource_bodies: "not_decoded_or_emitted",
        packed_payloads_read: true,
        skipped_entries,
        unresolved_default_properties,
    }))
}


/// Bind each typed omission to one generated definition and one attribute.
/// This never substitutes a UUID or writes a value. The partial report must
/// match the XML which will be inspected again by the Python entry.
fn bind_unresolved_properties(
    report: &mssql_dump::StorageImageSourceExportReport,
    omissions: &mut [UnresolvedDefaultProperty],
    output_dir: &Path,
) -> Result<()> {
    let mut unique = BTreeSet::new();
    for omission in omissions.iter_mut() {
        let owner = uuid::Uuid::parse_str(&omission.owner_storage_uuid)?;
        let attribute = uuid::Uuid::parse_str(&omission.attribute_uuid)?;
        let unresolved = uuid::Uuid::parse_str(&omission.unresolved_owner_type_uuid)?;
        ensure!(omission.property == "FillValue" && omission.reason == "UNRESOLVED_EMPTY_REFERENCE_OWNER"
            && !omission.substitution && uuid::Uuid::parse_str(&omission.value_uuid)?.is_nil()
            && !owner.is_nil() && !attribute.is_nil() && !unresolved.is_nil(), "invalid unresolved default ledger");
        let patterns = omission.pattern_type_uuids.iter().map(|value| uuid::Uuid::parse_str(value))
            .collect::<std::result::Result<BTreeSet<_>, _>>()?;
        ensure!(!patterns.is_empty() && patterns.len() == omission.pattern_type_uuids.len()
            && !patterns.contains(&unresolved) && !patterns.contains(&uuid::Uuid::nil()), "invalid unresolved default pattern types");
        ensure!(unique.insert((owner, attribute)), "duplicate unresolved default property");
        let bindings: Vec<_> = report.storage.entries.iter()
            .filter(|entry| uuid::Uuid::parse_str(&entry.logical_key).ok() == Some(owner)
                && uuid::Uuid::parse_str(&entry.logical_name).ok() == Some(owner))
            .collect();
        ensure!(bindings.len() == 1 && bindings[0].outputs.len() == 1, "unresolved default has no unique storage/output binding");
        let relative = &bindings[0].outputs[0];
        ensure!(!relative.is_empty() && !relative.contains(['\\', ':']) && relative.ends_with(".xml")
            && relative.split('/').all(|part| !part.is_empty() && part != "." && part != "..")
            && Path::new(relative).components().all(|part| matches!(part, Component::Normal(_))), "invalid unresolved default output path");
        ensure!(omission.xml_path.is_empty(), "unresolved default path must be assigned from the export report");
        let xml = std::fs::read_to_string(output_dir.join(relative))?;
        validate_omitted_default(&xml, owner, attribute).context("unresolved default does not match generated XML")?;
        omission.xml_path = relative.clone();
    }
    omissions.sort_by(|a,b| (&a.owner_storage_uuid, &a.attribute_uuid, &a.xml_path)
        .cmp(&(&b.owner_storage_uuid, &b.attribute_uuid, &b.xml_path)));
    Ok(())
}

fn validate_omitted_default(xml: &str, owner: uuid::Uuid, attribute: uuid::Uuid) -> Result<()> {
    let mut reader = NsReader::from_str(xml);
    let mut depth = 0usize;
    let mut owner_count = 0usize;
    let mut attribute_count = 0usize;
    let mut active_attribute = None;
    let mut active_properties = None;
    let mut properties_count = 0usize;
    loop {
        let event = reader.read_event()?;
        match &event {
            Event::Start(node) | Event::Empty(node) => {
                let current = depth + 1;
                let (namespace, name) = reader.resolve_element(node.name());
                let metadata_namespace = matches!(namespace, ResolveResult::Bound(ns)
                    if ns.as_ref() == b"http://v8.1c.ru/8.3/MDClasses");
                let mut identity = None;
                for value in node.attributes() {
                    let value = value?;
                    if value.key.as_ref() == b"uuid" {
                        identity = Some(uuid::Uuid::parse_str(std::str::from_utf8(value.value.as_ref())?)?);
                    }
                }
                if metadata_namespace && current == 2 && name.as_ref() == b"DataProcessor" && identity == Some(owner) { owner_count += 1; }
                if metadata_namespace && name.as_ref() == b"Attribute" && identity == Some(attribute) {
                    attribute_count += 1;
                    ensure!(active_attribute.is_none(), "nested duplicate attribute UUID");
                    active_attribute = Some(current);
                }
                if metadata_namespace && active_attribute.is_some_and(|level| current == level + 1) && name.as_ref() == b"Properties" {
                    properties_count += 1;
                    active_properties = Some(current);
                }
                ensure!(!(active_properties.is_some_and(|level| current == level + 1) && name.as_ref() == b"FillValue"),
                    "unresolved FillValue was emitted or substituted");
                if matches!(&event, Event::Start(_)) { depth = current; }
                else {
                    if active_attribute == Some(current) { active_attribute = None; }
                    if active_properties == Some(current) { active_properties = None; }
                }
            }
            Event::End(_) => {
                if active_attribute == Some(depth) { active_attribute = None; }
                if active_properties == Some(depth) { active_properties = None; }
                depth = depth.checked_sub(1).context("unbalanced XML")?;
            }
            Event::DocType(_) => anyhow::bail!("DTD is not metadata XML"),
            Event::Eof => break,
            _ => {}
        }
    }
    ensure!(depth == 0 && owner_count == 1 && attribute_count == 1 && properties_count == 1,
        "unresolved default requires one owner, one attribute and its Properties");
    Ok(())
}

#[cfg(any(test, feature = "cfe-metadata-test-support"))]
pub(crate) mod unresolved_defaults_tests {
    use super::*;
    const OWNER: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const ATTRIBUTE: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

    fn attribute(extra: &str) -> String {
        format!("<Attribute uuid=\"{ATTRIBUTE}\"><Properties><Name>Target</Name>{extra}</Properties></Attribute>")
    }
    fn document(children: &str) -> String {
        format!("<MetaDataObject xmlns=\"http://v8.1c.ru/8.3/MDClasses\"><DataProcessor uuid=\"{OWNER}\"><Properties><Name>NeutralImport</Name></Properties><ChildObjects><TabularSection uuid=\"cccccccc-cccc-4ccc-8ccc-cccccccccccc\"><Properties><Name>Rows</Name></Properties><ChildObjects>{children}</ChildObjects></TabularSection></ChildObjects></DataProcessor></MetaDataObject>")
    }
    #[cfg_attr(test, test)]
    pub(crate) fn unresolved_defaults_xml_binding_requires_one_metadata_attribute_and_no_value() {
        let owner = uuid::Uuid::parse_str(OWNER).unwrap();
        let target = uuid::Uuid::parse_str(ATTRIBUTE).unwrap();
        let valid = document(&attribute(""));
        assert!(validate_omitted_default(&valid, owner, target).is_ok());
        let invalid = [
            document(&attribute("<FillValue/>")),
            document(&(attribute("") + &attribute(""))),
            valid.replace("DataProcessor", "Catalog"),
            valid.replace("http://v8.1c.ru/8.3/MDClasses", "urn:not-metadata"),
            valid.replace(ATTRIBUTE, "dddddddd-dddd-4ddd-8ddd-dddddddddddd"),
            document("<EnumValue uuid=\"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb\"><Properties><Name>Other</Name></Properties></EnumValue>"),
        ];
        for xml in invalid { assert!(validate_omitted_default(&xml, owner, target).is_err(), "{xml}"); }
    }
}
