//! Neutral checks for source-documented controlled metadata identities.
//! No platform, CFE, client metadata, module or resource body is loaded.

use ibcmd_rs::extension::{adopted, adoption::Adoption};
use serde_json::Value;

const PROPERTIES: &[(&str, &str, &str)] = &[
    ("Catalog", "b69601f3-4cf6-11d4-9415-008048da11f9", "DefaultObjectForm"),
    ("Enum", "b69601f5-4cf6-11d4-9415-008048da11f9", "DefaultListForm"),
    ("Document", "b69601f6-4cf6-11d4-9415-008048da11f9", "DefaultChoiceForm"),
    ("Catalog", "b69601f4-4cf6-11d4-9415-008048da11f9", "DefaultFolderForm"),
    ("Catalog", "2b191b80-4ada-11d6-a3c9-0050bae0a776", "DefaultFolderChoiceForm"),
    ("ChartOfCharacteristicTypes", "53c0f725-cc2e-4a43-a19b-3740401a996b", "AuxiliaryFolderForm"),
    ("Catalog", "8c626437-9d8e-44dc-b70d-fc827b097643", "AuxiliaryFolderChoiceForm"),
    ("InformationRegister", "353c5ce0-0b3c-11d6-a3c7-0050bae0a776", "DefaultRecordForm"),
    ("CommandGroup", "a6284a90-aa5c-4d44-80e6-b7d30b01ae78", "Category"),
    ("XDTOPackage", "c8a6c337-57d5-479f-84c5-76c73e6761ee", "Namespace"),
    ("Report", "43678597-7217-4072-81e0-568f44ff6f3d", "MainDataCompositionSchema"),
];
const BLOCKS: &[(&str, &str, &str)] = &[
    ("InformationRegister", "9f36fd70-4bf4-47f6-b235-935f73aab43f", "RecordSetModule"),
    ("CommonTemplate", "8eb4fad1-1fa6-403e-970f-2c12dbb43e23", "Template"),
    ("XDTOPackage", "2153da00-9515-40fd-b57e-39adf28c839f", "Package"),
];

fn model() -> Vec<Value> {
    include_str!("../crates/ibcmd-edt/vendor/morph1c/inventory/metamodel.jsonl")
        .lines().map(|line| serde_json::from_str(line).unwrap()).collect()
}

fn documented_owners(uuid: &str) -> Vec<String> {
    model().iter().filter(|object| object["fields"].as_array().is_some_and(|fields|
        fields.iter().any(|field| field["guid"] == uuid)))
        .map(|object| object["kind"].as_str().unwrap().to_owned()).collect()
}

fn synthetic_xml(kind: &str, property: &str) -> String {
    format!("<MetaDataObject>\r\n\t<{kind} uuid=\"00000000-0000-4000-8000-000000000002\">\r\n\
        \t\t<InternalInfo/>\r\n\t\t<Properties>\r\n\t\t\t<Name>NeutralObject</Name>\r\n\
        \t\t\t<Comment/>\r\n\t\t\t<{property}>NeutralValue</{property}>\r\n\
        \t\t\t<UncontrolledProperty>DropMe</UncontrolledProperty>\r\n\t\t</Properties>\r\n\
        \t</{kind}>\r\n</MetaDataObject>\r\n")
}

fn adoption(uuid: &str, state: u8) -> Adoption {
    Adoption {
        adopted: true,
        properties: vec![(uuid.to_owned(), state)],
        extended_object: "00000000-0000-4000-8000-000000000001".to_owned(),
        widened: Vec::new(),
    }
}

#[test]
fn documented_controlled_properties_keep_source_values_and_drop_uncontrolled_ones() {
    for &(_, uuid, property) in PROPERTIES {
      for kind in documented_owners(uuid) {
        let source = synthetic_xml(&kind, property);
        let (actual, unknown) = adopted::rewrite(&source, &adoption(uuid, 2), &|_, _| panic!("no type or body decoder needed")).unwrap();
        assert!(unknown.0.is_empty(), "{kind}/{property}: {:?}", unknown.0);
        assert!(actual.contains(&format!("<{property}>NeutralValue</{property}>")), "{kind}/{property}: {actual}");
        assert!(!actual.contains("UncontrolledProperty"));
        assert!(!actual.contains("xr:PropertyState"));
        let (not_controlled, unknown) = adopted::rewrite(&source, &adoption(uuid, 0), &|_, _| panic!("no decoder needed")).unwrap();
        assert!(unknown.0.is_empty());
        assert!(!not_controlled.contains(&format!("<{property}>")), "state 0 kept {property}");
      }
    }
}

#[test]
fn documented_blocks_emit_only_extended_state_without_loading_any_body() {
    for &(_, uuid, block) in BLOCKS {
      for kind in documented_owners(uuid) {
        for state in [0, 2, 3] {
            let source = synthetic_xml(&kind, "UncontrolledBlockPlaceholder");
            let (actual, unknown) = adopted::rewrite(&source, &adoption(uuid, state), &|_, _| panic!("body decoding forbidden")).unwrap();
            assert!(unknown.0.is_empty(), "{kind}/{block}: {:?}", unknown.0);
            assert_eq!(actual.contains(&format!("<xr:Property>{block}</xr:Property>")), state == 3);
            assert_eq!(actual.contains("<xr:State>Extended</xr:State>"), state == 3);
            assert!(!actual.contains("NeutralValue") && !actual.contains("DropMe"));
        }
      }
    }
}

#[test]
fn documented_uuid_on_an_unrelated_class_remains_unknown() {
    for &(_, uuid, property) in PROPERTIES.iter().chain(BLOCKS) {
        let xml = synthetic_xml("Language", property);
        let (_, unknown) = adopted::rewrite(&xml, &adoption(uuid, 2), &|_, _| panic!("no decoder needed")).unwrap();
        assert_eq!(unknown.0, vec![uuid.to_owned()], "wrong-class UUID {uuid} was accepted");
        let (_, inactive) = adopted::rewrite(&xml, &adoption(uuid, 0), &|_, _| panic!("no decoder needed")).unwrap();
        assert!(inactive.0.is_empty(), "an inactive UUID is not controlled");
    }
}

#[test]
fn added_identities_match_the_vendored_metamodel_including_external_block_boundary() {
    // Independent source evidence: the EDT model carries UUID, name, owner,
    // serialized/external/transient flags. A body reference is never confused
    // with a serialized ordinary property merely because its name is familiar.
    let model = model();
    for (cases, is_block) in [(PROPERTIES, false), (BLOCKS, true)] {
        for &(kind, uuid, xml_name) in cases {
            let object = model.iter().find(|object| object["kind"] == kind).unwrap();
            let field = object["fields"].as_array().unwrap().iter().find(|field| field["guid"] == uuid).unwrap();
            let name = field["name"].as_str().unwrap();
            let expected_xml = format!("{}{}", name[..1].to_ascii_uppercase(), &name[1..]);
            assert_eq!(xml_name, expected_xml);
            assert_eq!(field["is_md_property"], true);
            assert_eq!(field["serialized"], !is_block);
            assert_eq!(field["external"], is_block);
            assert_eq!(field["transient"], is_block);
        }
    }
}

fn synthetic_type_xml() -> String {
    // The thin source Type is the added type; checked() supplies the own
    // check type. Neither value comes from a reference/client configuration.
    synthetic_xml("Attribute", "Type").replace(
        "\t\t\t<Type>NeutralValue</Type>\r\n",
        "\t\t\t<Type>\r\n\t\t\t\t<v8:Type>xs:string</v8:Type>\r\n\t\t\t</Type>\r\n",
    )
}

fn widened_type(state: u8, controlled_state: Option<u8>) -> Adoption {
    const TYPE: &str = "b1053250-abe6-11d4-9434-004095e12fc7";
    Adoption {
        adopted: true,
        properties: controlled_state.map(|state| vec![(TYPE.to_owned(), state)]).unwrap_or_default(),
        extended_object: "00000000-0000-0000-0000-000000000000".to_owned(),
        widened: vec![(TYPE.to_owned(), state, "neutral type tail; values already rendered by the descriptor writer".to_owned())],
    }
}

#[test]
fn widened_type_without_a_controlled_property_is_preserved_without_inventing_a_check() {
    for state in [2, 3] {
        let (actual, unknown) = adopted::rewrite(&synthetic_type_xml(), &widened_type(state, None),
            &|_, _| panic!("a widened tail alone must not read a checked type")).unwrap();
        assert!(unknown.0.is_empty());
        assert!(actual.contains("<Type xsi:type=\"xr:ExtendedProperty\">"));
        assert!(actual.contains("<xr:ExtendValue xsi:type=\"v8:TypeDescription\">"));
        assert!(actual.contains("<v8:Type>xs:string</v8:Type>"));
        assert!(actual.contains("<xr:Property>Type</xr:Property>"));
        assert!(actual.contains("<xr:State>MultiState</xr:State>"));
        assert!(!actual.contains("xr:CheckValue"));
    }
}

#[test]
fn controlled_state_two_keeps_check_value_even_if_the_widened_tail_is_state_three() {
    let called = std::cell::Cell::new(0);
    let (actual, unknown) = adopted::rewrite(&synthetic_type_xml(), &widened_type(3, Some(2)),
        &|_, indent| {
            called.set(called.get() + 1);
            Ok(format!("{indent}<v8:Type>xs:decimal</v8:Type>\r\n"))
        }).unwrap();
    assert!(unknown.0.is_empty());
    assert!(actual.contains("<xr:CheckValue xsi:type=\"v8:TypeDescription\">"));
    assert!(actual.contains("<v8:Type>xs:decimal</v8:Type>"));
    assert!(actual.contains("<v8:Type>xs:string</v8:Type>"));
    assert_eq!(called.get(), 1);
}

#[test]
fn explicit_controlled_state_three_omits_check_value() {
    let (actual, unknown) = adopted::rewrite(&synthetic_type_xml(), &widened_type(2, Some(3)),
        &|_, _| panic!("explicit controlled state 3 must not read a checked type")).unwrap();
    assert!(unknown.0.is_empty());
    assert!(actual.contains("xr:ExtendValue"));
    assert!(!actual.contains("xr:CheckValue"));
}

#[test]
fn inactive_widened_type_does_not_restore_an_uncontrolled_type() {
    let (actual, unknown) = adopted::rewrite(&synthetic_type_xml(), &widened_type(0, None),
        &|_, _| panic!("inactive type must not invoke a decoder")).unwrap();
    assert!(unknown.0.is_empty());
    assert!(!actual.contains("<Type") && !actual.contains("xr:ExtendValue"));
    assert!(!actual.contains("MultiState"));
}

#[test]
fn unknown_explicit_controlled_type_state_is_not_guessed() {
    let error = adopted::rewrite(&synthetic_type_xml(), &widened_type(3, Some(99)),
        &|_, _| panic!("unknown state must not read a checked type")).unwrap_err();
    assert!(error.to_string().contains("unknown controlled Type state"));
}

#[test]
fn defined_type_does_not_hide_an_unknown_explicit_controlled_state() {
    let source = synthetic_type_xml().replace("<Attribute ", "<DefinedType ")
        .replace("</Attribute>", "</DefinedType>");
    let error = adopted::rewrite(&source, &widened_type(3, Some(99)),
        &|_, _| panic!("DefinedType must not read a checked type")).unwrap_err();
    assert!(error.to_string().contains("unknown controlled Type state"));
}

#[test]
fn defined_type_keeps_its_known_state_two_and_three_rule_without_check_values() {
    let source = synthetic_type_xml().replace("<Attribute ", "<DefinedType ")
        .replace("</Attribute>", "</DefinedType>");
    for state in [2, 3] {
        let (actual, unknown) = adopted::rewrite(&source, &widened_type(3, Some(state)),
            &|_, _| panic!("DefinedType has no checked type in either known state")).unwrap();
        assert!(unknown.0.is_empty());
        assert!(actual.contains("xr:ExtendValue") && actual.contains("<v8:Type>xs:string</v8:Type>"));
        assert!(!actual.contains("xr:CheckValue"));
    }
}
