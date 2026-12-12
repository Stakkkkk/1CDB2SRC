//! Neutral tests for the revision 79 extension root, without a 1C installation.
use ibcmd_rs::{
    extension::{adoption, root},
    legacy_version::InfobaseConfigSourceVersion::{V2_20, V2_21},
};

const FRAME: &str =
    "\t\t<Properties>\r\n\t\t\t<Name>Neutral</Name>\r\n\t\t\t<Comment/>\r\n\t\t</Properties>\r\n";
const HEADER: &str = "{4,{1,0,00000000-0000-4000-8000-000000000001},\"Neutral\",{0},\"\",1,0,00000000-0000-0000-0000-000000000000,0,0,3}";

fn section(len: usize, header: &str) -> String {
    let owner = format!("{{0,{header}}}");
    let mut fields = vec!["0"; len];
    fields[0] = "79";
    fields[1] = &owner;
    fields[4..=8].fill("{0}");
    fields[14] = "\"\"";
    fields[15] = "\"1.0\"";
    fields[26] = "80318";
    fields[42] = "\"Neutral_\"";
    fields[43] = "80504";
    fields[44] = "2";
    fields[64] = "{0}";
    fields[65] = "{0}";
    format!("{{9cd510cd-abfc-11d4-9434-004095e12fc7,{{1,{{{}}}}}}}", fields.join(","))
}

#[test]
fn compatibility_comes_from_extension_not_base_or_xml_dialect() {
    for dialect in [V2_20, V2_21] {
        let xml = root::rewrite(FRAME, &section(81, HEADER), &|_| None, dialect).unwrap();
        assert!(xml.contains("<ConfigurationExtensionCompatibilityMode>Version8_5_4<"));
        assert!(!xml.contains("<CompatibilityMode>"));
        assert!(xml.contains("<NamePrefix>Neutral_</NamePrefix>"));
        assert!(xml.contains("<ConfigurationExtensionPurpose>AddOn<"));
    }
}

#[test]
fn unknown_extension_shape_or_flag_is_not_silently_accepted() {
    for len in [80, 82] {
        assert!(root::rewrite(FRAME, &section(len, HEADER), &|_| None, V2_20).is_err());
    }
    let unknown = HEADER.replace(",0,3}", ",0,4}");
    assert!(adoption::parse(&unknown).is_none());
    assert!(root::rewrite(FRAME, &section(81, &unknown), &|_| None, V2_21).is_err());
    let own = HEADER.replace("\"\",1,0,", "\"\",0,0,");
    assert!(root::rewrite(FRAME, &section(81, &own), &|_| None, V2_20).is_err());
}
