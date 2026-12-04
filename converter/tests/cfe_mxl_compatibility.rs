//! Neutral regression for a zero-byte payload in native spreadsheet bodies.
use std::collections::BTreeMap;
use std::io::{Read, Write};

use flate2::{Compression, read::DeflateDecoder, write::DeflateEncoder};
use ibcmd_rs::{
    module_blob::pack_moxel_spreadsheet_blob_from_xml,
    mssql_dump::try_extract_moxel_spreadsheet_xml,
};

const SPREADSHEET: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<document xmlns="http://v8.1c.ru/8.2/data/spreadsheet" xmlns:v8="http://v8.1c.ru/8.1/data/core">
    <columns><size>3</size></columns>
    <rowsItem><index>0</index><row>
        <c><c><f>0</f><tl><v8:item><v8:lang>en</v8:lang><v8:content>Neutral</v8:content></v8:item></tl></c></c>
    </row></rowsItem>
    <defaultFormatIndex>1</defaultFormatIndex>
    <format><width>72</width></format>
</document>"#;

fn native_variant(field: &[u8]) -> Vec<u8> {
    let packed = pack_moxel_spreadsheet_blob_from_xml(SPREADSHEET).unwrap();
    let mut plain = Vec::new();
    DeflateDecoder::new(packed.blob.as_slice())
        .read_to_end(&mut plain)
        .unwrap();
    let trailer = b",0,0,1,0,0,0}";
    let position = plain
        .windows(trailer.len())
        .rposition(|bytes| bytes == trailer)
        .expect("canonical generated MOXCEL trailer");
    plain.splice(position..position, field.iter().copied());
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&plain).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn cfe_mxl_accepts_braced_zero_byte_payload_without_losing_cells() {
    let body = native_variant(br#",1,{4,0,{0},"",-1,-1,0,{{#base64:}}}"#);
    let xml = try_extract_moxel_spreadsheet_xml(&body, &BTreeMap::new()).unwrap();
    assert!(xml.contains("<v8:content>Neutral</v8:content>"));
    assert_eq!(xml.matches("<picture t=\"false\"/>").count(), 1);
}

#[test]
fn cfe_mxl_rejects_malformed_base64_payloads() {
    for field in [
        b",{#base64:=}".as_slice(),
        b",{#base64:QU?D}",
        b",{0,#base64:}",
    ] {
        let error =
            try_extract_moxel_spreadsheet_xml(&native_variant(field), &BTreeMap::new()).unwrap_err();
        assert_eq!(error.code(), "mxl.decoder.binary-container");
    }
}
