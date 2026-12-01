use colophon_core::domains::saved::{image_candidate_id, source_id};
use colophon_ffi::v05::{
    saved_image_candidate_id, saved_source_id, saved_verify_source_manifest, AccountError,
};
use serde_json::json;

#[test]
fn identities_and_manifest_check_match_the_reducer() -> Result<(), Box<dyn std::error::Error>> {
    let mut manifest = json!({
        "metadata": {"digest": "a".repeat(64), "size": 3, "mediaType": "application/json"},
        "mediaType": "text/plain", "origin": {"kind": "browserExtraction"},
        "capturedAt": "2026-11-06T00:00:00Z", "extractionVersion": 1, "coverage": "complete"
    });
    let id = saved_source_id(manifest.to_string())?;
    assert_eq!(id, source_id(&manifest)?);
    manifest["id"] = json!(id);
    saved_verify_source_manifest(manifest.to_string())?;
    manifest["id"] = json!("different");
    assert!(saved_verify_source_manifest(manifest.to_string()).is_err());
    assert!(saved_source_id("[".into()).is_err());

    let candidate =
        json!({"itemID":"item","source":id,"index":2,"sourceURL":"https://example.org/image"});
    assert_eq!(
        saved_image_candidate_id(candidate.to_string())?,
        image_candidate_id(&candidate)?
    );
    Ok(())
}

fn malformed(result: Result<String, AccountError>) -> bool {
    matches!(result, Err(AccountError::Malformed { .. }))
}

#[test]
fn identities_refuse_missing_or_mistyped_fields() -> Result<(), Box<dyn std::error::Error>> {
    let digest = json!({"digest": "a".repeat(64)});
    for manifest in [
        json!({}),
        json!([]),
        json!(null),
        json!({"metadata": {}}),
        json!({"metadata": {"digest": 7}}),
        json!({"metadata": "digest"}),
        json!({"metadata": digest, "original": {}}),
        json!({"metadata": digest, "original": {"digest": false}}),
        json!({"metadata": digest, "original": "digest"}),
    ] {
        assert!(malformed(saved_source_id(manifest.to_string())), "{manifest}");
    }
    // A browser extraction has no original; an explicit null means the same.
    let without = saved_source_id(json!({"metadata": digest}).to_string())?;
    let null = saved_source_id(json!({"metadata": digest, "original": null}).to_string())?;
    assert_eq!(without, null);

    let candidate =
        json!({"itemID":"item","source":"s","index":0,"sourceURL":"https://example.org/i"});
    saved_image_candidate_id(candidate.to_string())?;
    assert!(malformed(saved_image_candidate_id("{}".into())));
    for (field, value) in [
        ("itemID", json!(1)),
        ("source", json!(null)),
        ("sourceURL", json!(["https://example.org/i"])),
        ("index", json!(-1)),
        ("index", json!(1.5)),
        ("index", json!("0")),
    ] {
        let mut wrong = candidate.clone();
        wrong[field] = value;
        assert!(malformed(saved_image_candidate_id(wrong.to_string())), "{wrong}");
        if let Some(fields) = wrong.as_object_mut() {
            fields.remove(field);
        }
        assert!(malformed(saved_image_candidate_id(wrong.to_string())), "{wrong}");
    }
    Ok(())
}
