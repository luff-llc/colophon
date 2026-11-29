use colophon_core::domains::saved::{image_candidate_id, source_id};
use colophon_ffi::v05::{saved_image_candidate_id, saved_source_id, saved_verify_source_manifest};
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
