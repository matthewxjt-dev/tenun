//! Conflict markers written before the rename from Weft to Tenun still count as
//! unresolved conflicts, so such a file is never committed with markers in it.

#[test]
fn legacy_weft_conflict_marker_is_still_a_conflict() {
    let old = "# <<<<<<< weft: conflicting versions of `charge` (2)\ndef charge(x):\n    return x\n# >>>>>>> weft\n";
    assert!(tenun_lang::has_conflict(old));
    assert!(tenun_lang::has_conflict(&old.replace("weft", "tenun")));
    assert!(!tenun_lang::has_conflict("def weft():\n    return 1\n"));
    assert_eq!(tenun_lang::CONFLICT_MARKER, "<<<<<<< tenun");
}
