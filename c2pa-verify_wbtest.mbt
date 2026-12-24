// Whitebox tests for parsing, hashing and the end-to-end verifier.

///|
fn hex_nibble(c : Char) -> Int32 {
  let code = c.to_int()
  if code >= 97 {
    code - 87
  } else if code >= 65 {
    code - 55
  } else {
    code - 48
  }
}

///|
fn hex_to_bytes(hex : String) -> Bytes {
  let out : Array[Byte] = []
  let mut high = -1
  for c in hex {
    let code = c.to_int()
    if (code >= 48 && code <= 57) ||
      (code >= 65 && code <= 70) ||
      (code >= 97 && code <= 102) {
      let v = hex_nibble(c)
      if high < 0 {
        high = v
      } else {
        out.push((high * 16 + v).to_byte())
        high = -1
      }
    }
  }
  Bytes::from_array(out)
}

///|
fn anchor_options(now : Int64) -> VerifyOptions {
  VerifyOptions::new(trust_anchors=[hex_to_bytes(fixture_anchor_hex)], now~)
}

///|
fn has_issue(report : VerifyReport, code : String) -> Bool {
  report.issues.any(fn(issue) { issue.code == code })
}

///|
test "valid PNG verifies and is trusted" {
  let report = verify(
    hex_to_bytes(fixture_png_hex),
    anchor_options(1767312000L),
  )
  assert_eq(report.verdict, Valid)
  assert_eq(report.container, "png")
  assert_true(report.has_manifest)
  assert_true(report.signature_valid)
  assert_true(report.hard_binding_valid)
  assert_true(report.trusted)
  assert_eq(report.signer, Some("c2pa-verify Test Signer"))
  assert_eq(report.claim_generator, Some("c2pa-verify-test/0.1"))
  assert_eq(report.action_names, ["c2pa.created", "c2pa.edited"])
  assert_eq(report.assertion_labels, ["c2pa.actions", "c2pa.hash.data"])
  assert_eq(report.issues.length(), 0)
}

///|
test "valid JPEG verifies and is trusted" {
  let report = verify(
    hex_to_bytes(fixture_jpeg_hex),
    anchor_options(1767312000L),
  )
  assert_eq(report.verdict, Valid)
  assert_eq(report.container, "jpeg")
  assert_true(report.signature_valid)
  assert_true(report.hard_binding_valid)
  assert_true(report.trusted)
}

///|
test "valid WebP verifies and is trusted" {
  let report = verify(
    hex_to_bytes(fixture_webp_hex),
    anchor_options(1767312000L),
  )
  assert_eq(report.verdict, Valid)
  assert_eq(report.container, "webp")
  assert_true(report.signature_valid)
  assert_true(report.hard_binding_valid)
  assert_true(report.trusted)
}

///|
test "without trust anchors the verdict is untrusted but crypto checks pass" {
  let report = verify(
    hex_to_bytes(fixture_png_hex),
    VerifyOptions::new(now=1767312000L),
  )
  assert_eq(report.verdict, Untrusted)
  assert_true(report.signature_valid)
  assert_true(report.hard_binding_valid)
  assert_false(report.trusted)
  assert_true(has_issue(report, "trust.not_evaluated"))
}

///|
test "tampered image body fails the hard binding" {
  let report = verify(
    hex_to_bytes(tampered_png_hex),
    anchor_options(1767312000L),
  )
  assert_eq(report.verdict, Invalid)
  assert_true(report.signature_valid)
  assert_false(report.hard_binding_valid)
  assert_true(has_issue(report, "hard_binding.hash_mismatch"))
}

///|
test "bad COSE signature fails signature verification" {
  let report = verify(
    hex_to_bytes(bad_signature_png_hex),
    anchor_options(1767312000L),
  )
  assert_eq(report.verdict, Invalid)
  assert_false(report.signature_valid)
  assert_true(report.hard_binding_valid)
  assert_true(has_issue(report, "signature.invalid"))
}

///|
test "image without manifest is rejected" {
  let report = verify(
    hex_to_bytes(no_manifest_png_hex),
    anchor_options(1767312000L),
  )
  assert_eq(report.verdict, Invalid)
  assert_false(report.has_manifest)
  assert_true(has_issue(report, "manifest.unavailable"))
}

///|
test "truncated manifest is rejected without crashing" {
  let report = verify(
    hex_to_bytes(malformed_png_hex),
    anchor_options(1767312000L),
  )
  assert_eq(report.verdict, Invalid)
  assert_false(report.has_manifest)
  assert_true(has_issue(report, "manifest.unavailable"))
}

///|
test "expired certificate is not trusted" {
  let report = verify(
    hex_to_bytes(fixture_png_hex),
    anchor_options(1900000000L),
  )
  assert_eq(report.verdict, Untrusted)
  assert_true(report.signature_valid)
  assert_true(report.hard_binding_valid)
  assert_false(report.trusted)
  assert_true(has_issue(report, "trust.unverified"))
}

///|
test "report JSON contains key fields" {
  let report = verify(
    hex_to_bytes(fixture_png_hex),
    anchor_options(1767312000L),
  )
  let json = report.to_json()
  assert_true(json.contains("\"verdict\":\"valid\""))
  assert_true(json.contains("\"signer\":\"c2pa-verify Test Signer\""))
  assert_true(json.contains("\"c2pa.actions\""))
}

///|
test "hash_with_exclusions skips sorted and overlapping ranges" {
  let data = b"0123456789"
  let exclusions = [
    { start: 6, length: 2, },
    { start: 2, length: 3, },
    { start: 7, length: 5, },
  ]
  let got = hash_with_exclusions(data, exclusions, "sha256")
  let expected = @sha2.hash(b"015"[:], kind=@sha2.Sha256)
  assert_eq(got, expected)
}

///|
test "v2-style claim (created_assertions, c2pa.claim.v2) verifies" {
  let report = verify(
    hex_to_bytes(fixture_v2_png_hex),
    anchor_options(1767312000L),
  )
  assert_eq(report.verdict, Valid)
  assert_true(report.signature_valid)
  assert_true(report.hard_binding_valid)
  assert_true(report.trusted)
  assert_eq(report.claim_generator, Some("c2pa-verify-test"))
  assert_eq(report.action_names, ["c2pa.created", "c2pa.edited"])
  assert_eq(report.assertion_labels, ["c2pa.actions.v2", "c2pa.hash.data"])
}
