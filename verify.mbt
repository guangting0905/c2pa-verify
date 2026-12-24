// Top-level verification flow.

///|
priv struct Ctx {
  issues : Array[Issue]
  actions : Array[String]
  labels : Array[String]
  mut assertions_valid : Bool
  mut hard_binding_valid : Bool
  mut hard_binding_count : Int32
}

///|
fn Ctx::new() -> Ctx {
  {
    issues: [],
    actions: [],
    labels: [],
    assertions_valid: true,
    hard_binding_valid: false,
    hard_binding_count: 0,
  }
}

///|
fn Ctx::fail(self : Ctx, code : String, message : String) -> Unit {
  self.issues.push(Issue::new(code, message, Error))
}

///|
fn Ctx::warn(self : Ctx, code : String, message : String) -> Unit {
  self.issues.push(Issue::new(code, message, Warning))
}

///|
fn Ctx::info(self : Ctx, code : String, message : String) -> Unit {
  self.issues.push(Issue::new(code, message, Info))
}

///|
fn finish_report(
  container : String,
  has_manifest : Bool,
  signature_valid : Bool,
  hard_binding_valid : Bool,
  trusted : Bool,
  signer : String?,
  claim_generator : String?,
  ctx : Ctx,
  verdict : Verdict,
) -> VerifyReport {
  build_report(
    container,
    has_manifest,
    signature_valid,
    hard_binding_valid,
    trusted,
    signer,
    claim_generator,
    ctx.actions,
    ctx.labels,
    ctx.issues,
    verdict,
  )
}

///|
fn build_report(
  container : String,
  has_manifest : Bool,
  signature_valid : Bool,
  hard_binding_valid : Bool,
  trusted : Bool,
  signer : String?,
  claim_generator : String?,
  action_names : Array[String],
  assertion_labels : Array[String],
  issues : Array[Issue],
  verdict : Verdict,
) -> VerifyReport {
  {
    verdict,
    container,
    has_manifest,
    signature_valid,
    hard_binding_valid,
    trusted,
    signer,
    claim_generator,
    action_names,
    assertion_labels,
    issues,
  }
}

///|
fn content_child(box : JBox, typ : String) -> Bytes? {
  for child in box.children {
    if child.typ == typ {
      return Some(child.payload)
    }
  }
  None
}

///|
fn assertion_label_of(url : String) -> String {
  match url.rev_find("/") {
    Some(index) => url[index + 1:].to_owned()
    None => url
  }
}

///|
fn claim_generator_name(claim : @cbor.Value) -> String? {
  match cbor_get_text(claim, Text("claim_generator")) {
    Some(name) => Some(name)
    None =>
      match cbor_map_get(claim, Text("claim_generator_info")) {
        Some(Text(name)) => Some(name)
        Some(Array(items)) if items.length() > 0 =>
          cbor_get_text(items[0], Text("name"))
        Some(info) => cbor_get_text(info, Text("name"))
        None => None
      }
  }
}

///|
fn claim_assertions(claim : @cbor.Value) -> Array[@cbor.Value]? {
  match cbor_get_array(claim, Text("assertions")) {
    Some(entries) => Some(entries)
    None => {
      let out : Array[@cbor.Value] = []
      let mut found = false
      for key in ["created_assertions", "gathered_assertions"] {
        match cbor_get_array(claim, Text(key)) {
          Some(entries) => {
            found = true
            for entry in entries {
              out.push(entry)
            }
          }
          None => ()
        }
      }
      if found {
        Some(out)
      } else {
        None
      }
    }
  }
}

///|
fn decode_opt(bytes : Bytes, what : String, ctx : Ctx) -> @cbor.Value? {
  Some(decode_cbor(bytes, what)) catch {
    Failure(message) => {
      ctx.fail("payload.malformed", message)
      None
    }
  }
}

///|
fn parse_exclusions_opt(
  value : @cbor.Value,
  ctx : Ctx,
) -> Array[ExclusionRange] {
  let out : Array[ExclusionRange] = []
  match cbor_map_get(value, Text("exclusions")) {
    Some(Array(items)) =>
      for item in items {
        let start = cbor_get_int(item, Text("start"))
        let length = cbor_get_int(item, Text("length"))
        match (start, length) {
          (Some(s), Some(l)) =>
            if s < 0L || l < 0L || s > 2147483647L || l > 2147483647L {
              ctx.fail(
                "hard_binding.malformed", "hard binding exclusion out of range",
              )
            } else {
              out.push({ start: s.to_int(), length: l.to_int(), })
            }
          _ =>
            ctx.fail(
              "hard_binding.malformed", "hard binding exclusion is missing start/length",
            )
        }
      }
    Some(_) =>
      ctx.fail(
        "hard_binding.malformed", "hard binding exclusions is not an array",
      )
    None => ()
  }
  out
}

///|
fn handle_actions_assertion(ctx : Ctx, assertion : JBox) -> Unit {
  match content_child(assertion, "cbor") {
    None => {
      ctx.assertions_valid = false
      ctx.fail("actions.malformed", "c2pa.actions CBOR content missing")
    }
    Some(bytes) =>
      match decode_opt(bytes, "c2pa.actions", ctx) {
        None => ctx.assertions_valid = false
        Some(value) =>
          match cbor_get_array(value, Text("actions")) {
            None => ()
            Some(actions) =>
              for action in actions {
                match cbor_get_text(action, Text("action")) {
                  Some(name) => ctx.actions.push(name)
                  None => ()
                }
              }
          }
      }
  }
}

///|
fn handle_hash_data_assertion(
  ctx : Ctx,
  data : Bytes,
  assertion : JBox,
) -> Unit {
  ctx.hard_binding_count += 1
  guard content_child(assertion, "cbor") is Some(bytes) else {
    ctx.assertions_valid = false
    ctx.fail("hard_binding.malformed", "hash.data CBOR content missing")
    return
  }
  guard decode_opt(bytes, "c2pa.hash.data", ctx) is Some(value) else {
    ctx.assertions_valid = false
    return
  }
  let alg = match cbor_get_text(value, Text("alg")) {
    Some(a) => a
    None => {
      ctx.fail("hard_binding.malformed", "hash.data alg missing")
      ctx.assertions_valid = false
      return
    }
  }
  let want = match cbor_get_bytes(value, Text("hash")) {
    Some(h) => h
    None => {
      ctx.fail("hard_binding.malformed", "hash.data hash missing")
      ctx.assertions_valid = false
      return
    }
  }
  let exclusions = parse_exclusions_opt(value, ctx)
  let computed = hash_with_exclusions(data, exclusions, alg) catch {
    Failure(message) => {
      ctx.assertions_valid = false
      ctx.fail("hard_binding.unsupported", message)
      return
    }
  }
  if computed == want {
    ctx.hard_binding_valid = true
  } else {
    ctx.assertions_valid = false
    ctx.fail(
      "hard_binding.hash_mismatch", "content hash does not match the hard binding assertion",
    )
  }
}

///|
fn verify_assertions(
  ctx : Ctx,
  data : Bytes,
  claim : @cbor.Value,
  claim_alg : String,
  assertion_store : JBox,
) -> Unit {
  match claim_assertions(claim) {
    None => {
      ctx.assertions_valid = false
      ctx.fail("claim.malformed", "claim has no assertions array")
    }
    Some(entries) =>
      for entry in entries {
        let url = cbor_get_text(entry, Text("url"))
        let expected = cbor_get_bytes(entry, Text("hash"))
        match (url, expected) {
          (Some(u), Some(expected_hash)) => {
            let label = assertion_label_of(u)
            ctx.labels.push(label)
            match find_child_by_label(assertion_store, label) {
              None => {
                ctx.assertions_valid = false
                ctx.fail(
                  "assertion.missing",
                  "assertion \{label} is referenced by the claim but absent",
                )
              }
              Some(assertion) => {
                let actual_opt : Bytes? = Some(
                  hash_bytes(assertion.raw, claim_alg),
                ) catch {
                  Failure(message) => {
                    ctx.assertions_valid = false
                    ctx.fail("assertion.unsupported", message)
                    None
                  }
                }
                match actual_opt {
                  None => ()
                  Some(actual) =>
                    if actual != expected_hash {
                      ctx.assertions_valid = false
                      ctx.fail(
                        "assertion.hash_mismatch",
                        "assertion \{label} hash does not match the claim",
                      )
                    }
                }
                if label == "c2pa.actions" || label == "c2pa.actions.v2" {
                  handle_actions_assertion(ctx, assertion)
                }
                if label == "c2pa.hash.data" {
                  handle_hash_data_assertion(ctx, data, assertion)
                }
              }
            }
          }
          _ => {
            ctx.assertions_valid = false
            ctx.fail("claim.malformed", "malformed assertion entry in claim")
          }
        }
      }
  }
}

///|
fn has_error_issue(issues : Array[Issue]) -> Bool {
  for issue in issues {
    if issue.severity == Error {
      return true
    }
  }
  false
}

///|
pub fn verify(data : Bytes, options : VerifyOptions) -> VerifyReport {
  let ctx = Ctx::new()
  let mut container = "unknown"
  let mut has_manifest = false
  let mut signature_valid = false
  let mut trusted = false
  let mut signer : String? = None
  let mut claim_generator : String? = None

  let located_opt : LocatedStore? = Some(find_store(data)) catch {
    Failure(message) => {
      ctx.fail("manifest.unavailable", message)
      None
    }
  }
  guard located_opt is Some(located) else {
    return finish_report(
      container,
      false,
      false,
      false,
      false,
      None,
      None,
      ctx,
      Invalid,
    )
  }
  container = located.container
  has_manifest = true

  let root_opt : JBox? = Some(parse_store(located.store)) catch {
    Failure(message) => {
      ctx.fail("manifest.malformed", message)
      None
    }
  }
  guard root_opt is Some(root) else {
    return finish_report(
      container,
      true,
      false,
      false,
      false,
      None,
      None,
      ctx,
      Invalid,
    )
  }
  guard find_first_manifest(root) is Some(manifest) else {
    ctx.fail("manifest.malformed", "no manifest superbox found")
    return finish_report(
      container,
      true,
      false,
      false,
      false,
      None,
      None,
      ctx,
      Invalid,
    )
  }
  guard find_child_by_label(manifest, "c2pa.assertions")
    is Some(assertion_store) else {
    ctx.fail("manifest.malformed", "c2pa.assertions box missing")
    return finish_report(
      container,
      true,
      false,
      false,
      false,
      None,
      None,
      ctx,
      Invalid,
    )
  }
  guard find_child_by_label_prefix(manifest, "c2pa.claim") is Some(claim_box) else {
    ctx.fail("manifest.malformed", "c2pa.claim box missing")
    return finish_report(
      container,
      true,
      false,
      false,
      false,
      None,
      None,
      ctx,
      Invalid,
    )
  }
  guard find_child_by_label(manifest, "c2pa.signature") is Some(signature_box) else {
    ctx.fail("manifest.malformed", "c2pa.signature box missing")
    return finish_report(
      container,
      true,
      false,
      false,
      false,
      None,
      None,
      ctx,
      Invalid,
    )
  }
  guard content_child(claim_box, "cbor") is Some(claim_bytes) else {
    ctx.fail("manifest.malformed", "claim CBOR content box missing")
    return finish_report(
      container,
      true,
      false,
      false,
      false,
      None,
      None,
      ctx,
      Invalid,
    )
  }
  guard content_child(signature_box, "cbor") is Some(signature_bytes) else {
    ctx.fail("manifest.malformed", "signature CBOR content box missing")
    return finish_report(
      container,
      true,
      false,
      false,
      false,
      None,
      None,
      ctx,
      Invalid,
    )
  }
  guard decode_opt(claim_bytes, "claim", ctx) is Some(claim) else {
    return finish_report(
      container,
      true,
      false,
      false,
      false,
      None,
      None,
      ctx,
      Invalid,
    )
  }
  claim_generator = claim_generator_name(claim)
  let claim_hash_alg = match cbor_get_text(claim, Text("alg")) {
    Some(alg) => alg
    None => "sha256"
  }
  verify_assertions(ctx, data, claim, claim_hash_alg, assertion_store)
  if ctx.hard_binding_count == 0 {
    ctx.assertions_valid = false
    ctx.fail("hard_binding.missing", "no c2pa.hash.data assertion found")
  } else if ctx.hard_binding_count > 1 {
    ctx.assertions_valid = false
    ctx.fail(
      "hard_binding.multiple", "more than one c2pa.hash.data assertion found",
    )
  }

  // Verify the COSE_Sign1 claim signature and the X.509 chain.
  let cose_opt : CoseSign1? = Some(parse_cose_sign1(signature_bytes)) catch {
    Failure(message) => {
      ctx.fail("signature.malformed", message)
      None
    }
  }
  match cose_opt {
    None => ()
    Some(cose) => {
      match cose.payload {
        Some(embedded) =>
          if embedded != claim_bytes {
            ctx.fail(
              "signature.payload_mismatch", "embedded COSE payload differs from the claim box",
            )
          }
        None => ()
      }
      let alg_opt : Int64? = Some(cose_alg(cose)) catch {
        Failure(message) => {
          ctx.fail("signature.malformed", message)
          None
        }
      }
      let chain_opt : Array[Bytes]? = Some(cose_x5chain(cose)) catch {
        Failure(message) => {
          ctx.fail("signature.malformed", message)
          None
        }
      }
      match (alg_opt, chain_opt) {
        (Some(alg), Some(chain)) =>
          if chain.length() > 0 {
            let leaf_opt : @x509.Cert? = Some(parse_cert(chain[0])) catch {
              Failure(message) => {
                ctx.fail("signature.malformed", message)
                None
              }
            }
            match leaf_opt {
              None => ()
              Some(cert) => {
                signer = cert.subject.cn()
                let ok = verify_cose_signature(cose, claim_bytes, alg, cert) catch {
                  Failure(message) => {
                    ctx.fail("signature.unsupported", message)
                    false
                  }
                }
                if ok {
                  signature_valid = true
                } else {
                  ctx.fail(
                    "signature.invalid", "COSE claim signature did not verify",
                  )
                }
                if options.trust_anchors.length() == 0 {
                  ctx.info(
                    "trust.not_evaluated", "no trust anchors supplied; signer trust was not evaluated",
                  )
                } else {
                  let chain_ok = cert_chain_trusted(
                    chain,
                    options.trust_anchors,
                    options.now,
                  ) catch {
                    Failure(message) => {
                      ctx.warn("trust.error", message)
                      false
                    }
                  }
                  if signature_valid && chain_ok {
                    trusted = true
                  } else {
                    ctx.warn(
                      "trust.unverified", "certificate chain did not validate to a supplied trust anchor",
                    )
                  }
                }
              }
            }
          } else {
            ctx.fail("signature.malformed", "x5chain contains no certificate")
          }
        _ => ()
      }
    }
  }

  let all_crypto_ok = signature_valid &&
    ctx.hard_binding_valid &&
    ctx.assertions_valid &&
    !has_error_issue(ctx.issues)
  let verdict = if !all_crypto_ok {
    Invalid
  } else if trusted {
    Valid
  } else {
    Untrusted
  }
  finish_report(
    container,
    has_manifest,
    signature_valid,
    ctx.hard_binding_valid,
    trusted,
    signer,
    claim_generator,
    ctx,
    verdict,
  )
}
