// Public data model for c2pa-verify.

///|
#derive(Eq, Debug)
pub(all) enum Verdict {
  Valid
  Untrusted
  Invalid
}

///|
pub fn Verdict::name(self : Verdict) -> String {
  match self {
    Valid => "valid"
    Untrusted => "untrusted"
    Invalid => "invalid"
  }
}

///|
#derive(Eq, Debug)
pub(all) enum Severity {
  Info
  Warning
  Error
}

///|
pub fn Severity::name(self : Severity) -> String {
  match self {
    Info => "info"
    Warning => "warning"
    Error => "error"
  }
}

///|
#derive(Eq, Debug)
pub(all) struct Issue {
  code : String
  message : String
  severity : Severity
}

///|
pub fn Issue::new(
  code : String,
  message : String,
  severity : Severity,
) -> Issue {
  { code, message, severity, }
}

///|
#derive(Eq, Debug)
pub(all) struct VerifyOptions {
  /// DER-encoded trust anchor certificates. Empty means "do not judge trust".
  trust_anchors : Array[Bytes]
  /// Verify certificate validity at this Unix timestamp. 0 means skip the time check.
  now : Int64
}

///|
pub fn VerifyOptions::new(
  trust_anchors~ : Array[Bytes] = [],
  now~ : Int64 = 0L,
) -> VerifyOptions {
  { trust_anchors, now, }
}

///|
#derive(Eq, Debug)
pub(all) struct VerifyReport {
  verdict : Verdict
  container : String
  has_manifest : Bool
  signature_valid : Bool
  hard_binding_valid : Bool
  trusted : Bool
  signer : String?
  claim_generator : String?
  action_names : Array[String]
  assertion_labels : Array[String]
  issues : Array[Issue]
}

///|
pub fn VerifyReport::has_errors(self : VerifyReport) -> Bool {
  self.issues.any(fn(issue) { issue.severity == Error })
}

///|
pub fn VerifyReport::to_json(self : VerifyReport) -> String {
  let buf = StringBuilder()
  buf.write_string("{\"verdict\":")
  buf.write_string(json_string(self.verdict.name()))
  buf.write_string(",\"container\":")
  buf.write_string(json_string(self.container))
  buf.write_string(",\"has_manifest\":")
  buf.write_string(if self.has_manifest { "true" } else { "false" })
  buf.write_string(",\"signature_valid\":")
  buf.write_string(if self.signature_valid { "true" } else { "false" })
  buf.write_string(",\"hard_binding_valid\":")
  buf.write_string(if self.hard_binding_valid { "true" } else { "false" })
  buf.write_string(",\"trusted\":")
  buf.write_string(if self.trusted { "true" } else { "false" })
  buf.write_string(",\"signer\":")
  buf.write_string(json_string_option(self.signer))
  buf.write_string(",\"claim_generator\":")
  buf.write_string(json_string_option(self.claim_generator))
  buf.write_string(",\"actions\":")
  buf.write_string(json_string_array(self.action_names))
  buf.write_string(",\"assertions\":")
  buf.write_string(json_string_array(self.assertion_labels))
  buf.write_string(",\"issues\":[")
  for i, issue in self.issues {
    if i > 0 {
      buf.write_string(",")
    }
    buf.write_string("{\"code\":")
    buf.write_string(json_string(issue.code))
    buf.write_string(",\"severity\":")
    buf.write_string(json_string(issue.severity.name()))
    buf.write_string(",\"message\":")
    buf.write_string(json_string(issue.message))
    buf.write_string("}")
  }
  buf.write_string("]}")
  buf.to_string()
}

///|
fn json_string_option(value : String?) -> String {
  match value {
    Some(v) => json_string(v)
    None => "null"
  }
}

///|
fn json_string_array(values : Array[String]) -> String {
  let buf = StringBuilder()
  buf.write_string("[")
  for i, value in values {
    if i > 0 {
      buf.write_string(",")
    }
    buf.write_string(json_string(value))
  }
  buf.write_string("]")
  buf.to_string()
}

///|
fn json_string(value : String) -> String {
  let buf = StringBuilder()
  buf.write_string("\"")
  for c in value {
    match c {
      '"' => buf.write_string("\\\"")
      '\\' => buf.write_string("\\\\")
      '\n' => buf.write_string("\\n")
      '\r' => buf.write_string("\\r")
      '\t' => buf.write_string("\\t")
      _ => buf.write_char(c)
    }
  }
  buf.write_string("\"")
  buf.to_string()
}
