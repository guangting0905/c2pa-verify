///|
fn print_usage() -> Unit {
  println(
    "usage: c2pa-verify <report|verify> <file> [--json] [--trust <pem>] [--now <unix-seconds>]",
  )
}

///|
fn parse_i64(text : String) -> Int64? {
  if text.length() == 0 {
    return None
  }
  let mut value = 0L
  for c in text {
    let code = c.to_int()
    if code < 48 || code > 57 {
      return None
    }
    value = value * 10L + (code - 48).to_int64()
  }
  Some(value)
}

///|
fn print_human(report : @lib.VerifyReport) -> Unit {
  println("verdict: \{report.verdict.name()}")
  println("container: \{report.container}")
  println("has_manifest: \{report.has_manifest}")
  println("signature_valid: \{report.signature_valid}")
  println("hard_binding_valid: \{report.hard_binding_valid}")
  println("trusted: \{report.trusted}")
  match report.signer {
    Some(name) => println("signer: \{name}")
    None => println("signer: (none)")
  }
  match report.claim_generator {
    Some(name) => println("claim_generator: \{name}")
    None => println("claim_generator: (none)")
  }
  if report.action_names.length() > 0 {
    let joined = report.action_names.join(", ")
    println("actions: \{joined}")
  }
  for issue in report.issues {
    println("[issue] \{issue.severity.name()} \{issue.code}: \{issue.message}")
  }
}

///|
fn main {
  let args = @env.args()
  let mut json = false
  let mut trust_path = ""
  let mut now = 0L
  let positional : Array[String] = []
  let mut i = 1
  while i < args.length() {
    let arg = args[i]
    if arg == "--json" {
      json = true
    } else if arg == "--trust" && i + 1 < args.length() {
      i += 1
      trust_path = args[i]
    } else if arg == "--now" && i + 1 < args.length() {
      i += 1
      match parse_i64(args[i]) {
        Some(v) => now = v
        None => {
          println("error: --now expects a non-negative integer")
          @env.exit(3)
        }
      }
    } else {
      positional.push(arg)
    }
    i += 1
  }
  if positional.length() != 2 {
    print_usage()
    @env.exit(3)
  }
  let command = positional[0]
  let path = positional[1]
  if command != "report" && command != "verify" {
    print_usage()
    @env.exit(3)
  }

  let data = @fs.read_file_to_bytes(path) catch {
    IOError(message) => {
      println("error: cannot read input: \{message}")
      @env.exit(3)
    }
  }
  let anchors : Array[Bytes] = if trust_path == "" {
    []
  } else {
    let pem = @fs.read_file_to_string(trust_path) catch {
      IOError(message) => {
        println("error: cannot read trust anchors: \{message}")
        @env.exit(3)
      }
    }
    @x509.pems(pem) catch {
      _ => {
        println("error: trust anchor file is not valid PEM")
        @env.exit(3)
      }
    }
  }
  let report = @lib.verify(
    data,
    @lib.VerifyOptions::new(trust_anchors=anchors, now~),
  )
  if json {
    println(report.to_json())
  } else {
    print_human(report)
  }
  let code = match (command, report.verdict) {
    ("verify", @lib.Valid) => 0
    ("verify", _) => 2
    (_, @lib.Valid) => 0
    (_, @lib.Untrusted) => 1
    _ => 2
  }
  @env.exit(code)
}
