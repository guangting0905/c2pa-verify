///|
/// Minimal library-usage example: verify one image against one DER trust anchor.
///
/// Run from the repository root:
///   moon run examples/minimal -- testdata/valid.png testdata/anchor.der
fn main {
  let args = @env.args()
  if args.length() != 3 {
    println("usage: moon run examples/minimal -- <image> <anchor.der>")
    @env.exit(2)
  }
  let image = @fs.read_file_to_bytes(args[1]) catch {
    IOError(message) => {
      println("error: cannot read image: \{message}")
      @env.exit(2)
    }
  }
  let anchor = @fs.read_file_to_bytes(args[2]) catch {
    IOError(message) => {
      println("error: cannot read anchor: \{message}")
      @env.exit(2)
    }
  }
  let options = @lib.VerifyOptions::new(trust_anchors=[anchor], now=1767312000L)
  let report = @lib.verify(image, options)
  println("verdict: \{report.verdict.name()}")
  match report.signer {
    Some(name) => println("signer: \{name}")
    None => println("signer: (none)")
  }
  println(report.to_json())
}
