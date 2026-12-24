// COSE_Sign1 parsing, claim signature verification and X.509 chain checks.

///|
#derive(Eq, Debug)
struct CoseSign1 {
  protected_bytes : Bytes
  unprotected : @cbor.Value
  payload : Bytes?
  signature : Bytes
}

///|
fn parse_cose_sign1(bytes : Bytes) -> CoseSign1 raise Failure {
  let value = decode_cbor(bytes, "COSE_Sign1")
  let body = match value {
    Tag(18UL, inner) => inner
    Tag(n, _) => raise Failure("COSE: unexpected CBOR tag \{n}")
    _ => value
  }
  match body {
    Array(items) => {
      if items.length() != 4 {
        raise Failure("COSE_Sign1: expected 4 array items")
      }
      let protected_bytes = match items[0] {
        Bytes(b) => b
        _ => raise Failure("COSE_Sign1: protected header is not a byte string")
      }
      let unprotected = items[1]
      let payload = match items[2] {
        Bytes(b) => Some(b)
        Null => None
        _ =>
          raise Failure("COSE_Sign1: payload is neither null nor a byte string")
      }
      let signature = match items[3] {
        Bytes(b) => b
        _ => raise Failure("COSE_Sign1: signature is not a byte string")
      }
      { protected_bytes, unprotected, payload, signature, }
    }
    _ => raise Failure("COSE_Sign1: body is not an array")
  }
}

///|
fn cose_alg(cose : CoseSign1) -> Int64 raise Failure {
  let headers = decode_cbor(cose.protected_bytes, "COSE protected header")
  match cbor_get_int(headers, Int(1L)) {
    Some(alg) => alg
    None => raise Failure("COSE: protected alg header missing")
  }
}

///|
fn cose_x5chain(cose : CoseSign1) -> Array[Bytes] raise Failure {
  let headers_value = decode_cbor(cose.protected_bytes, "COSE protected header")
  let value = match cbor_map_get(headers_value, Int(33L)) {
    Some(v) => Some(v)
    None => cbor_map_get(cose.unprotected, Int(33L))
  }
  match value {
    Some(Bytes(b)) => [b]
    Some(Array(items)) => {
      let out : Array[Bytes] = []
      for item in items {
        match item {
          Bytes(b) => out.push(b)
          _ => raise Failure("COSE x5chain: certificate is not a byte string")
        }
      }
      out
    }
    _ => raise Failure("COSE: x5chain header missing or malformed")
  }
}

///|
fn cose_sig_structure(protected_bytes : Bytes, payload : Bytes) -> Bytes {
  @cbor.encode(
    Array([
      Text("Signature1"),
      Bytes(protected_bytes),
      Bytes(b""),
      Bytes(payload),
    ]),
  )
}

///|
fn parse_cert(der : Bytes) -> @x509.Cert raise Failure {
  @x509.parse(der[:]) catch {
    @asn1.Malformed(m) => raise Failure("X.509: malformed certificate: \{m}")
    @asn1.Unsupported(m) =>
      raise Failure("X.509: unsupported certificate: \{m}")
  }
}

///|
fn verify_cose_signature(
  cose : CoseSign1,
  payload : Bytes,
  alg : Int64,
  leaf : @x509.Cert,
) -> Bool raise Failure {
  let msg = cose_sig_structure(cose.protected_bytes, payload)
  let key = leaf.spki.key() catch {
    @asn1.Malformed(m) => raise Failure("X.509: unusable public key: \{m}")
    @asn1.Unsupported(m) => raise Failure("X.509: unsupported public key: \{m}")
  }
  match (alg, key) {
    (-7L, Ec(pk)) if pk.curve() == @curve.P256 =>
      pk.verify(msg[:], cose.signature[:])
    (-35L, Ec(pk)) if pk.curve() == @curve.P384 =>
      pk.verify(msg[:], cose.signature[:])
    (-36L, Ec(pk)) if pk.curve() == @curve.P521 =>
      pk.verify(msg[:], cose.signature[:])
    (-7L | -35L | -36L, Ec(_)) =>
      raise Failure("COSE: algorithm and certificate curve do not match")
    (-7L | -35L | -36L, _) =>
      raise Failure("COSE: ECDSA algorithm requires an EC public key")
    _ => raise Failure("COSE: unsupported signature algorithm \{alg}")
  }
}

///|
fn certs_valid_at(certs : Array[@x509.Cert], now : Int64) -> Bool {
  if now == 0L {
    return true
  }
  for cert in certs {
    if !cert.valid_at(now) {
      return false
    }
  }
  true
}

///|
fn chain_links_valid(certs : Array[@x509.Cert]) -> Bool {
  let mut i = 0
  while i + 1 < certs.length() {
    let ok = certs[i].signed_by(certs[i + 1].spki) catch {
      @asn1.Malformed(_) | @asn1.Unsupported(_) => false
    }
    if !ok {
      return false
    }
    i += 1
  }
  true
}

///|
fn cert_chain_trusted(
  chain : Array[Bytes],
  anchors : Array[Bytes],
  now : Int64,
) -> Bool raise Failure {
  if chain.length() == 0 || anchors.length() == 0 {
    return false
  }
  let certs : Array[@x509.Cert] = []
  for der in chain {
    certs.push(parse_cert(der))
  }
  if !certs_valid_at(certs, now) {
    return false
  }
  if !chain_links_valid(certs) {
    return false
  }
  let last = certs[certs.length() - 1]
  for anchor_der in anchors {
    if last.raw == anchor_der[:] {
      return true
    }
    let anchor = parse_cert(anchor_der)
    let signed = last.signed_by(anchor.spki) catch {
      @asn1.Malformed(_) | @asn1.Unsupported(_) => false
    }
    if signed {
      return true
    }
  }
  false
}
