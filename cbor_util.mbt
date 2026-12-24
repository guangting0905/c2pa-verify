// Helpers over the CBOR value type from mooncred/cbor.

///|
fn decode_cbor(bytes : Bytes, what : String) -> @cbor.Value raise Failure {
  @cbor.decode(bytes[:]) catch {
    @cbor.Malformed(m) => raise Failure("\{what}: malformed CBOR: \{m}")
    @cbor.Unsupported(m) => raise Failure("\{what}: unsupported CBOR: \{m}")
  }
}

///|
fn cbor_map_get(value : @cbor.Value, key : @cbor.Value) -> @cbor.Value? {
  match value {
    Map(pairs) => {
      for pair in pairs {
        if pair.0 == key {
          return Some(pair.1)
        }
      }
      None
    }
    _ => None
  }
}

///|
fn cbor_get_text(value : @cbor.Value, key : @cbor.Value) -> String? {
  match cbor_map_get(value, key) {
    Some(Text(s)) => Some(s)
    _ => None
  }
}

///|
fn cbor_get_int(value : @cbor.Value, key : @cbor.Value) -> Int64? {
  match cbor_map_get(value, key) {
    Some(Int(i)) => Some(i)
    _ => None
  }
}

///|
fn cbor_get_bytes(value : @cbor.Value, key : @cbor.Value) -> Bytes? {
  match cbor_map_get(value, key) {
    Some(Bytes(b)) => Some(b)
    _ => None
  }
}

///|
fn cbor_get_array(
  value : @cbor.Value,
  key : @cbor.Value,
) -> Array[@cbor.Value]? {
  match cbor_map_get(value, key) {
    Some(Array(items)) => Some(items)
    _ => None
  }
}
