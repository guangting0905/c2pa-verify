// Byte-reading helpers with explicit bounds checks.

///|
priv suberror Failure {
  Failure(String)
}

///|
fn check_range(
  data : Bytes,
  off : Int32,
  len : Int32,
  what : String,
) -> Unit raise Failure {
  if off < 0 || len < 0 || off > data.length() || len > data.length() - off {
    raise Failure("\{what}: range out of bounds")
  }
}

///|
fn read_u16_be(data : Bytes, off : Int32, what : String) -> Int32 raise Failure {
  check_range(data, off, 2, what)
  data[off].to_int() * 256 + data[off + 1].to_int()
}

///|
fn read_u32_be(data : Bytes, off : Int32, what : String) -> Int32 raise Failure {
  check_range(data, off, 4, what)
  data[off].to_int() * 16777216 +
  data[off + 1].to_int() * 65536 +
  data[off + 2].to_int() * 256 +
  data[off + 3].to_int()
}

///|
fn read_u32_le(data : Bytes, off : Int32, what : String) -> Int32 raise Failure {
  check_range(data, off, 4, what)
  data[off].to_int() +
  data[off + 1].to_int() * 256 +
  data[off + 2].to_int() * 65536 +
  data[off + 3].to_int() * 16777216
}

///|
fn bytes_equal_at(
  data : Bytes,
  off : Int32,
  expected : Bytes,
  what : String,
) -> Bool {
  ignore(what)
  let n = expected.length()
  if off < 0 || off > data.length() || n > data.length() - off {
    return false
  }
  for i in 0..<n {
    if data[off + i] != expected[i] {
      return false
    }
  }
  true
}
