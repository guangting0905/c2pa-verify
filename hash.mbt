// SHA-2 helpers and hard-binding hashing with exclusion ranges.

///|
#derive(Eq, Debug)
struct ExclusionRange {
  start : Int32
  length : Int32
}

///|
fn hash_kind(alg : String) -> @sha2.Kind raise Failure {
  match alg {
    "sha256" => @sha2.Sha256
    "sha384" => @sha2.Sha384
    "sha512" => @sha2.Sha512
    _ => raise Failure("unsupported hash algorithm: \{alg}")
  }
}

///|
fn hash_bytes(data : Bytes, alg : String) -> Bytes raise Failure {
  @sha2.hash(data[:], kind=hash_kind(alg))
}

///|
fn hash_with_exclusions(
  data : Bytes,
  exclusions : Array[ExclusionRange],
  alg : String,
) -> Bytes raise Failure {
  // Keep valid, clipped ranges and sort by start offset.
  let ranges : Array[ExclusionRange] = []
  for ex in exclusions {
    if ex.start < 0 || ex.length <= 0 || ex.start >= data.length() {
      continue
    }
    let mut len = ex.length
    if ex.start + len > data.length() || ex.start + len < ex.start {
      len = data.length() - ex.start
    }
    ranges.push({ start: ex.start, length: len, })
  }
  let n = ranges.length()
  let mut i = 1
  while i < n {
    let key = ranges[i]
    let mut j = i - 1
    while j >= 0 && ranges[j].start > key.start {
      ranges[j + 1] = ranges[j]
      j -= 1
    }
    ranges[j + 1] = key
    i += 1
  }
  let hasher = @sha2.Hasher::new(kind=hash_kind(alg))
  let mut cursor = 0
  for range in ranges {
    let start = if range.start > cursor { range.start } else { cursor }
    if start > cursor {
      hasher.write(data[cursor:start][:])
      cursor = start
    }
    let end = range.start + range.length
    if end > cursor {
      cursor = end
    }
  }
  if cursor < data.length() {
    hasher.write(data[cursor:data.length()][:])
  }
  hasher.finish()
}
