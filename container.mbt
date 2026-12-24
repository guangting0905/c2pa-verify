// Locate the C2PA manifest store (a JUMBF `jumb` box) inside JPEG, PNG or WebP.

///|
#derive(Eq, Debug)
struct LocatedStore {
  container : String
  store : Bytes
  /// Byte range of the manifest payload inside the original asset (for diagnostics).
  store_start : Int32
  store_end : Int32
}

///|
fn find_store(data : Bytes) -> LocatedStore raise Failure {
  if data.length() >= 8 &&
    bytes_equal_at(data, 0, b"\x89PNG\r\n\x1a\n", "png signature") {
    return find_store_png(data)
  }
  if data.length() >= 2 && data[0] == b'\xff' && data[1] == b'\xd8' {
    return find_store_jpeg(data)
  }
  if data.length() >= 12 &&
    bytes_equal_at(data, 0, b"RIFF", "riff") &&
    bytes_equal_at(data, 8, b"WEBP", "webp") {
    return find_store_webp(data)
  }
  raise Failure("unsupported container: expected JPEG, PNG or WebP")
}

///|
fn find_store_png(data : Bytes) -> LocatedStore raise Failure {
  let mut pos = 8
  while pos + 12 <= data.length() {
    let len = read_u32_be(data, pos, "png chunk length")
    let chunk_end = pos + 12 + len
    if len < 0 || chunk_end > data.length() || chunk_end < pos {
      raise Failure("PNG chunk exceeds file bounds")
    }
    let kind = data[pos + 4:pos + 8]
    if kind == b"caBX" {
      let store = data[pos + 8:pos + 8 + len].to_owned()
      return {
        container: "png",
        store,
        store_start: pos,
        store_end: chunk_end,
      }
    }
    pos = chunk_end
  }
  raise Failure("manifest.missing: no PNG caBX chunk found")
}

///|
fn find_store_jpeg(data : Bytes) -> LocatedStore raise Failure {
  let mut pos = 2
  let parts : Array[Bytes] = []
  let mut first_start = -1
  let mut last_end = -1
  let mut total = 0
  while pos + 2 <= data.length() {
    if data[pos] != b'\xff' {
      raise Failure("JPEG marker expected")
    }
    let mut m = data[pos + 1].to_int()
    // Skip fill bytes.
    let mut p = pos + 2
    while m == 0xFF && p < data.length() {
      m = data[p].to_int()
      p += 1
    }
    if m == 0xD9 || m == 0xDA {
      break
    }
    if m == 0xD8 || m == 0x01 || (m >= 0xD0 && m <= 0xD7) {
      pos = p
      continue
    }
    if p + 2 > data.length() {
      raise Failure("JPEG segment length missing")
    }
    let seg_len = read_u16_be(data, p, "jpeg segment length")
    if seg_len < 2 {
      raise Failure("invalid JPEG segment length")
    }
    let seg_payload_start = p + 2
    let seg_end = p + seg_len
    if seg_end > data.length() || seg_end < p {
      raise Failure("JPEG segment exceeds file bounds")
    }
    if m == 0xEB {
      // APP11: 8-byte JUMBF header (`JP`, 0x0211, 0x0000, instance) followed by JUMBF bytes.
      if seg_len < 2 + 8 {
        raise Failure("APP11 segment too short for JUMBF header")
      }
      if !bytes_equal_at(data, seg_payload_start, b"JP", "APP11 JP signature") {
        raise Failure("APP11 segment without JP signature")
      }
      let part = data[seg_payload_start + 8:seg_end].to_owned()
      if first_start < 0 {
        first_start = pos
      }
      last_end = seg_end
      total += part.length()
      parts.push(part)
    }
    pos = seg_end
  }
  if parts.length() == 0 {
    raise Failure("manifest.missing: no JPEG APP11 JUMBF segment found")
  }
  let mut acc = b""
  for part in parts {
    acc = acc + part
  }
  if total < 8 {
    raise Failure("JPEG APP11 JUMBF payload too short")
  }
  let box_size = read_u32_be(acc, 0, "jumbf box size")
  if box_size < 8 || box_size > acc.length() {
    raise Failure("JPEG APP11 JUMBF box size out of bounds")
  }
  let store = acc[0:box_size].to_owned()
  { container: "jpeg", store, store_start: first_start, store_end: last_end, }
}

///|
fn find_store_webp(data : Bytes) -> LocatedStore raise Failure {
  let mut pos = 12
  while pos + 8 <= data.length() {
    let kind = data[pos:pos + 4]
    let len = read_u32_le(data, pos + 4, "webp chunk length")
    if len < 0 {
      raise Failure("invalid WebP chunk length")
    }
    let padded = len + (len & 1)
    let chunk_end = pos + 8 + padded
    if chunk_end > data.length() || chunk_end < pos {
      raise Failure("WebP chunk exceeds file bounds")
    }
    if kind == b"C2PA" {
      let store = data[pos + 8:pos + 8 + len].to_owned()
      return {
        container: "webp",
        store,
        store_start: pos,
        store_end: chunk_end,
      }
    }
    pos = chunk_end
  }
  raise Failure("manifest.missing: no WebP C2PA chunk found")
}
