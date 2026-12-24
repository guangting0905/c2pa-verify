// Minimal JUMBF (ISO/IEC 19566-5) box tree reader.

///|
#derive(Eq, Debug)
struct JBox {
  typ : String
  label : String
  /// Bytes after the box header (for a content box, the content itself).
  raw : Bytes
  /// Bytes after the box header (kept as an alias for content boxes).
  payload : Bytes
  children : Array[JBox]
}

///|
fn parse_children(payload : Bytes) -> Array[JBox] raise Failure {
  let out : Array[JBox] = []
  let mut off = 0
  while off + 8 <= payload.length() {
    let (child, next) = parse_box(payload, off, payload.length())
    out.push(child)
    if next <= off {
      raise Failure("JUMBF box did not advance")
    }
    off = next
  }
  if off != payload.length() {
    raise Failure("trailing bytes in JUMBF payload at offset \{off}")
  }
  out
}

///|
fn parse_box(
  data : Bytes,
  off : Int32,
  limit : Int32,
) -> (JBox, Int32) raise Failure {
  check_range(data, off, 8, "JUMBF box header")
  let mut size = read_u32_be(data, off, "JUMBF box size")
  let mut header = 8
  if size == 1 {
    if off + 16 > limit {
      raise Failure("extended JUMBF box size out of bounds")
    }
    let hi = read_u32_be(data, off + 8, "JUMBF box extended size")
    let lo = read_u32_be(data, off + 12, "JUMBF box extended size")
    if hi != 0 {
      raise Failure("JUMBF box too large for this parser")
    }
    size = lo
    header = 16
  } else if size == 0 {
    size = limit - off
  }
  if size < header || off + size > limit || off + size < off {
    raise Failure("invalid JUMBF box size \{size} at offset \{off}")
  }
  let typ = @utf8.decode_lossy(data[off + 4:off + 8])
  let body = data[off + header:off + size].to_owned()
  if typ == "jumb" {
    let kids = parse_children(body)
    let mut label = ""
    if kids.length() > 0 && kids[0].typ == "jumd" {
      label = kids[0].label
    }
    ({ typ, label, raw: body, payload: b"", children: kids, }, off + size)
  } else if typ == "jumd" {
    let label = parse_jumd_label(body)
    ({ typ, label, raw: body, payload: body, children: [], }, off + size)
  } else {
    ({ typ, label: "", raw: body, payload: body, children: [], }, off + size)
  }
}

///|
fn parse_jumd_label(body : Bytes) -> String raise Failure {
  if body.length() < 17 {
    raise Failure("JUMBF description box too short")
  }
  let mut end = 17
  while end < body.length() && body[end] != b'\x00' {
    end += 1
  }
  @utf8.decode_lossy(body[17:end])
}

///|
fn parse_store(store : Bytes) -> JBox raise Failure {
  if store.length() < 8 {
    raise Failure("manifest store too short")
  }
  let (root, next) = parse_box(store, 0, store.length())
  if root.typ != "jumb" {
    raise Failure("manifest store is not a JUMBF superbox")
  }
  if next != store.length() {
    raise Failure("trailing bytes after manifest store")
  }
  root
}

///|
fn find_child_by_label(box : JBox, label : String) -> JBox? {
  for child in box.children {
    if child.label == label {
      return Some(child)
    }
  }
  None
}

///|
fn find_first_manifest(box : JBox) -> JBox? {
  for child in box.children {
    if child.typ == "jumb" && child.label != "" && child.label != "c2pa" {
      // The active manifest is the first manifest superbox in the store.
      if child.children.any(fn(c) { c.typ == "jumb" || c.typ == "jumd" }) {
        return Some(child)
      }
    }
  }
  None
}

///|
fn find_child_by_label_prefix(box : JBox, prefix : String) -> JBox? {
  for child in box.children {
    if child.typ == "jumb" && child.label.has_prefix(prefix) {
      return Some(child)
    }
  }
  None
}
