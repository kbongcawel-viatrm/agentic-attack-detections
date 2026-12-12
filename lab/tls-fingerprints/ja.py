"""JA3 and JA4 of a TLS ClientHello, computed from the raw record bytes.

JA3: https://github.com/salesforce/ja3    JA4: https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md
The capture script checks every value this module produces against Wireshark, and JA3 against Suricata as well.
"""
import hashlib
import struct


def is_grease(v):
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def parse(record):
    """Parse one TLS record holding a complete ClientHello. Returns a dict of the fields JA3 and JA4 read."""
    if record[0] != 0x16:
        raise ValueError("not a TLS handshake record")
    hs = record[5:5 + struct.unpack(">H", record[3:5])[0]]
    if hs[0] != 1:
        raise ValueError("not a ClientHello")
    body = hs[4:4 + int.from_bytes(hs[1:4], "big")]
    out = {"version": struct.unpack(">H", body[:2])[0]}
    p = 34
    p += 1 + body[p]                                             # session id
    n = struct.unpack(">H", body[p:p + 2])[0]
    out["ciphers"] = [struct.unpack(">H", body[i:i + 2])[0] for i in range(p + 2, p + 2 + n, 2)]
    p += 2 + n
    p += 1 + body[p]                                             # compression methods
    out.update(extensions=[], groups=[], formats=[], sigalgs=[], alpn=[], versions=[], sni=None)
    if p >= len(body):
        return out
    end = p + 2 + struct.unpack(">H", body[p:p + 2])[0]
    p += 2
    while p < end:
        kind, size = struct.unpack(">HH", body[p:p + 4])
        data = body[p + 4:p + 4 + size]
        p += 4 + size
        out["extensions"].append(kind)
        if kind == 0 and size:
            out["sni"] = data[5:5 + struct.unpack(">H", data[3:5])[0]].decode("ascii", "replace")
        elif kind == 10:
            out["groups"] = [struct.unpack(">H", data[i:i + 2])[0] for i in range(2, len(data), 2)]
        elif kind == 11:
            out["formats"] = list(data[1:])
        elif kind == 13:
            out["sigalgs"] = [struct.unpack(">H", data[i:i + 2])[0] for i in range(2, len(data), 2)]
        elif kind == 16:
            q = 2
            while q < len(data):
                out["alpn"].append(data[q + 1:q + 1 + data[q]])
                q += 1 + data[q]
        elif kind == 43:
            out["versions"] = [struct.unpack(">H", data[i:i + 2])[0] for i in range(1, len(data), 2)]
    return out


def ja3(record):
    h = parse(record)
    keep = lambda xs: "-".join(str(x) for x in xs if not is_grease(x))  # noqa: E731
    text = ",".join([str(h["version"]), keep(h["ciphers"]), keep(h["extensions"]), keep(h["groups"]), "-".join(str(x) for x in h["formats"])])
    return hashlib.md5(text.encode()).hexdigest(), text


def ja4(record, transport="t"):
    h = parse(record)
    ciphers = [c for c in h["ciphers"] if not is_grease(c)]
    exts = [e for e in h["extensions"] if not is_grease(e)]
    versions = [v for v in h["versions"] if not is_grease(v)]
    version = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}.get(max(versions) if versions else h["version"], "00")
    alpn = "00"
    if h["alpn"] and h["alpn"][0]:
        first = h["alpn"][0]
        alpn = chr(first[0]) + chr(first[-1]) if chr(first[0]).isalnum() and chr(first[-1]).isalnum() and first[0] < 128 and first[-1] < 128 else first.hex()[0] + first.hex()[-1]
    a = f"{transport}{version}{'d' if 0 in h['extensions'] else 'i'}{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{alpn}"
    cipher_text = ",".join(f"{c:04x}" for c in sorted(ciphers))
    ext_text = ",".join(f"{e:04x}" for e in sorted(e for e in exts if e not in (0, 16)))
    sig_text = ",".join(f"{s:04x}" for s in h["sigalgs"] if not is_grease(s))
    c_text = ext_text + ("_" + sig_text if sig_text else "")
    digest = lambda t: hashlib.sha256(t.encode()).hexdigest()[:12] if t else "000000000000"  # noqa: E731
    return f"{a}_{digest(cipher_text)}_{digest(c_text)}", f"{a}_{cipher_text}_{c_text}"
