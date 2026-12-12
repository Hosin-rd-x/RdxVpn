#!/usr/bin/env python3
"""Shrink the bundled Xray geo files to the lists the app's presets use.

3.8.27-beta.4: the full geoip.dat/geosite.dat (~6.5 MB in the APK) are cut
down to the codes RdxVpn's own presets name. A rule that names any other
code (another country's region preset, a custom geosite list...) makes the
app download the full files once (GeoAutoFetch / GeoAssetsRepository
.lacksCodes), exactly like before when no geo file was present.

Usage: trim-geo.py <file.aar|file.zip|dir> ...
Rewrites every assets/geoip.dat and assets/geosite.dat it finds in place.
Exits 1 if it finds none, so CI notices if the files move.
"""
import io
import os
import sys
import zipfile

KEEP = {
    "geoip.dat": ["ir", "private", "ru", "cn", "google", "telegram", "twitter",
                  "netflix", "facebook", "fastly", "cloudflare"],
    "geosite.dat": ["private", "cn", "gfw", "greatfire", "google", "category-ir",
                    "category-ru", "category-ads-all", "ir"],
}


def varint(b, i):
    r = s = 0
    while True:
        c = b[i]
        i += 1
        r |= (c & 0x7F) << s
        s += 7
        if c < 0x80:
            return r, i


def enc_varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def entries(b):
    """Top-level repeated field 1 (GeoIPList.entry / GeoSiteList.entry)."""
    i = 0
    while i < len(b):
        key, i = varint(b, i)
        if key & 7 != 2:
            raise ValueError("not a geo list")
        ln, i = varint(b, i)
        yield key, b[i:i + ln]
        i += ln


def code_of(entry):
    i = 0
    while i < len(entry):
        key, i = varint(entry, i)
        wt = key & 7
        if wt == 2:
            ln, i = varint(entry, i)
            if key >> 3 == 1:
                return entry[i:i + ln].decode("utf-8", "replace").lower()
            i += ln
        elif wt == 0:
            _, i = varint(entry, i)
        elif wt == 1:
            i += 8
        elif wt == 5:
            i += 4
        else:
            raise ValueError("bad wire type")
    return ""


def trim(name, data):
    keep = set(KEEP[name])
    out = bytearray()
    found = set()
    total = 0
    for key, e in entries(data):
        total += 1
        c = code_of(e)
        if c in keep:
            found.add(c)
            out += enc_varint(key) + enc_varint(len(e)) + e
    missing = sorted(keep - found)
    print(f"  {name}: {total} lists -> {len(found)} kept, {len(data):,} -> {len(out):,} bytes"
          + (f" (not in source: {', '.join(missing)})" if missing else ""))
    if not found:
        raise SystemExit(f"{name}: none of the preset codes found; refusing to write an empty list")
    return bytes(out)


def do_zip(path):
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
        hits = [i for i in infos if os.path.basename(i.filename) in KEEP and "assets/" in i.filename]
        if not hits:
            return 0
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as out:
            for info in infos:
                data = z.read(info.filename)
                if info in hits:
                    print(f"{path}!{info.filename}")
                    data = trim(os.path.basename(info.filename), data)
                out.writestr(info, data, compress_type=info.compress_type)
    with open(path, "wb") as f:
        f.write(buf.getvalue())
    return len(hits)


def do_dir(path):
    n = 0
    for root, _, files in os.walk(path):
        for fn in files:
            if fn in KEEP and os.path.basename(root) == "assets":
                p = os.path.join(root, fn)
                print(p)
                data = open(p, "rb").read()
                open(p, "wb").write(trim(fn, data))
                n += 1
    return n


def main():
    n = 0
    for p in sys.argv[1:]:
        if os.path.isdir(p):
            n += do_dir(p)
        elif os.path.isfile(p):
            n += do_zip(p)
    if n == 0:
        raise SystemExit("trim-geo: no assets/geoip.dat or assets/geosite.dat found in " + " ".join(sys.argv[1:]))
    print(f"trim-geo: trimmed {n} file(s)")


if __name__ == "__main__":
    main()
