"""从 ClamAV CVD 提取哈希特征（.hdb MD5 / .hsb SHA256），生成 USBAV-Log 离线特征库。

CVD 结构：512 字节文本头 + gzip 压缩的 tar。
输出格式（小端）：
  magic  "USBAVHS1"
  u32    n_names
  u32    name_idx_count
  u32    name_blob_len
  bytes  name_blob（\n 分隔）
  idx    u32 * name_idx_count（每个名字在 blob 中的起始偏移）
  u32    n_md5
  md5 项 u64 size, 16B digest, u32 name_idx
  u32    n_sha
  sha 项 u64 size, 32B digest, u32 name_idx
"""

import gzip
import io
import os
import struct
import sys
import tarfile

# 路径不写死：默认取仓库下 .devdata/cvd 与 src-tauri/tools/signatures
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CVD_DIR = os.environ.get("USBAV_CVD_DIR", os.path.join(REPO, ".devdata", "cvd"))
OUT = os.environ.get(
    "USBAV_WATCHLIST_OUT",
    os.path.join(REPO, "src-tauri", "tools", "signatures", "watchlist.bin"),
)


def open_cvd(path):
    raw = open(path, "rb").read()
    if not raw.startswith(b"ClamAV-VDB:"):
        raise SystemExit(f"{path} 不是 CVD 文件")
    # 头部固定 512 字节，其后为 gzip 流
    gz = gzip.GzipFile(fileobj=io.BytesIO(raw[512:]))
    return tarfile.open(fileobj=gz, mode="r:")


def parse_line(line):
    parts = line.strip().split(":")
    if len(parts) < 3:
        return None
    h, size, name = parts[0], parts[1], parts[2]
    try:
        size = int(size)
    except ValueError:
        return None
    h = h.lower()
    if len(h) == 32:
        return ("md5", bytes.fromhex(h), size, name)
    if len(h) == 64:
        return ("sha", bytes.fromhex(h), size, name)
    return None


def main():
    names = []
    name_idx = {}
    md5 = []
    sha = []

    def name_id(n):
        i = name_idx.get(n)
        if i is None:
            i = len(names)
            name_idx[n] = i
            names.append(n)
        return i

    for cvd in ("main.cvd", "daily.cvd"):
        p = os.path.join(CVD_DIR, cvd)
        if not os.path.exists(p):
            print("skip missing", p)
            continue
        print("open", cvd, "...")
        with open_cvd(p) as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                base = os.path.basename(m.name)
                if not (base.endswith(".hdb") or base.endswith(".hsb")):
                    continue
                f = tf.extractfile(m)
                if f is None:
                    continue
                cnt = 0
                for raw in f:
                    try:
                        line = raw.decode("utf-8", "ignore")
                    except Exception:
                        continue
                    r = parse_line(line)
                    if not r:
                        continue
                    kind, digest, size, tname = r
                    nid = name_id(tname[:120])
                    if kind == "md5":
                        md5.append((size, digest, nid))
                    else:
                        sha.append((size, digest, nid))
                    cnt += 1
                print(f"  {base}: {cnt}")

    print("md5:", len(md5), "sha256:", len(sha), "names:", len(names))
    if not md5 and not sha:
        raise SystemExit("没有提取到哈希特征")

    blob = b"\n".join(n.encode("utf-8") for n in names)
    idx = []
    off = 0
    for n in names:
        idx.append(off)
        off += len(n.encode("utf-8")) + 1

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "wb") as f:
        f.write(b"USBAVHS1")
        f.write(struct.pack("<I", len(names)))
        f.write(struct.pack("<I", len(idx)))
        f.write(struct.pack("<I", len(blob)))
        f.write(blob)
        for i in idx:
            f.write(struct.pack("<I", i))
        f.write(struct.pack("<I", len(md5)))
        for size, digest, nid in md5:
            f.write(struct.pack("<Q", size))
            f.write(digest)
            f.write(struct.pack("<I", nid))
        f.write(struct.pack("<I", len(sha)))
        for size, digest, nid in sha:
            f.write(struct.pack("<Q", size))
            f.write(digest)
            f.write(struct.pack("<I", nid))

    print("written", OUT, round(os.path.getsize(OUT) / 1024 / 1024, 1), "MB")


if __name__ == "__main__":
    sys.exit(main())
