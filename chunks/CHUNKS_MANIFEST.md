# CHUNKS_MANIFEST · givegpt.rar · base64 分块（4 块）

**目标文件**：`givegpt.rar`，22670 字节，SHA-256 `7c0d5dfda8cfabd1832f2cb0f0d0e9cd4eacaee4a33f7740f2f80dc03d7c8c3e`。
**拼法**：按 part01 → part04 顺序，把每个 `chunks/partNN.txt` 的全部文本原样（无换行、无空白）依次拼接，
得到 30228 个字符的 base64 串；`base64.b64decode(...)` 后应为 22670 字节且 sha256 一致。
每块长度是 4 的倍数，可单独解码。

| 块 | 字符数 | 文本 sha256 | 解码字节数 | 解码后 sha256 |
|---|---|---|---|---|
| `part01.txt` | 8000 | `2d57ee93e904075b90293fad95030771306e30fe89f5868bafc4f4af33eed1f2` | 6000 | `173509ad93c25e2a91333da51574d5fb7d9a8f1a2161b8eb0845342f5f852969` |
| `part02.txt` | 8000 | `a9dfd9255c1a3342ec5692781354d9338ec69e7719f78e7e5153a0108ac76e0d` | 6000 | `99415e053ab5da9de6241baf228acbd4663c961f8afd40fb44ef409d6e05d52e` |
| `part03.txt` | 8000 | `60787ad7470e6a9f12012d73a1f33abd8fd3f205f4b7e428d14b6e8450faded0` | 6000 | `95a3b471a1dbee9dbdfa67b692f5128a395cbeb19d8b69f10438ed5bf38bdb58` |
| `part04.txt` | 6228 | `7ecbaf738f67ec5ba50efde2a024187840cb9d01cd61cf2a31b11b3792e1b8c1` | 4670 | `dbe4ec1d294b67e8799ca891fcfa673ea0a05d927a18276eb146b37f20c4fc97` |

## 机器可读清单（JSON；顺序即拼接顺序）

```json
[{"part": "part01.txt", "chars": 8000, "text_sha256": "2d57ee93e904075b90293fad95030771306e30fe89f5868bafc4f4af33eed1f2", "decoded_bytes": 6000, "decoded_sha256": "173509ad93c25e2a91333da51574d5fb7d9a8f1a2161b8eb0845342f5f852969"}, {"part": "part02.txt", "chars": 8000, "text_sha256": "a9dfd9255c1a3342ec5692781354d9338ec69e7719f78e7e5153a0108ac76e0d", "decoded_bytes": 6000, "decoded_sha256": "99415e053ab5da9de6241baf228acbd4663c961f8afd40fb44ef409d6e05d52e"}, {"part": "part03.txt", "chars": 8000, "text_sha256": "60787ad7470e6a9f12012d73a1f33abd8fd3f205f4b7e428d14b6e8450faded0", "decoded_bytes": 6000, "decoded_sha256": "95a3b471a1dbee9dbdfa67b692f5128a395cbeb19d8b69f10438ed5bf38bdb58"}, {"part": "part04.txt", "chars": 6228, "text_sha256": "7ecbaf738f67ec5ba50efde2a024187840cb9d01cd61cf2a31b11b3792e1b8c1", "decoded_bytes": 4670, "decoded_sha256": "dbe4ec1d294b67e8799ca891fcfa673ea0a05d927a18276eb146b37f20c4fc97"}]
```

