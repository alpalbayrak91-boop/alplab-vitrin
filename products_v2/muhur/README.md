# Muhur (`v0.5.0`)

Deterministik RFC 8785 JCS kanonik JSON, SHA-256 zincirli mühür ve RFC 6962 ikili Merkle ağacı (tekil içerme ve eklemeli tutarlılık kanıtları) tabanlı dosya bütünlüğü mühürleme ve doğrulama modülü (`USD`-yalnız, sıfır harici çalışma zamanı bağımlılığı).

## Bütünlük ve Merkle Kanıt Modeli

`base_dir` dizinine göre normalize edilmiş POSIX yoluna (`path`) göre sözlükbilimsel sıralı dosya listesi `F = [f_0, ..., f_{n-1}]` ve kanonik kayıt `R = (schema_version, is_id, timestamp, algorithm, files, merkle_root_sha256[, metadata])` için:

- **Dosya özeti ve boyutu**: Her `f_i` için `h_i = SHA256(bytes(f_i))` ve `s_i = len(bytes(f_i))` (`bool` olmayan negatif-olmayan tamsayı) hesaplanır.
- **RFC 8785 JCS kanonik bayt serileştirmesi**: Nesne anahtarları UTF-16BE kod birimi sırasına göre sıralanır, `-0.0` değeri `0` olarak normalize edilir, sonlu olmayan (`NaN`, `Infinity`) kayan noktalı sayılar ve zaman dilimsiz (naive) ISO-8601 zaman damgaları reddedilir.
- **RFC 6962 alan-ayrımlı Merkle kökü (`merkle_root_sha256`)**: Yapraklar için `L_i = SHA256(0x00 || JCS(e_i))` ve iç düğümler için `N(sol, sag) = SHA256(0x01 || sol || sag)` kullanılarak ikili ağaç kökü hesaplanır ve doğrudan `manifest_sha256` özetine bağlanır (Merkle alanı silinirse mühür bozulur).
- **Manifest özeti ve zincirli mühür**: `H_manifest = SHA256(JCS_UTF8(R))` ve `H_seal = SHA256(H_prev || ":" || H_manifest)` (başlangıç için `H_prev = 0^64`).
- **RFC 6962 Bölüm 2.1.1 ve 2.1.2 logaritmik kanıtlar**: `prove` / `verify-proof` tek bir dosya için `O(log2 N)` içerme kanıtı üretip doğrular; `prove-consistency` / `verify-consistency` ise `m` dosyalı eski bir manifestin `n` dosyalı yeni manifestin değiştirilmemiş önek ağacı olduğunu yaprakları okumadan `O(log2 N)` adımda kanıtlar.

Doğrulama (`verify`, `verify-file`, `verify-proof`, `verify-consistency`, `verify-chain`) özetleri sabit zamanlı (`hmac.compare_digest`) karşılaştırır; `..`, mutlak yol ve sembolik bağ (`SYMLINK_REJECTED`) kaçışlarını (üst dizin sembolik bağları dahil) reddeder; `--strict-dir` kipinde dizindeki mühürsüz ek dosyaları (`UNTRACKED_FILE`) yakalar ve diskteki her dosyanın varlığını, bayt boyutunu (`SIZE_MISMATCH`) ve SHA-256 özetini (`HASH_MISMATCH`) denetler.

## CLI Komutları ve Çıkış Kodları

| Komut | Açıklama | Başarılı | Bütünlük Hatası | Girdi / Kullanım Hatası |
| :--- | :--- | :---: | :---: | :---: |
| `muhur seal <yol...>` | Dosya veya dizinleri SHA-256 + RFC 6962 Merkle manifesti ile mühürler | `0` | - | `2` |
| `muhur verify <manifest>` | Manifest zincirini, Merkle kökünü ve diskteki dosyaları doğrular | `0` | `1` | `2` |
| `muhur seal-file <dosya>` | Tek bir dosyayı kendi dizinine göre taşınabilir tekil manifest ile mühürler | `0` | - | `2` |
| `muhur verify-file <dosya>` | Tek bir dosyayı tekil manifeste karşı doğrudan doğrular | `0` | `1` | `2` |
| `muhur prove <manifest> <yol>` | Tek bir dosya için `O(log2 N)` RFC 6962 içerme kanıtı üretir | `0` | - | `2` |
| `muhur verify-proof <kanit>` | RFC 6962 içerme kanıtını, mühür zincirini ve disk dosyasını doğrular | `0` | `1` | `2` |
| `muhur prove-consistency <eski> <yeni>` | İki eklemeli manifest arasında `O(log2 N)` RFC 6962 tutarlılık kanıtı üretir | `0` | - | `2` |
| `muhur verify-consistency <kanit>` | RFC 6962 eklemeli tutarlılık kanıtını yapraksız doğrular | `0` | `1` | `2` |
| `muhur verify-chain <m1> <m2...>` | `prev_hash` bağlantılı manifest zincirini ve zaman sırasını doğrular | `0` | `1` | `2` |

Kurulum yapmadan doğrudan `products_v2/muhur/bin/muhur`, `python3 products_v2/muhur/src/muhur.py` veya `PYTHONPATH=products_v2/muhur/src python3 -m muhur` ile çalıştırılabilir.

## CLI Kullanım Örnekleri

### 1. Örnek Girdi Üzerinde Mühür Oluşturma ve Başarılı Doğrulama (`exit_code=0`)

```bash
# Örnek girdi üzerinde deterministik mühür oluşturma
python3 products_v2/muhur/src/muhur.py seal \
  products_v2/muhur/examples/integrity_demo/sample_settlement_usd.json \
  --is-id IS-MUHUR-INTEGRITY-DEMO-01 \
  --timestamp 2026-12-01T22:30:00Z \
  --meta paket_kodu=KIMI-91A75A77BF \
  --meta currency=USD \
  --output products_v2/muhur/examples/integrity_demo/sample_settlement_usd.muhur.json

# Aynı dosyayı başarıyla doğrulama (exit_code=0, "ok": true)
python3 products_v2/muhur/src/muhur.py verify \
  products_v2/muhur/examples/integrity_demo/sample_settlement_usd.muhur.json

# Tekil dosya kısayolu ile doğrudan doğrulama (exit_code=0)
python3 products_v2/muhur/src/muhur.py verify-file \
  products_v2/muhur/examples/integrity_demo/sample_settlement_usd.json \
  --manifest products_v2/muhur/examples/integrity_demo/sample_settlement_usd.muhur.json
```

### 2. Değiştirilmiş Dosyada Doğrulamanın Başarısız Olduğunu Gösteren Negatif Örnek (`exit_code=1`)

```bash
# Geçici kopya oluşturup dosya içeriğinde tek karakter değiştirme (2080.0 USD -> 9080.0 USD)
mkdir -p /tmp/muhur_negatif_test
cp products_v2/muhur/examples/integrity_demo/sample_settlement_usd.json /tmp/muhur_negatif_test/
cp products_v2/muhur/examples/integrity_demo/sample_settlement_usd.muhur.json /tmp/muhur_negatif_test/
sed -i 's/2080.0/9080.0/' /tmp/muhur_negatif_test/sample_settlement_usd.json

# Doğrulama HASH_MISMATCH:sample_settlement_usd.json ile başarısız olur ve çıkış kodu 1 döner
python3 products_v2/muhur/src/muhur.py verify /tmp/muhur_negatif_test/sample_settlement_usd.muhur.json
rm -rf /tmp/muhur_negatif_test
```

### 3. RFC 6962 İçerme (`prove`), Tutarlılık (`prove-consistency`) ve Zincir (`verify-chain`) Doğrulaması

```bash
# Tek dosya için O(log2 N) Merkle içerme kanıtı üretme ve doğrulama
python3 products_v2/muhur/src/muhur.py prove \
  artifacts/muhur/ornek_girdi.muhur.json \
  ornek_girdi.json \
  --output artifacts/muhur/ornek_girdi.proof.json

python3 products_v2/muhur/src/muhur.py verify-proof \
  artifacts/muhur/ornek_girdi.proof.json \
  --file artifacts/muhur/ornek_girdi.json

# İki eklemeli manifest arasında RFC 6962 Bölüm 2.1.2 tutarlılık kanıtı üretme ve doğrulama
python3 products_v2/muhur/src/muhur.py prove-consistency \
  artifacts/muhur/zincir_m1.muhur.json \
  artifacts/muhur/zincir_m2.muhur.json \
  --output artifacts/muhur/zincir_m1_m2.consistency.json

python3 products_v2/muhur/src/muhur.py verify-consistency \
  artifacts/muhur/zincir_m1_m2.consistency.json

# prev_hash ile bağlanmış manifest zincirini doğrulama
python3 products_v2/muhur/src/muhur.py verify-chain \
  --require-genesis \
  artifacts/muhur/zincir_m1.muhur.json \
  artifacts/muhur/zincir_m2.muhur.json
```

## Testleri ve Kanıt Üreticisini Çalıştırma

```bash
pytest -q products_v2/muhur/tests
python3 -m unittest discover -s products_v2/muhur/tests -p "test_*.py"
python3 products_v2/muhur/scripts/generate_muhur_kanit.py
```
