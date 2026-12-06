# AlTech EU CBAM 2026 Definitive Period Exporter & Verifier (`v1.3.1`)

Harici bagimlilik olmadan (yalniz Python 3.11+ standart kutuphanesi, 0.00 USD isletme maliyeti, 0 chr(36)) calisan AB CBAM Kesin Donem (2026+) beyanname ureticisi, ceyreklik %50 sertifika tutma motoru, geriye donuk Madde 21(1a)/23/24/26 mutabakat motoru, XSW sertlestirmeli kriptografik XML/JSON dogrulayicisi ve SARIF 2.1.0 CLI araci.

## v1.3.1 Paketleme, Mutabakat ve Guvenlik Sertlestirmesi

- **PEP 517 `src/` Paketleme Kapanisi:** `pyproject.toml` artik `package-dir = {"" = "src"}` ve 3 modullu acik `py-modules` (`altech_cbam_xml_exporter`, `altech_cbam_quarterly_rollup`, `altech_cbam_2026_settlement_engine`) ile bos-wheel riskini kapatir.
- **Geriye Donuk Madde 21(1a)/23/24/26 Mutabakat Motoru (`altech_cbam_2026_settlement_engine.py`):** AB CBAM 2026 kesin donem sertifika teslimi, fazlalik geri alim siniri ve ceza hesabi icin deterministik `Decimal` tabanli dogrulama.
- **Satir-Kuantizasyonlu Tam Toplam Uzlasisi:** Coklu sevkiyatlarda (ozellikle Madde 9 mense karbon fiyati bolmelerinde, orn. 83.00 EUR / 1.0700 kur / 10.00 USD) yuvarlama kaymasi giderildi; her satir `_q4`/`_q2` duzeyinde kesinlestirilir ve ust toplamlar satirlarin birebir toplami olarak kurulur.
- **Ceyreklik Rollup On-Kapi Sertlestirmesi (`altech_cbam_quarterly_rollup.py`):** Bos ceyreklerde (`Q1: []`) gecersiz EORI veya 2026 oncesi yilin kabul edilmesi ile `bool`/`NaN`/`Infinity` fiyat-kur girisleri ve `military_ucc_exempt="false"` zorlamasi kapatildi.
- **XML Eksik-Etiket ve Tekrarli-Kimlik Korumasi:** `parse_and_validate_xml` artik `MISSING_REQUIRED_XML_ELEMENT`, `DUPLICATE_CONSIGNMENT_ID_IN_XML`, `EMPTY_CONSIGNMENT_ID_IN_XML`, `NON_FINITE_DECIMAL_IN_XML`, `TOTAL_CONSIGNMENT_COUNT_MISMATCH` ve 7 emisyon/sertifika toplam alaninin tam mutabakatini denetler.
- **Atomik `O_NOFOLLOW` Dosya G/C ve CLI Alt Komutlari:** `verify-json` ve `quarterly-rollup` CLI alt komutlariyla tum dosya okuma/yazma islemleri `os.open(..., os.O_NOFOLLOW)` ve `S_ISREG` kontrolu altindadir.

## Test ve CLI

```bash
python3 -m unittest discover -s products_v2/altech/tests -v
python3 products_v2/altech/src/altech_cbam_xml_exporter.py self-test
python3 products_v2/altech/src/altech_cbam_xml_exporter.py export --input req.json --out-xml decl.xml --out-json decl.json
python3 products_v2/altech/src/altech_cbam_xml_exporter.py verify-xml --input decl.xml --sarif xml.sarif
python3 products_v2/altech/src/altech_cbam_xml_exporter.py verify-json --input decl.json --sarif json.sarif
python3 products_v2/altech/src/altech_cbam_xml_exporter.py quarterly-rollup --input quarters.json --out-json rollup.json
python3 products_v2/altech/src/altech_cbam_xml_exporter.py settle-2026 --input settlement_2026.json --out-json settlement_out.json
```
