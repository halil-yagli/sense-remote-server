# Sense Remote bağlantı sunucusu

Sense Remote'un kimlik (ID) ve aktarma sunucusu. **RustDesk Server**'ın
([rustdesk/rustdesk-server](https://github.com/rustdesk/rustdesk-server), sürüm 1.1.16) çatalıdır;
lisansı **AGPL-3.0** ([LICENSE](LICENSE)). Özgün belge: [README.upstream.md](README.upstream.md).

## Bu çatalda ne değişti

Yalnız bir ek var: **panel izin listesi** (`src/sense/`). Özgün dosyalarda yalnız çağrı noktaları
var; her biri `// Sense Remote:` yorumuyla işaretli.

- **hbbs** panelden imzalı izin listesini (yalnız RustDesk kimlikleri) dakikada bir çeker, imzayı
  panelin açık anahtarıyla (Ed25519) doğrular, son geçerli listeyi diske yazar.
  `PunchHoleRequest`, `RequestRelay` ve `OnlineRequest`'i yalnız hedef kimlik listedeyse yanıtlar.
  `OnlineRequest` kaynak IP başına hız sınırlıdır.
- **hbbr** yalnız hbbs'in bildirdiği aktarma `uuid`'lerini eşleştirir (aynı makinede, Unix soketi).
- Liste alınamazsa ya da reddedilirse son geçerli liste kullanılır; liste 24 saatten eskiyse
  günlüğe uyarı yazılır. Boş liste ya da yarıdan fazla küçülen liste kurulmaz (uyarı).
- Delik açma ve aktarma istekleri de IP başına (IPv6'da /64) hız sınırlıdır.

## Ayarlar (ortam değişkenleri)

| Değişken | Anlamı |
| --- | --- |
| `SENSE_ALLOWLIST_MODE` | `kapali` (varsayılan; özgün davranış), `yalniz-uyar` (hiçbir şey engellenmez, engellenecek olan günlüğe yazılır), `uygula` |
| `SENSE_ALLOWLIST_URL` | Panelin izin listesi adresi (`https://…/api/relay/allowlist`) |
| `RELAY_ALLOWLIST_TOKEN_FILE` | Erişim belirtecinin durduğu dosya (önerilen; systemd `LoadCredential`) |
| `RELAY_ALLOWLIST_TOKEN` | Belirtecin kendisi (dosya yoksa) |
| `SENSE_PANEL_KEYS` | Panelin açık anahtar(lar)ı: `<k>=<ham anahtar, base64url>` |
| `SENSE_ALLOWLIST_ISS` | Beklenen yayımcı; verilmezse adresin alan adı |
| `SENSE_ALLOWLIST_FILE` | Son geçerli listenin dosyası (varsayılan `sense-allowlist.json`) |
| `SENSE_ALLOWLIST_INTERVAL_S` | Çekme aralığı, sn (varsayılan 60) |
| `SENSE_ONLINE_LIMIT_PER_MIN` | IP başına dakikada `OnlineRequest` (varsayılan 60) |
| `SENSE_REQUEST_LIMIT_PER_MIN` | IP başına dakikada **başarısız** delik açma + aktarma isteği (varsayılan 120). Aşan kaynak pencere sonuna kadar her hedef için "böyle bir kimlik yok" alır; cezayı yalnız düz TCP başarısızlıkları başlatır (WebSocket ayrı sayılır) |
| `SENSE_UUID_SOCKET` | hbbs → hbbr kanalı (varsayılan `sense-uuid.sock`; ikisinde aynı) |

Bu depoda sır yok: belirteç yalnız sunucuda, şifre yöneticisinden yazılır; test anahtarları her
test çalışmasında yeniden üretilir.

## Derleme ve test

```
cargo test --locked
cargo build --release --locked --bin hbbs --bin hbbr
```

GitHub Actions (`.github/workflows/sense-pr.yml`): `PR kontrolu` (birim + uçtan uca testler) ve
`Derleme linux-amd64` (ikililer + `SHA256SUMS`).
