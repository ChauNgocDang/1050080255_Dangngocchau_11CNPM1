# Báo cáo Mở rộng Pha 7 — Đánh giá Tổng quát hóa Ngoài mẫu trên 10 Tập dữ liệu (`DS01`–`DS10`)

> **Ràng buộc Zero-Tuning & Tính nguyên vẹn:** Toàn bộ thực nghiệm Pha 7 chạy bằng đúng cấu hình khóa từ Pha 2 ([`configs/scoring_config.json`](configs/scoring_config.json), SHA-256: `57b818a9d88418796057571abbd418bb5e69b8cdefca0768fbdf227dc8a383f7`) và cùng động cơ [`src/scoring.py`](src/scoring.py) / [`src/cve_enrichment.py`](src/cve_enrichment.py) / [`src/patch_age.py`](src/patch_age.py). Không chỉnh sửa bất kỳ tham số hay kết quả gốc nào trong `results/raw/` và `results/metrics/phase5_evaluation_summary.json`.

---

## 1. Tổng hợp Quy mô & Nguồn dữ liệu Thu thập (`DS01`–`DS10`)

Tất cả container image `DS01`–`DS06` được quét trực tiếp qua chế độ **`registry:`** bằng `anchore/syft:v1.57.2` (không cần `docker pull` về đĩa), ghi nhận digest và SHA-256 tại [`data/cross_dataset/manifest_cross.json`](data/cross_dataset/manifest_cross.json). Tổng hợp toàn bộ **57 mẫu** thuộc Tập gốc (`20`) + `DS01`–`DS07` (`37` mẫu) đạt **`13,830` gói SBOM sau loại trùng**, chạy gộp đầu-cuối trong **`25.57` giây** (`RSS = 266.22 MB`, `max_explainability_err < 1e-6` trên `100%` mẫu).

| Tập dữ liệu | Số mẫu | Tổng gói dedup | Phủ CPE (%) | CVE khớp (NVD) | `B0` TB | `H-VRS` TB | Tỷ trọng phạt (Exp / Patch / Den) |
|---|---:|---:|---:|---:|---:|---:|---|
| **`Orig_20_cohort`** (Tập gốc) | `20` | `3,614` | `95.94%` | `397` | `46.66` | **`87.18`** | `31.7% / 55.8% / 12.5%` |
| **`DS01_micro_hardened`** (Distroless, Chainguard, Alpine, BusyBox) | `5` | `65` | `100.00%` | `14` | `85.75` | **`87.20`** | `25.0% / 20.5% / 54.5%` |
| **`DS02_ai_ml_heavy`** (PyTorch, TensorFlow, Jupyter, Airflow, MLflow) | `5` | `2,345` | `100.00%` | `1,198` | `1.29` | **`34.59`** | `51.5% / 43.5% / 5.0%` |
| **`DS03_enterprise_devops`** (Jenkins, SonarQube, Keycloak, Vault, ArgoCD) | `5` | `2,313` | `97.36%` | `485` | `9.28` | **`58.94`** | `48.4% / 47.4% / 4.2%` |
| **`DS04_web_apps_cms`** (WordPress, Drupal, Nextcloud, Ghost, Tomcat) | `5` | `2,542` | `99.76%` | `96` | `40.38` | **`92.19`** | `19.5% / 74.3% / 6.3%` |
| **`DS05_legacy_outdated`** (Ubuntu 20.04, Debian 10, Node 16, Py 3.8, MySQL 5.7, PG 12) | `6` | `1,551` | `100.00%` | `1,152` | `33.73` | **`55.64`** | `50.1% / 45.5% / 4.4%` |
| **`DS06_base_os_distros`** (Ubuntu 24.04, Debian 12, Rocky 9, Alma 9, Fedora 40, openSUSE 15.6) | `6` | `786` | `100.00%` | `81` | `50.97` | **`77.52`** | `54.2% / 40.5% / 5.4%` |
| **`DS07_source_repo_sbom`** (Lockfiles: Prometheus, Spring Petclinic, Superset, Axios, npm/cli) | `5` | `614` | `98.66%` | `17` | `85.07` | **`96.71`** | `23.4% / 60.9% / 15.7%` |

---

## 2. Kết quả Tổng quát hóa Chống Phạt sai (`DR_a`, `DR_b`) & Độ ổn định (`E2`)

Trích từ [`results/cross_dataset/cross_dataset_summary.json`](results/cross_dataset/cross_dataset_summary.json) và [`data/derived/cross_dataset_comparison.csv`](data/derived/cross_dataset_comparison.csv) (`5` seeds `[42, 101, 202, 303, 404]`):

| Tập dữ liệu | `B0` `DR_a` | `H-VRS` `DR_a` | `B0` `DR_b` | `H-VRS` `DR_b` | Spearman `E2a` | Spearman `E2b` | Spearman `E2c` | Thời gian (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **`Orig_20_cohort`** | `1.04×` | **`8.27×`** | `1.16×` | **`14.26×`** | `0.9982` | `0.9838` | `0.9992` | `6.00s` |
| **`DS01_micro_hardened`** | `1.03×` | **`4.42×`** | `1.15×` | **`7.19×`** | `0.9787` | `0.9180` | `0.9920` | `0.57s` |
| **`DS02_ai_ml_heavy`** | `1.06×` | **`7.86×`** | `1.16×` | **`12.07×`** | `1.0000` | `0.9960` | `1.0000` | `4.13s` |
| **`DS03_enterprise_devops`** | `1.02×` | **`12.13×`** | `1.15×` | **`25.57×`** | `1.0000` | `0.9933` | `1.0000` | `2.65s` |
| **`DS04_web_apps_cms`** | `1.02×` | **`12.24×`** | `1.16×` | **`30.24×`** | `1.0000` | `0.9567` | `1.0000` | `9.33s` |
| **`DS05_legacy_outdated`** | `1.03×` | **`7.44×`** | `1.16×` | **`11.99×`** | `1.0000` | `1.0000` | `1.0000` | `2.69s` |
| **`DS06_base_os_distros`** | `1.03×` | **`7.62×`** | `1.15×` | **`13.56×`** | `1.0000` | `0.9307` | `0.9878` | `0.83s` |
| **`DS07_source_repo_sbom`** | `1.03×` | **`6.29×`** | `1.15×` | **`9.72×`** | `1.0000` | `1.0000` | `1.0000` | `0.37s` |

- **Tính tổng quát hóa rõ rệt (Biểu đồ `P7_C01`):** Trên toàn bộ 7 tập ngoài mẫu (`DS01`–`DS07`), dù không tinh chỉnh lại tham số, H-VRS duy trì tỷ lệ phân tách **`DR_a = 4.42× – 12.24×`** và **`DR_b = 7.19× – 30.24×`** (so với `B0_CVSS_Sum` gần như đi ngang ở `1.02× – 1.16×`), đồng thời **100% bộ chỉ số ổn định vượt xa ngưỡng khóa `0.85`** (`Spearman E2a ≥ 0.9787`, `E2b ≥ 0.9180`, `E2c ≥ 0.9878`).
- **Giải thích điểm trung thực ở `DS03`/`DS05` (Bão hòa đáy của `B0`):** Trên `DS03` và `DS05`, kiểm định Wilcoxon `p_holm` cho hiệu điểm tụt `H-VRS vs B0` tại `E3a/E3b` cho giá trị `0.486` (`DS03`) và `0.763` (`DS05`) **không phải vì H-VRS phạt mạnh hơn B0**, mà vì `B0_CVSS_Sum` trên các image nặng (`sonarqube = 0.0`, `node:16 = 0.0`, `python:3.8 = 0.0`, `mysql:5.7 = 0.0`) đã **chạm sàn `0.00`** từ trước khi tiêm nên `score_drop = 0.0` ở cả kịch bản nhiễu lẫn kịch bản rủi ro thật (`E3c`), mất hoàn toàn độ phân giải. Trái lại, H-VRS giữ được khoảng phân biệt rõ ràng (`1.28` vs `15.57` ở `DS03`; `2.43` vs `18.07` ở `DS05`).

---

## 3. Phân tích Thiên lệch kích thước, Phiên bản Legacy (`DS05`) & Đối chứng Ngoài mẫu (`DS08`–`DS10`)

1. **Giảm Thiên lệch Kích thước (`P7_C02` — trên 52 Container Images):**
   - Tương quan tuyến tính với $\log_{10}(N_{\text{pkg}})$ giảm từ `|r| = 0.5676` (`Spearman ρ = -0.6230`, $p = 1.14\times 10^{-5}$) ở `B0_CVSS_Sum` xuống **`|r| = 0.3477`** (`ρ = -0.4194`, $p = 0.0116$) ở `H_VRS_Full`. Trên cả `57` mẫu, `|r|` của H-VRS là `0.3650` so với `0.5764` của `B0`.
   - Tại vùng micro-image (`DS01`), một lần nữa quan sát thấy cấu trúc nhạy ở `ds01_busybox` (`1` gói, `3` CVE $\rightarrow$ điểm `76.66`, trong đó `Density` chiếm tới `54.46%` tổng phạt chung của `DS01`), xác nhận khuyến nghị bổ sung làm mượt Laplace cho image siêu nhỏ.

2. **Độ nhạy giữa Phiên bản Hiện đại vs. Legacy (`DS05`, Biểu đồ `P7_C03`):**
   - Với các cặp có CVE khớp rõ rệt ở tầng ngôn ngữ/DB: `node:20-slim` (`77.41`, `20` CVE) vs `node:16` (**`21.47`**, `463` CVE); `python:3.12-slim` (`93.86`, `11` CVE) vs `python:3.8` (**`34.02`**, `393` CVE); `mysql:latest` (`52.16`, `39` CVE) vs `mysql:5.7` (**`13.60`**, `243` CVE); `postgres:latest` (`94.86`, `8` CVE) vs `postgres:12` (**`64.76`**, `53` CVE).
   - **Điểm hạn chế minh bạch trên base Debian/Ubuntu:** `ubuntu:20.04` và `debian:10` trong `DS05` (cùng `ubuntu:24.04`, `debian:12` trong `DS06`) đều khớp `0` CVE khi dùng NVD CPE thuần túy ở cấp gói vì Syft tạo CPE ở cấp ứng dụng/thư viện thay vì CPE nhân hệ điều hành `deb` base minimal.

3. **`DS08` — Đối chứng Ground Truth CISA KEV (`catalogVersion = 2026.12.09`, `1,821` KEV, Biểu đồ `P7_C04` Panel A):**
   - Trong `57` mẫu, có `4` mẫu chứa CVE thuộc danh mục CISA KEV thực địa: `ds05_node_16` (`CVE-2026-111497`, H-VRS `21.47`), `ds03_keycloak` (`CVE-2023-44487`, H-VRS `53.78`), `ds03_jenkins_lts` (`CVE-2023-44487`, H-VRS `60.70`), `v17_node_slim` (`CVE-2026-111497`, H-VRS `77.41`).
   - **Kết quả kiểm định Mann-Whitney U (1 phía):**
     - Trên toàn bộ `57` mẫu: H-VRS đạt **`p = 0.0157`**, `Cliff's δ = -0.6509` (trung vị `57.24` vs `85.07`, cách **`27.84` điểm**), mạnh hơn `B0` (`p = 0.0353`, `δ = -0.5472`) và `B1` (`p = 0.0562`, `δ = -0.4811`).
     - Trên nhóm `44` mẫu có CVE: **CHỈ có `H-VRS` đạt ý nghĩa thống kê** (**`p = 0.0414 < 0.05`**, `Cliff's δ = -0.5375`, tách trung vị **`25.36` điểm**: `57.24` vs `82.60`), trong khi cả `B0` (`p = 0.0990`, `δ = -0.4000`) và `B1` (`p = 0.1585`, `δ = -0.3125`) đều **không đạt** ý nghĩa thống kê.

4. **`DS09` — So sánh OSV.dev PURL vs. NVD CPE trên 20 Vendor gốc (Biểu đồ `P7_C04` Panel B):**
   - Truy vấn `2,152` PURL duy nhất qua `api.osv.dev` thu được `717` lỗ hổng OSV trên `95` PURL. Khi chấm lại Tập gốc 20 vendors bằng PURL OSV: tổng lỗ hổng khớp tăng từ `397` (NVD CPE) lên **`1,832`**, điểm H-VRS trung bình giảm từ `87.18` xuống **`74.25`**, Spearman giữa hai nguồn là `-0.2153`.
   - Khắc phục rõ nét điểm mù CPE ở nhóm Go/PURL: `v18_golang_alpine` (từ `50.0%` CPE $\rightarrow$ `100.0%` PURL, khớp `47 → 67` lỗ hổng) và **`v14_grafana`** (phát hiện `22 → 92` lỗ hổng qua Go modules PURL, đẩy điểm H-VRS từ `84.62` xuống **`31.80`**), khẳng định hướng mở rộng kết hợp PURL + OSV.dev + OVAL distro ở giai đoạn sau.

5. **`DS10` — Quỹ đạo Dịch chuyển Thời gian 2024 $\rightarrow$ 2026 (Biểu đồ `P7_C05` Panel A):**
   - Chạy lại Tập gốc 20 vendors qua 3 snapshot thật FIRST EPSS + cắt mốc `published`:
     - **`T1` (`2024-12-06`, EPSS `268,752` dòng):** `73` CVEs, `H-VRS TB = 96.31`, `B0 TB = 82.29`.
     - **`T2` (`2025-12-06`, EPSS `304,201` dòng):** `117` CVEs, `H-VRS TB = 94.41`, `B0 TB = 75.07`.
     - **`T3` (`2026-12-06`, EPSS `419,895` dòng):** `397` CVEs, `H-VRS TB = 87.18`, `B0 TB = 46.66`.
   - Tương quan thứ hạng `T1 → T3` là **`ρ = 0.4062`** (`T2 → T3` là `0.6022`), với các mức tụt điểm mạnh khi tích lũy CVE & EPSS tăng như `v18_golang_alpine` (`-30.9`), `v07_mysql` (`-26.0`), `v17_node_slim` (`-22.6`), chứng minh tính tất yếu của việc chấm điểm định kỳ tự động thay cho kiểm toán tĩnh 6–12 tháng.

---

## 4. Danh mục Kiểm thử, Tích hợp Web Demo & Tạo tác Pha 7

- **Biểu đồ 300 DPI (`evidence/charts/`):** Đã xuất đủ 5 biểu đồ `P7_C01`..`P7_C05`, phục vụ trực tiếp trên Web Demo qua endpoint bảo mật `GET /api/charts/{filename}` kèm Lightbox phóng to ngoại tuyến trên `src/static/index.html` và dữ liệu từ `GET /api/cross-dataset`.
- **Dữ liệu dẫn xuất:** [`data/derived/cross_dataset_comparison.csv`](data/derived/cross_dataset_comparison.csv) & [`results/cross_dataset/cross_dataset_summary.json`](results/cross_dataset/cross_dataset_summary.json).
- **Kiểm thử & Kiểm toán:** Xem xác nhận cuối tại [`tests/test_cross_dataset.py`](tests/test_cross_dataset.py) (không phá vỡ `29/29` test gốc) và [`scripts/audit_hygiene.py`](scripts/audit_hygiene.py) (`0` vi phạm).
