# Gói Số liệu Tổng hợp Viết Báo cáo Học thuật (20–30 Trang) — DT143 (H-VRS)

> **Hướng dẫn sử dụng:** Toàn bộ số liệu trong tài liệu này được trích xuất trực tiếp từ các tệp JSON/Parquet đã kiểm định (Phase 0–5). Bạn có thể sao chép trực tiếp các bảng Markdown sang Word/LaTeX và chèn đúng mã ảnh/biểu đồ tương ứng từ [`evidence/EVIDENCE_INDEX.md`](../evidence/EVIDENCE_INDEX.md).

---

## Chương 1 — Đặt vấn đề & Tái lập Có chọn lọc Bài báo Nền tảng

- **Bài báo gốc:** Liu, M., Shore, M., Yeoh, W., Jiang, F., & Zeadally, S. (2025). *Toward effective cybersecurity management: a hierarchical process model with performance assessment*. *Journal of Cybersecurity*, 11(1), `tyaf020`. DOI: `10.1093/cybsec/tyaf020`.
- **Thông số chính từ PDF (`docs/references/tyaf020.pdf`, 10 trang):**
  - Modified Delphi 3 vòng: `12` chuyên gia (`6` CISO, `3` Cybersecurity Director, `2` Manager, `1` CTO; `14+` đến `37+` năm kinh nghiệm; `10` phản hồi ở Vòng 3). Ngưỡng đồng thuận: $\text{IQR} \le 1$, $\text{Median} \ge 4$.
  - Mô hình phân cấp `36` quy trình: `6` Strategic – `11` Tactical – `19` Operational (phân loại `Baseline`, `Risk-informed`, `Enhanced`).
  - Công cụ **CSMPA v1.0:** Đo *Process Maturity* (`6` cấp) và *Control Effectiveness* (`5` cấp qua *SABSA security attributes*).
- **6 hạn chế cần khắc phục (trích `docs/replication_sheet.md`):** (1) Tự khai báo chủ quan qua bảng hỏi (Tr. 6, 8); (2) Công thức hiệu quả nằm ngoài bản chính & thiếu case study thực nghiệm (Tr. 8–9); (3) Gộp *Vulnerability Scanning* & *Patch Management* thành quy trình tĩnh không có EPSS/Patch-Age (Tr. 4); (4) Thiếu chuẩn hóa quy mô/mật độ thành phần (Tr. 9); (5) Trọng số *Importance* gán tay thiếu phân tích độ nhạy/Ablation (Tr. 8); (6) Chu kỳ kiểm toán chậm 6–12 tháng (Tr. 6–7).
- **Hình nên chèn:** `P0_02_replication_summary.png` (bảng tóm tắt 6 hạn chế & hướng giải quyết).

---

## Chương 2 — Phạm vi Nghiên cứu, Câu hỏi (RQ1–RQ3) & Giả thuyết (H1–H3)

- **RQ1 (False Penalization):** Trọng số `CVSS × EPSS` + `Time-Decayed Patch-Age` + `Density Normalization` có giảm phạt sai nhóm CVE điểm CVSS cao nhưng EPSS thấp / mới công bố so với Baseline CVSS không?
- **RQ2 (Ranking Stability & Explainability):** Độ ổn định xếp hạng dưới nhiễu có đạt $\rho \ge 0.85, \tau \ge 0.75$ và sai số giải thích cộng tính $< 10^{-6}$ không?
- **RQ3 (Ablation Study):** Đóng góp riêng của từng trụ cột (`EPSS`, `Patch-Age`, `Density`) qua nghiên cứu cắt bỏ `A1`–`A3`.
- **Đối tượng khảo sát:** `20` public Docker images chia đều `4` nhóm chức năng (`5` images/nhóm): `web_proxy`, `databases`, `infra_observability`, `language_runtimes`.
- **Hình nên chèn:** `P0_01_repo_and_env.png`, `P1_02_sbom_20_vendors.png`.

---

## Chương 3 — Hạ tầng Tái lập, Thu thập & Làm sạch Dữ liệu (Phase 1)

### Bảng 3.1. Tổng hợp Dữ liệu Thật & Kiểm định Toàn vẹn (`T_assessment = 2026-12-06T20:01:32.427176+00:00`)

| Nguồn dữ liệu | Quy mô thô | Sau làm sạch / loại trùng | Kiểm định toàn vẹn |
|---|---:|---:|---|
| **NIST NVD JSON 2.0 (2015–2026, 12 feeds)** | `365,655` CVE | `349,188` active CVE (loại `16,467` `REJECTED`; `1,773,784` CPE matches) | 12/12 khớp `.meta` SHA-256 & byte size |
| **FIRST EPSS (`epss_scores-current.csv.gz`)** | `419,895` dòng | `419,895` CVE (`100%` phủ trên `349,188` NVD active CVEs) | `model_version=v2026.06.15`, `score_date=2026-12-06T12:03:03Z` |
| **20 Docker SBOMs (`anchore/syft:v1.57.2`)** | `5,153` gói | `3,614` gói (loại `1,539` trùng; `3,484` có CPE = **`96.4%`**) | Khóa SHA-256 digest 20/20 images qua `/var/run/docker.sock` |

- **Phân bổ nguồn CVSS:** `285,229` (`v3.1`), `42,622` (`v3.0`), `5,565` (`v2.0`), `15,772` thiếu CVSS (`4.517%`, gắn nhãn `missing`).
- **Hình nên chèn:** `P1_01_data_manifest_checksums.png`, `P1_03_data_quality_stats.png`.

---

## Chương 4 — Phân tích Khám phá Dữ liệu (EDA) & Mô hình Đe dọa (Phase 2)

### Bảng 4.1. Thống kê EDA Khẳng định Động lực Mô hình
- **Phân bố CVSS (`N = 349,188`):** `Critical (≥9.0)`: `45,297` (`12.972%`); `High (7.0–8.9)`: `134,368` (`38.48%`); `Medium (4.0–6.9)`: `144,748` (`41.453%`); `Low (<4.0)`: `9,003` (`2.578%`); `Missing`: `15,772` (`4.517%`, trong đó `97.9%` nằm ở năm 2025–2026).
- **Lệch đuôi EPSS:** `p25 = 0.00275`, `p50 = 0.00484`, `p75 = 0.01079`, `p90 = 0.025103`, `p95 = 0.05159`, `p99 = 0.448908`, `max = 0.99999`. Có `72.966%` (`254,788`) có `EPSS < 0.01` và `94.871%` (`331,279`) có `EPSS < 0.05`.
- **Vùng rủi ro Phạt sai (`CVSS ≥ 7.0 & EPSS < 0.05`):** **`165,063` CVE (`91.873%`** của `179,665` CVE High/Critical; `49.507%` toàn bộ CVE có CVSS). Ở ngưỡng `EPSS < 0.01`: `111,855` CVE (`62.258%` High/Critical).
- **Chênh lệch quy mô Vendor:** `v12_nats` (`11` gói) vs. `v14_grafana` (`785` gói) $\rightarrow$ **`71.36×`** (`mean = 180.7`, `median = 152.5`, `std = 165.79`).
- **Temporal Leakage Audit:** `0` CVE có `published > T_assessment`. Độ tuổi phơi nhiễm NVD: `median = 846.27` ngày, `mean = 1,209.92` ngày, `33.134%` trong `≤ 365` ngày.
- **Hình nên chèn:** `P2_C01_cvss_epss_imbalance.png`, `P2_C02_vendor_pkg_cpe_landscape.png`, `P2_C03_temporal_leakage_audit.png`, `P2_02_threat_model_trust_boundary.png`.

---

## Chương 5 — Đặc tả Toán học & Kiến trúc Hệ thống (Phase 2–3)

- **Khóa cấu hình (`configs/scoring_config.json`, SHA-256 `57b818a9d88418796057571abbd418bb5e69b8cdefca0768fbdf227dc8a383f7`):**
  - Trọng số: $w_1 = 0.45$ (`Exploit`), $w_2 = 0.35$ (`Patch-Age`), $w_3 = 0.20$ (`Density`).
  - Tham số: $\tau = 365.0\text{ ngày}$, $k_{\text{exp}} = 0.50$, $k_{\text{patch}} = 1.50$, $k_{\text{den}} = 0.25$, $K_{\text{base}} = 10.0$, $S(v) = \ln(1 + \max(N_{\text{pkg}}, 1))$.
- **Kiểm thử phần mềm (`pytest`):** `24/24` ca Phase 3 (`12` unit, `2` integration, `10` negative security tests ánh xạ `T-01`..`T-10`) + `5/5` API tests Phase 6 (`test_demo_api.py`).
- **Hình nên chèn:** `P2_03_hvrs_design_and_criteria.png`, `P3_01_pipeline_architecture_modules.png`, `P3_02_pytest_suite_pass.png`.

---

## Chương 6 — Thiết kế Thực nghiệm & Kết quả Định lượng (Phase 4–5)

### Bảng 6.1. Điểm & Thứ hạng 20 Vendors (Mô hình E1)

| Rank (H-VRS) | Vendor ID | Nhóm | Pkgs (CPE%) | Unique CVEs | `B0_CVSS_Sum` (Rk) | `H_VRS_Full` | Penalty (Exp / Patch / Den) | Shift |
|---:|---|---|---:|---:|---:|---:|---|---:|
| `#1` | `v01_nginx` | `web_proxy` | `153` (`100%`) | `0` | `100.00` (`#1`) | **`100.00`** | `0.00 / 0.00 / 0.00` | `0` |
| `#2` | `v02_httpd` | `web_proxy` | `113` (`100%`) | `0` | `100.00` (`#2`) | **`100.00`** | `0.00 / 0.00 / 0.00` | `0` |
| `#3` | `v05_haproxy` | `web_proxy` | `84` (`100%`) | `0` | `100.00` (`#3`) | **`100.00`** | `0.00 / 0.00 / 0.00` | `0` |
| `#4` | `v10_redis` | `databases` | `79` (`100%`) | `0` | `100.00` (`#4`) | **`100.00`** | `0.00 / 0.00 / 0.00` | `0` |
| `#5` | `v13_memcached` | `infra_observability` | `83` (`100%`) | `0` | `100.00` (`#5`) | **`100.00`** | `0.00 / 0.00 / 0.00` | `0` |
| `#6` | `v20_php_fpm` | `language_runtimes` | `181` (`100%`) | `6` | `60.05` (`#7`) | **`95.71`** | `0.49 / 2.94 / 0.86` | `+1` |
| `#7` | `v06_postgres` | `databases` | `152` (`100%`) | `8` | `53.85` (`#8`) | **`94.86`** | `0.50 / 3.62 / 1.03` | `+1` |
| `#8` | `v16_python_slim` | `language_runtimes` | `90` (`100%`) | `11` | `53.10` (`#9`) | **`93.86`** | `0.60 / 3.83 / 1.70` | `+1` |
| `#9` | `v12_nats` | `infra_observability` | `11` (`100%`) | `1` | `92.22` (`#6`) | **`90.97`** | `0.92 / 2.02 / 6.10` | `-3` |
| `#10` | `v04_traefik` | `web_proxy` | `387` (`93.8%`) | `14` | `37.72` (`#11`) | **`87.62`** | `3.29 / 8.08 / 1.01` | `+1` |
| `#11` | `v19_temurin_jre` | `language_runtimes` | `153` (`98.69%`) | `45` | `4.79` (`#17`) | **`85.20`** | `4.45 / 9.84 / 0.52` | **`+6`** |
| `#12` | `v03_caddy` | `web_proxy` | `181` (`94.48%`) | `14` | `37.72` (`#10`) | **`85.07`** | `3.75 / 9.09 / 2.09` | `-2` |
| `#13` | `v14_grafana` | `infra_observability` | `785` (`93.5%`) | `22` | `21.81` (`#14`) | **`84.62`** | `3.61 / 9.83 / 1.94` | `+1` |
| `#14` | `v11_rabbitmq` | `infra_observability` | `107` (`98.13%`) | `45` | `4.79` (`#16`) | **`84.04`** | `4.76 / 10.46 / 0.73` | `+2` |
| `#15` | `v15_prometheus` | `infra_observability` | `244` (`92.62%`) | `20` | `26.05` (`#12`) | **`82.85`** | `4.20 / 10.79 / 2.17` | `-3` |
| `#16` | `v08_mariadb` | `databases` | `166` (`98.8%`) | `50` | `3.04` (`#19`) | **`82.83`** | `4.78 / 11.45 / 0.94` | `+3` |
| `#17` | `v17_node_slim` | `language_runtimes` | `282` (`100%`) | `20` | `23.93` (`#13`) | **`77.41`** | `14.18 / 6.52 / 1.89` | **`-4`** |
| `#18` | `v09_mongo` | `databases` | `176` (`98.86%`) | `55` | `2.35` (`#20`) | **`77.26`** | `6.57 / 14.43 / 1.74` | `+2` |
| `#19` | `v18_golang_alpine` | `language_runtimes` | `38` (`50.0%`) | `47` | `4.22` (`#18`) | **`69.13`** | `4.31 / 19.69 / 6.87` | `-1` |
| `#20` | `v07_mysql` | `databases` | `149` (`100%`) | `39` | `7.51` (`#15`) | **`52.16`** | `24.88 / 20.44 / 2.51` | **`-5`** |

### Bảng 6.2. Kiểm định Phạt sai & Tín hiệu/Nhiễu (`M2` — Pooled `n = 300` mỗi kịch bản)

| Kịch bản | `B0_CVSS_Sum` $\Delta\text{score}$ [95% CI] | `B1_CVSS_Mean` $\Delta\text{score}$ [95% CI] | `H_VRS_Full` $\Delta\text{score}$ [95% CI] | Wilcoxon `H-VRS vs B0` (`p_holm`, `r_rb`) |
|---|---|---|---|---|
| `E3a_FP_HighCVSS_LowEPSS` | `10.70` `[9.45, 11.94]` | `24.67` `[20.33, 29.03]` | **`3.85`** `[3.48, 4.22]` | `3.71e-27`, `r_rb = -0.732` |
| `E3b_FP_FreshCVE_LowAge` | `9.61` `[8.49, 10.72]` | `20.65` `[16.78, 24.61]` | **`2.23`** `[1.98, 2.49]` | `4.90e-32`, `r_rb = -0.798` |
| `E3c_TP_HighRisk_Control` | `11.11` `[9.81, 12.39]` | `26.25` `[21.72, 30.75]` | **`31.80`** `[29.97, 33.64]` | `7.30e-50`, `r_rb = +1.000` |
| **Discrimination Ratio** | $\text{DR}_a = 1.04\times$, $\text{DR}_b = 1.16\times$ | $\text{DR}_a = 1.06\times$, $\text{DR}_b = 1.27\times$ | **$\text{DR}_a = 8.27\times$, $\text{DR}_b = 14.26\times$** | Tách tín hiệu/nhiễu vượt trội |

### Bảng 6.3. Độ ổn định (`M1`) & Nghiên cứu Cắt bỏ (`M4`)
- **Ổn định (`E2`, 450 runs):** `E2a` $\rho = 0.9982, \tau = 0.9872$; `E2b` (`H-VRS`) $\rho = 0.9838, \tau = 0.9434$ (vs `B1`: $\rho = 0.9531, \tau = 0.8909$); `E2c` $\rho = 0.9992, \tau = 0.9942$.
- **Ablation (`M4` vs `H_VRS_Full`):** `A1_No_EPSS` ($\rho = 0.9459$, dịch max `7` hạng ở `v17_node_slim`), `A2_No_PatchAge` ($\rho = 0.9398$, dịch max `7` hạng ở `v12_nats`), `A3_No_Density` ($\rho = 0.9459$, `v14_grafana` tụt từ `84.62` xuống `37.06`).
- **Tài nguyên (`M5`):** `20` vendors chạy trong `5.98 ± 0.31s` (`max = 6.38s`), `RSS max = 167.61 MB`, hồi quy `313.9 ms/vendor` ($R^2 = 0.9416$), ngoại suy `100` images $\approx 30.66\text{s}$.
- **Hình nên chèn:** `P5_C01`, `P5_C02`, `P5_C03`, `P5_C04`, `P4_02`, `P4_03`, `P5_01`.

---

## Chương 7 — Phân tích Lỗi, Đối chiếu `tyaf020` & Kết luận

- **Nội dung nguồn:** Dùng trực tiếp 5 case study trong `docs/error_analysis_and_limitations.md` và bảng 8 chiều + 6 hạn chế trong `docs/paper_mapping.md` (giữ nguyên **Non-Overclaim Statement**).
- **Hình nên chèn:** `P5_02_ablation_and_error_cases.png`, `P5_03_paper_mapping_table.png`, `P6_01_demo_dashboard_overview.png`, `P6_02_demo_vendor_explainability.png`.
