# Tài liệu Dữ liệu & Logic Bảo vệ Web Demo — Đồ án DT143 (H-VRS)

> **Phạm vi & tính xác thực:** Toàn bộ đường dẫn, công thức, điều kiện ngưỡng và con số dưới đây được trích xuất trực tiếp từ mã nguồn (`src/`), cấu hình khóa (`configs/`), kịch bản chạy (`scripts/`) và kết quả thực nghiệm (`results/`, `data/derived/`, `artifacts/`) của đồ án DT143 tại mốc `T_assessment = 2026-12-06T20:01:32.427176+00:00` (SHA-256 cấu hình `configs/scoring_config.json`: `57b818a9d88418796057571abbd418bb5e69b8cdefca0768fbdf227dc8a383f7`).

---

## Phần 1 — Đường đi dữ liệu từ đầu đến cuối (End-to-End Lineage) ra Web Demo

### 1.1. Trình tự các bước và lệnh đã thực thi
1. **Tải dữ liệu lỗ hổng & xác suất khai thác (`scripts/fetch_nvd_epss.py`):**
   - Tải 12 feed NIST NVD JSON 2.0 (2015–2026) cùng 12 file `.meta` SHA-256 vào `data/raw/nvd/`.
   - Tải FIRST EPSS (`epss_scores-current.csv.gz`) vào `data/raw/epss/` (khớp `model_version=v2026.06.15`, `score_date=2026-12-06T12:03:03Z`).
2. **Quét 20 Docker images tạo SBOM (`scripts/collect_sboms.py`):**
   - Khóa digest 20 Docker images tại `configs/vendors_lock.json` và dùng container khóa digest `anchore/syft:v1.57.2` (`configs/tools_lock.json`) xuất 20 tệp `syft-json` vào `data/sboms/`.
3. **Chuẩn hóa kho dữ liệu sạch (`scripts/build_processed_store.py`):**
   - Lọc bỏ `16,467` CVE trạng thái `REJECTED`, tạo `data/processed/vuln_store.sqlite` (`349,188` active CVEs, `1,773,784` `cpe_match`, `419,895` bản ghi EPSS).
   - Chuẩn hóa và loại trùng `1,539` bản ghi gói SBOM, tạo `data/processed/sbom_packages.parquet` (`3,614` gói duy nhất; phủ CPE `96.4%`) cùng `data/manifest.json` và `artifacts/data_quality_report.json`.
4. **EDA & Khóa tham số (`scripts/run_eda.py`):**
   - Xuất `artifacts/eda_report.json` và chốt tham số trước thực nghiệm tại `configs/scoring_config.json`.
5. **Chạy pipeline chấm điểm chuẩn (`python -m src.cli run-pipeline` $\rightarrow$ `src/pipeline.py`):**
   - Thực thi luồng: `load_scoring_config` $\rightarrow$ `load_vendors_lock` $\rightarrow$ `load_vendor_sboms_from_parquet` $\rightarrow$ `enrich_vendors_from_sqlite` $\rightarrow$ `compute_vendor_patch_age` $\rightarrow$ `score_vendor_all_models` $\rightarrow$ `rank_vendors`.
6. **Chạy ma trận thực nghiệm E1–E4 (`scripts/run_experiments.py`):**
   - Đọc `configs/experiment_matrix.yaml` và 5 seeds `[42, 101, 202, 303, 404]`, xuất `results/raw/e1_core_models.json` (`120` lượt vendor-model), `e2_stability_runs.parquet` (`450` lượt nhiễu / `15,000` dòng), `e3_stress_tests.parquet` (`900` lượt tiêm CVE thật), `e4_resource_profile.json` (`20` lượt đo tải), `determinism_check.json` và `experiment_run_manifest.json`.
7. **Đánh giá thống kê Phase 5 (`scripts/evaluate_metrics.py`):**
   - Tổng hợp `M1`–`M5`, Bootstrap CI 95%, kiểm định Wilcoxon + Holm-Bonferroni và Discrimination Ratio vào `results/metrics/phase5_evaluation_summary.json`.
8. **Đóng gói CSV & Khởi chạy Web Demo (`scripts/package_submission.py`, `python -m src.cli serve-demo --host 127.0.0.1 --port 8000`):**
   - Có thể tái lập trọn luồng chấm điểm–thực nghiệm–đánh giá–kiểm thử qua `python -m src.cli reproduce-all` (thêm `--full-fetch` để tải mới từ NVD/EPSS và quét lại Docker Syft).
   - `serve-demo` gọi `uvicorn.run("src.demo_app:app", ...)` phục vụ `src/static/index.html`.

### 1.2. Bảng ánh xạ Khối giao diện $\rightarrow$ API $\rightarrow$ Tệp nguồn thực tế

| Khối trên Web UI (`src/static/index.html`) | Endpoint trong `src/demo_app.py` | Hàm xử lý & Tệp nguồn được đọc (`_load_artifacts()`) |
|---|---|---|
| **Trang HTML chính (Giao diện tiếng Việt offline)** | `GET /` | `index()` đọc trực tiếp `src/static/index.html` |
| **Thanh tiêu đề (Header):** `T_assessment`, mã kiểm toàn SHA-256 `57b818a9...` | `GET /api/overview` | `get_overview()` đọc `results/raw/e1_core_models.json` (`t_assessment_utc`) và tính SHA-256 `configs/scoring_config.json` qua `load_scoring_config()` |
| **5 thẻ chỉ số KPI:** `20/20`, `DR_a = 8.27x`, `DR_b = 14.26x`, Spearman $\rho = 0.998$, sai số `7.11e-15`, `6.38s` / `167.6 MB` | `GET /api/overview` | `get_overview()` đọc `results/raw/e1_core_models.json` (`vendor_count`) và `results/metrics/phase5_evaluation_summary.json` (`M1_ranking_stability`, `M2_false_penalization_and_true_risk`, `M3_explainability_fidelity`, `M5_scalability_and_cost`, `pre_registered_criteria_evaluation`) |
| **Khối trái — Bảng xếp hạng 20 nhà cung cấp & bộ lọc/sắp xếp** | `GET /api/vendors?group=&sort_by=` | `list_vendors()` đọc `results/raw/e1_core_models.json` (điểm 6 mô hình, hạng, `dedup_packages`, `cpe_coverage_pct`, `total_unique_cves`, cờ `low_cpe_coverage_flag`, `micro_image_flag`) |
| **Khối phải trên — Giải thích phân rã điểm số & Top 5 CVE** | `GET /api/vendors/{vendor_id}` | `get_vendor_detail()` đọc `results/raw/e1_core_models.json` (`hvrs_explainability`: `penalty_exploit`, `penalty_patch`, `penalty_density`, `total_penalty`, `explainability_abs_err`, `top5_cves`, `patch_age_summary`) |
| **Khối phải dưới — Thử nghiệm độ nhạy trọng số & cột "Thử nghiệm"** | `POST /api/what-if` *(+ default từ `GET /api/overview`)* | `post_what_if()` đọc `configs/scoring_config.json` (`weights` mặc định ở overview) và `results/raw/e1_core_models.json` (`dimensions` gồm `D_exploit`, `D_patch`, `D_density`, `score`, `ranks`) |
| **Khối dưới cùng — Biểu đồ tụt điểm E3 & Bảng Ablation** | `GET /api/evaluation` | `get_evaluation()` đọc `results/metrics/phase5_evaluation_summary.json` (`M2_false_penalization_and_true_risk.scenarios` và `M4_ablation_study.comparison_vs_hvrs_full`) |

*(Lưu ý: Web Demo đọc các tệp JSON kết quả đã tiền tính toán và `configs/scoring_config.json`, không truy vấn trực tiếp SQLite hay sửa đổi file cấu hình trong runtime.)*

---

## Phần 2 — Logic tính toán ẩn sau giao diện

### 2.1. Cách tính cột "Điểm trừ ước tính" trong bảng Top 5 CVE (`src/scoring.py`)
Trong hàm `_compute_hvrs_variant()` (`src/scoring.py`, dòng 48–104):
1. Với mỗi CVE đã chấm CVSS $c \in \mathcal{U}(v)$:
   $$e_{\text{term}}(c) = s_{\text{cvss}}(c) \cdot \text{EPSS}_{\text{eff}}(c), \qquad p_{\text{term}}(c) = s_{\text{cvss}}(c) \cdot \left(0.25 + 0.75 \cdot \text{EPSS}_{\text{eff}}(c)\right) \cdot \left(1 - e^{-\Delta t(c)/365}\right)$$
   với $s_{\text{cvss}}(c) = \text{clip}(\text{CVSS}(c)/10, 0, 1)$. Tổng gánh nặng thô trước chuẩn hóa là $E_{\text{sum}} = \sum_{c} e_{\text{term}}(c)$ và $P_{\text{sum}} = \sum_{c} p_{\text{term}}(c)$.
2. Ở cấp vendor, điểm trừ thực sự của 2 trụ phụ thuộc CVE sau khi chuẩn hóa theo $S(v) = \ln(1 + \max(N_{\text{pkg}}, 1))$ và nén mũ là:
   $$\text{pen}_{\text{exploit}} = 100 \cdot w_1 \cdot \left(1 - e^{-(E_{\text{sum}}/S(v))/0.50}\right), \qquad \text{pen}_{\text{patch}} = 100 \cdot w_2 \cdot \left(1 - e^{-(P_{\text{sum}}/S(v))/1.50}\right)$$
3. Vì hàm nén mũ $1 - e^{-x}$ là phi tuyến nên hệ thống quy đổi điểm trừ về từng CVE bằng **phân bổ tỷ lệ thuận theo tỷ trọng đóng góp thô (`e_share`, `p_share`)**:
   $$e_{\text{share}}(c) = \frac{e_{\text{term}}(c)}{E_{\text{sum}}}, \qquad p_{\text{share}}(c) = \frac{p_{\text{term}}(c)}{P_{\text{sum}}}$$
   $$\text{Điểm trừ ước tính}(c) = \text{pen}_{\text{exploit}} \cdot e_{\text{share}}(c) + \text{pen}_{\text{patch}} \cdot p_{\text{share}}(c)$$
   (`round(..., 4)` trong JSON và hiển thị `toFixed(2)` trên UI). Các CVE được sắp xếp giảm dần theo `estimated_penalty_points`, sau đó theo `cvss` giảm dần và `cve_id` tăng dần rồi lấy 5 CVE đầu.

**Vì sao tổng 5 CVE đầu nhỏ hơn `pen_exploit + pen_patch`?**
- Tổng `estimated_penalty_points` trên **toàn bộ $|\mathcal{U}(v)|$ CVE** mới bằng đúng $\text{pen}_{\text{exploit}} + \text{pen}_{\text{patch}}$ (do $\sum_c e_{\text{share}}(c) = 1$ và $\sum_c p_{\text{share}}(c) = 1$). Khi vendor có $> 5$ CVE (14/15 vendor có lỗ hổng có từ `6` đến `55` CVE), các CVE từ hạng #6 trở đi chiếm phần chênh lệch còn lại.
- Riêng `v12_nats` chỉ có `1` CVE nên tổng Top 5 đúng bằng `pen_exploit + pen_patch = 0.9164 + 2.0207 = 2.9371` (`2.94`), phần trừ còn lại (`6.10`) nằm ở trụ **`Density`** (`pen_density`), vốn tính theo tỷ lệ số gói bị ảnh hưởng trên tổng gói SBOM ở cấp vendor chứ không chia vào từng CVE.

### 2.2. Cơ chế API `POST /api/what-if` & cột "Thử nghiệm" (`src/demo_app.py`)
- **Kiểm tra đầu vào (`WhatIfRequest`):** 3 trọng số `w1_exploit`, `w2_patch_age`, `w3_density` đều phải hữu hạn, nằm trong `[0.0, 10.0]`, và có tổng `> 0.0` (nếu vi phạm trả về `HTTP 422`).
- **Tái chuẩn hóa trọng số:** Với $T = w_{1,\text{in}} + w_{2,\text{in}} + w_{3,\text{in}}$:
  $$w_1 = \frac{w_{1,\text{in}}}{T}, \qquad w_2 = \frac{w_{2,\text{in}}}{T}, \qquad w_3 = \frac{w_{3,\text{in}}}{T}$$
- **Dữ liệu lấy từ bộ nhớ & công thức tính lại:** Không cần quét lại SQLite hay CVE lẻ; endpoint đọc trực tiếp 3 giá trị thành phần đã tính sẵn `dimensions` (`D_exploit`, `D_patch`, `D_density`) của mỗi vendor trong `results/raw/e1_core_models.json`, rồi tính hoàn toàn trong RAM:
  $$\text{pen}_E = 100 \cdot w_1 \cdot D_{\text{exploit}}, \qquad \text{pen}_P = 100 \cdot w_2 \cdot D_{\text{patch}}, \qquad \text{pen}_D = 100 \cdot w_3 \cdot D_{\text{density}}$$
  $$\text{tot\_pen} = \text{clip}(\text{pen}_E + \text{pen}_P + \text{pen}_D, 0, 100), \qquad \text{simulated\_score} = \text{round}(\text{clip}(100 - \text{tot\_pen}, 0, 100), 6)$$
- Sau đó sắp xếp giảm dần theo `simulated_score` (hòa điểm xét `vendor_id` tăng dần) để gán `simulated_rank` và trả về cùng `locked_config_sha256_unchanged` (không ghi đè đĩa).

### 2.3. Các tùy chọn trong 2 dropdown của Bảng xếp hạng (`src/static/index.html` & `src/demo_app.py`)
1. **Dropdown "Nhóm chức năng" (`#group-filter`, tham số `group`):**
   - `""` $\rightarrow$ `Tất cả 4 nhóm (20)`
   - `"web_proxy"` $\rightarrow$ `Web & Reverse Proxy (5)`
   - `"databases"` $\rightarrow$ `Cơ sở dữ liệu (5)`
   - `"infra_observability"` $\rightarrow$ `Hạ tầng & Giám sát (5)`
   - `"language_runtimes"` $\rightarrow$ `Môi trường thực thi (5)`
2. **Dropdown "Sắp xếp theo" (`#sort-select`, tham số `sort_by`, sắp giảm dần theo điểm mô hình chọn):**
   - `"H_VRS_Full"` $\rightarrow$ `H-VRS Đầy đủ (Mặc định)`
   - `"B0_CVSS_Sum"` $\rightarrow$ `B0 — Tổng CVSS (Baseline)`
   - `"B1_CVSS_Mean"` $\rightarrow$ `B1 — Trung bình CVSS (Baseline)`
   - `"A1_No_EPSS"` $\rightarrow$ `A1 — Bỏ trọng số EPSS (Ablation)`
   - `"A2_No_PatchAge"` $\rightarrow$ `A2 — Bỏ tuổi bản vá (Ablation)`
   - `"A3_No_Density"` $\rightarrow$ `A3 — Bỏ chuẩn hóa mật độ (Ablation)`

### 2.4. Điều kiện kích hoạt các huy hiệu cảnh báo trên bảng (`src/demo_app.py`, dòng 123–124)
Trong `demo_app.py`, có đúng **2 cờ cảnh báo** được tính cho từng vendor:
1. **`low_cpe_coverage_flag`:** Kích hoạt khi `cpe_coverage_pct < 80.0`.
   - Giao diện hiển thị nhãn `Phủ CPE <pct>%` (tooltip cảnh báo điểm mù dữ liệu).
   - Trong 20 vendor thực tế, chỉ **`v18_golang_alpine`** kích hoạt cờ này (`50.0%`, `19/38` gói thiếu CPE); vendor đứng kế tiếp là `v15_prometheus` đạt `92.62%`. *(Lưu ý: `package_submission.py` dùng ngưỡng `< 50.0` cho CSV xuất ngoài nên cột CSV ghi `False`, còn Web Demo cố ý đặt ngưỡng bảo thủ `< 80.0` nên hiện cảnh báo cho `v18_golang_alpine`.)*
2. **`micro_image_flag`:** Kích hoạt khi `dedup_packages < 20`.
   - Giao diện hiển thị nhãn `Image nhỏ (<N> gói)` (tooltip cảnh báo độ nhạy trụ mật độ).
   - Trong 20 vendor thực tế, chỉ **`v12_nats`** kích hoạt cờ này (`11` gói); vendor nhỏ kế tiếp là `v18_golang_alpine` có `38` gói.

---

## Phần 3 — Hồ sơ chi tiết toàn bộ 20 nhà cung cấp (Vendor Dossier)

### 3.1. Bảng tổng hợp 20 nhà cung cấp (xếp theo hạng H-VRS `#1` $\rightarrow$ `#20`)
*(Nguồn: `configs/vendors_lock.json`, `results/raw/e1_core_models.json`, `data/derived/vendor_scores_20.csv`; tất cả 20 vendor đều có `unscored_cve_count = 0` tức `0` CVE thiếu CVSS sau đối sánh CPE.)*

| Hạng H-VRS | `vendor_id` | Docker `image:tag` | Nhóm | Số gói | Phủ CPE (%) | Gói có CVE | Số CVE (thiếu CVSS) | B0 | Hạng B0 | B1 | H-VRS | Trừ Exploit | Trừ Patch-Age | Trừ Density | A1 | A2 | A3 |
|---:|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `#1` | `v01_nginx` | `nginx:latest` | `web_proxy` | `153` | `100.0` | `0` | `0 (0)` | `100.00` | `#1` | `100.00` | `100.00` | `0.00` | `0.00` | `0.00` | `100.00` | `100.00` | `100.00` |
| `#2` | `v02_httpd` | `httpd:latest` | `web_proxy` | `113` | `100.0` | `0` | `0 (0)` | `100.00` | `#2` | `100.00` | `100.00` | `0.00` | `0.00` | `0.00` | `100.00` | `100.00` | `100.00` |
| `#3` | `v05_haproxy` | `haproxy:latest` | `web_proxy` | `84` | `100.0` | `0` | `0 (0)` | `100.00` | `#3` | `100.00` | `100.00` | `0.00` | `0.00` | `0.00` | `100.00` | `100.00` | `100.00` |
| `#4` | `v10_redis` | `redis:latest` | `databases` | `79` | `100.0` | `0` | `0 (0)` | `100.00` | `#4` | `100.00` | `100.00` | `0.00` | `0.00` | `0.00` | `100.00` | `100.00` | `100.00` |
| `#5` | `v13_memcached` | `memcached:latest` | `infra_observability` | `83` | `100.0` | `0` | `0 (0)` | `100.00` | `#5` | `100.00` | `100.00` | `0.00` | `0.00` | `0.00` | `100.00` | `100.00` | `100.00` |
| `#6` | `v20_php_fpm` | `php:8.3-fpm` | `language_runtimes` | `181` | `100.0` | `2` | `6 (0)` | `60.05` | `#7` | `15.00` | `95.71` | `0.49` | `2.94` | `0.86` | `50.28` | `97.91` | `80.86` |
| `#7` | `v06_postgres` | `postgres:latest` | `databases` | `152` | `100.0` | `2` | `8 (0)` | `53.85` | `#8` | `22.62` | `94.86` | `0.50` | `3.62` | `1.03` | `45.57` | `97.66` | `78.46` |
| `#8` | `v16_python_slim` | `python:3.12-slim` | `language_runtimes` | `90` | `100.0` | `2` | `11 (0)` | `53.10` | `#9` | `42.45` | `93.86` | `0.60` | `3.83` | `1.70` | `43.17` | `96.45` | `78.85` |
| `#9` | `v12_nats` | `nats:latest` | `infra_observability` | `11` | `100.0` | `1` | `1 (0)` | `92.22` | `#6` | `19.00` | `90.97` | `0.92` | `2.02` | `6.10` | `65.51` | `89.21` | `91.19` |
| `#10` | `v04_traefik` | `traefik:latest` | `web_proxy` | `387` | `93.8` | `5` | `14 (0)` | `37.72` | `#11` | `30.36` | `87.62` | `3.29` | `8.08` | `1.01` | `33.89` | `93.39` | `44.92` |
| `#11` | `v19_temurin_jre` | `eclipse-temurin:21-jre` | `language_runtimes` | `153` | `98.69` | `1` | `45 (0)` | `4.79` | `#17` | `32.47` | `85.20` | `4.45` | `9.84` | `0.52` | `29.15` | `92.37` | `41.60` |
| `#12` | `v03_caddy` | `caddy:latest` | `web_proxy` | `181` | `94.48` | `5` | `14 (0)` | `37.72` | `#10` | `30.36` | `85.07` | `3.75` | `9.09` | `2.09` | `30.42` | `91.01` | `44.92` |
| `#13` | `v14_grafana` | `grafana/grafana:latest` | `infra_observability` | `785` | `93.5` | `20` | `22 (0)` | `21.81` | `#14` | `30.77` | `84.62` | `3.61` | `9.83` | `1.94` | `28.66` | `91.46` | `37.06` |
| `#14` | `v11_rabbitmq` | `rabbitmq:latest` | `infra_observability` | `107` | `98.13` | `1` | `45 (0)` | `4.79` | `#16` | `32.47` | `84.04` | `4.76` | `10.46` | `0.73` | `28.04` | `91.54` | `41.60` |
| `#15` | `v15_prometheus` | `prom/prometheus:latest` | `infra_observability` | `244` | `92.62` | `7` | `20 (0)` | `26.05` | `#12` | `32.75` | `82.85` | `4.20` | `10.79` | `2.17` | `26.97` | `90.21` | `38.59` |
| `#16` | `v08_mariadb` | `mariadb:latest` | `databases` | `166` | `98.8` | `2` | `50 (0)` | `3.04` | `#19` | `30.12` | `82.83` | `4.78` | `11.45` | `0.94` | `26.52` | `91.20` | `37.42` |
| `#17` | `v17_node_slim` | `node:20-slim` | `language_runtimes` | `282` | `100.0` | `7` | `20 (0)` | `23.93` | `#13` | `28.50` | `77.41` | `14.18` | `6.52` | `1.89` | `34.63` | `75.28` | `20.29` |
| `#18` | `v09_mongo` | `mongo:latest` | `databases` | `176` | `98.86` | `4` | `55 (0)` | `2.35` | `#20` | `31.80` | `77.26` | `6.57` | `14.43` | `1.74` | `22.82` | `87.22` | `27.64` |
| `#19` | `v18_golang_alpine` | `golang:1.22-alpine` | `language_runtimes` | `38` | `50.0` | `4` | `47 (0)` | `4.22` | `#18` | `32.64` | `69.13` | `4.31` | `19.69` | `6.87` | `14.48` | `82.80` | `41.01` |
| `#20` | `v07_mysql` | `mysql:latest` | `databases` | `149` | `100.0` | `5` | `39 (0)` | `7.51` | `#15` | `33.62` | `52.16` | `24.88` | `20.44` | `2.51` | `19.73` | `57.86` | `1.54` |

### 3.2. Chi tiết 5 vendor đạt `100.00` điểm (`0` CVE khớp) và Top 5 CVE của 15 vendor còn lại

#### A. Nhóm 5 vendor sạch (`0` CVE khớp — nền gói chủ đạo từ `artifacts/data_quality_report.json`)
- **`#1 v01_nginx` (`nginx:latest`):** Gói `deb: 152`, `java-archive: 1` (tổng `153`, hệ nền Debian Linux `amd64`).
- **`#2 v02_httpd` (`httpd:latest`):** Gói `deb: 112`, `binary: 1` (tổng `113`, hệ nền Debian Linux `amd64`).
- **`#3 v05_haproxy` (`haproxy:latest`):** Gói `deb: 83`, `binary: 1` (tổng `84`, hệ nền Debian Linux `amd64`).
- **`#4 v10_redis` (`redis:latest`):** Gói `deb: 78`, `binary: 1` (tổng `79`, hệ nền Debian Linux `amd64`).
- **`#5 v13_memcached` (`memcached:latest`):** Gói `deb: 82`, `binary: 1` (tổng `83`, hệ nền Debian Linux `amd64`).

#### B. Top 5 CVE đóng góp rủi ro của 15 vendor có lỗ hổng (`data/derived/vendor_top5_cves.csv`)

- **`#6 v20_php_fpm` (`php:8.3-fpm`, 6 CVEs):**
  1. `CVE-2024-56406` | CVSS `8.4` | EPSS `0.00536` | `602.24` ngày | `perl@5.40.1-6+deb13u1` | `-0.8175`
  2. `CVE-2026-4176` | CVSS `9.8` | EPSS `0.00809` | `251.95` ngày | `perl@5.40.1-6+deb13u1` | `-0.6735`
  3. `CVE-2023-24056` | CVSS `5.5` | EPSS `0.00582` | `1414.66` ngày | `pkgconf@1.8.1-4` | `-0.6432`
  4. `CVE-2026-8376` | CVSS `9.8` | EPSS `0.00643` | `194.82` ngày | `perl@5.40.1-6+deb13u1` | `-0.5518`
  5. `CVE-2026-13221` | CVSS `9.1` | EPSS `0.00536` | `146.11` ngày | `perl@5.40.1-6+deb13u1` | `-0.4113`
- **`#7 v06_postgres` (`postgres:latest`, 8 CVEs):**
  1. `CVE-2024-56406` | CVSS `8.4` | EPSS `0.00536` | `602.24` ngày | `perl@5.40.1-6+deb13u1` | `-0.8377`
  2. `CVE-2026-4176` | CVSS `9.8` | EPSS `0.00809` | `251.95` ngày | `perl@5.40.1-6+deb13u1` | `-0.6909`
  3. `CVE-2026-8376` | CVSS `9.8` | EPSS `0.00643` | `194.82` ngày | `perl@5.40.1-6+deb13u1` | `-0.566`
  4. `CVE-2025-68973` | CVSS `7.0` | EPSS `0.00163` | `343.11` ngày | `gnupg@2.4.7-21+deb13u1` | `-0.4912`
  5. `CVE-2025-30258` | CVSS `4.7` | EPSS `0.00196` | `626.99` ngày | `gnupg@2.4.7-21+deb13u1` | `-0.4426`
- **`#8 v16_python_slim` (`python:3.12-slim`, 11 CVEs):**
  1. `CVE-2026-3644` | CVSS `7.5` | EPSS `0.00543` | `265.07` ngày | `python@3.12.16` | `-0.5612`
  2. `CVE-2025-12084` | CVSS `5.3` | EPSS `0.00856` | `368.03` ngày | `python@3.12.16` | `-0.5115`
  3. `CVE-2026-7210` | CVSS `7.5` | EPSS `0.00672` | `209.07` ngày | `python@3.12.16` | `-0.5072`
  4. `CVE-2026-3087` | CVSS `7.5` | EPSS `0.00527` | `222.95` ngày | `python@3.12.16` | `-0.5035`
  5. `CVE-2025-12781` | CVSS `5.3` | EPSS `0.00859` | `318.99` ngày | `python@3.12.16` | `-0.477`
- **`#9 v12_nats` (`nats:latest`, 1 CVE):**
  1. `CVE-2017-3204` | CVSS `8.1` | EPSS `0.03156` | `3533.21` ngày | `golang.org/x/crypto@v0.58.0` | `-2.9371`
- **`#10 v04_traefik` (`traefik:latest`, 14 CVEs):**
  1. `CVE-2015-5237` | CVSS `8.8` | EPSS `0.04963` | `3359.11` ngày | `google.golang.org/protobuf@v1.36.12` | `-1.5051`
  2. `CVE-2017-3204` | CVSS `8.1` | EPSS `0.03156` | `3533.21` ngày | `golang.org/x/crypto@v0.59.0` | `-1.1348`
  3. `CVE-2018-17075` | CVSS `7.5` | EPSS `0.02774` | `3003.73` ngày | `golang.org/x/net@v0.63.0` | `-1.0016`
  4. `CVE-2018-17143` | CVSS `7.5` | EPSS `0.02772` | `3002.23` ngày | `golang.org/x/net@v0.63.0` | `-1.0013`
  5. `CVE-2018-17846` | CVSS `7.5` | EPSS `0.02515` | `2988.48` ngày | `golang.org/x/net@v0.63.0` | `-0.9683`
- **`#11 v19_temurin_jre` (`eclipse-temurin:21-jre`, 45 CVEs):**
  1. `CVE-2026-45447` | CVSS `8.8` | EPSS `0.04002` | `180.11` ngày | `openssl@3.5.5-1ubuntu3.7` | `-0.9763`
  2. `CVE-2026-34182` | CVSS `9.1` | EPSS `0.01057` | `180.11` ngày | `openssl@3.5.5-1ubuntu3.7` | `-0.5239`
  3. `CVE-2026-31789` | CVSS `9.8` | EPSS `0.00272` | `242.91` ngày | `openssl@3.5.5-1ubuntu3.7` | `-0.5188`
  4. `CVE-2026-28387` | CVSS `8.1` | EPSS `0.00746` | `242.91` ngày | `openssl@3.5.5-1ubuntu3.7` | `-0.4995`
  5. `CVE-2026-31790` | CVSS `7.5` | EPSS `0.00994` | `242.91` ngày | `openssl@3.5.5-1ubuntu3.7` | `-0.4967`
- **`#12 v03_caddy` (`caddy:latest`, 14 CVEs):**
  1. `CVE-2015-5237` | CVSS `8.8` | EPSS `0.04963` | `3359.11` ngày | `google.golang.org/protobuf@v1.36.12` | `-1.7021`
  2. `CVE-2017-3204` | CVSS `8.1` | EPSS `0.03156` | `3533.21` ngày | `golang.org/x/crypto@v0.57.0` | `-1.2818`
  3. `CVE-2018-17075` | CVSS `7.5` | EPSS `0.02774` | `3003.73` ngày | `golang.org/x/net@v0.60.0` | `-1.1309`
  4. `CVE-2018-17143` | CVSS `7.5` | EPSS `0.02772` | `3002.23` ngày | `golang.org/x/net@v0.60.0` | `-1.1306`
  5. `CVE-2018-17846` | CVSS `7.5` | EPSS `0.02515` | `2988.48` ngày | `golang.org/x/net@v0.60.0` | `-1.0931`
- **`#13 v14_grafana` (`grafana/grafana:latest`, 22 CVEs):**
  1. `CVE-2015-5237` | CVSS `8.8` | EPSS `0.04963` | `3359.11` ngày | `google.golang.org/protobuf@v1.36.12` | `-1.3191`
  2. `CVE-2017-3204` | CVSS `8.1` | EPSS `0.03156` | `3533.21` ngày | `golang.org/x/crypto@v0.57.0; @v0.58.0; @v0.59.0` (`3` gói) | `-0.9919`
  3. `CVE-2018-17075` | CVSS `7.5` | EPSS `0.02774` | `3003.73` ngày | `golang.org/x/net@v0.58.0..@v0.63.0` (`5` gói) | `-0.8748`
  4. `CVE-2018-17143` | CVSS `7.5` | EPSS `0.02772` | `3002.23` ngày | `golang.org/x/net@v0.58.0..@v0.63.0` (`5` gói) | `-0.8746`
  5. `CVE-2018-17846` | CVSS `7.5` | EPSS `0.02515` | `2988.48` ngày | `golang.org/x/net@v0.58.0..@v0.63.0` (`5` gói) | `-0.8453`
- **`#14 v11_rabbitmq` (`rabbitmq:latest`, 45 CVEs):**
  1. `CVE-2026-45447` | CVSS `8.8` | EPSS `0.04002` | `180.11` ngày | `openssl@3.5.5-1ubuntu3.7` | `-1.043`
  2. `CVE-2026-34182` | CVSS `9.1` | EPSS `0.01057` | `180.11` ngày | `openssl@3.5.5-1ubuntu3.7` | `-0.5584`
  3. `CVE-2026-31789` | CVSS `9.8` | EPSS `0.00272` | `242.91` ngày | `openssl@3.5.5-1ubuntu3.7` | `-0.552`
  4. `CVE-2026-28387` | CVSS `8.1` | EPSS `0.00746` | `242.91` ngày | `openssl@3.5.5-1ubuntu3.7` | `-0.5319`
  5. `CVE-2026-31790` | CVSS `7.5` | EPSS `0.00994` | `242.91` ngày | `openssl@3.5.5-1ubuntu3.7` | `-0.5292`
- **`#15 v15_prometheus` (`prom/prometheus:latest`, 20 CVEs):**
  1. `CVE-2015-5237` | CVSS `8.8` | EPSS `0.04963` | `3359.11` ngày | `google.golang.org/protobuf@v1.36.12` | `-1.5772`
  2. `CVE-2017-3204` | CVSS `8.1` | EPSS `0.03156` | `3533.21` ngày | `golang.org/x/crypto@v0.58.0` | `-1.1848`
  3. `CVE-2018-17075` | CVSS `7.5` | EPSS `0.02774` | `3003.73` ngày | `golang.org/x/net@v0.61.0` | `-1.0446`
  4. `CVE-2018-17143` | CVSS `7.5` | EPSS `0.02772` | `3002.23` ngày | `golang.org/x/net@v0.61.0` | `-1.0443`
  5. `CVE-2018-17846` | CVSS `7.5` | EPSS `0.02515` | `2988.48` ngày | `golang.org/x/net@v0.61.0` | `-1.0091`
- **`#16 v08_mariadb` (`mariadb:latest`, 50 CVEs):**
  1. `CVE-2026-45447` | CVSS `8.8` | EPSS `0.04002` | `180.11` ngày | `openssl@3.5.5-1ubuntu3.7` | `-0.9471`
  2. `CVE-2024-56406` | CVSS `8.4` | EPSS `0.00536` | `602.24` ngày | `perl@5.40.1-7ubuntu0.4` | `-0.7239`
  3. `CVE-2026-4176` | CVSS `9.8` | EPSS `0.00809` | `251.95` ngày | `perl@5.40.1-7ubuntu0.4` | `-0.6028`
  4. `CVE-2026-34182` | CVSS `9.1` | EPSS `0.01057` | `180.11` ngày | `openssl@3.5.5-1ubuntu3.7` | `-0.5041`
  5. `CVE-2026-31789` | CVSS `9.8` | EPSS `0.00272` | `242.91` ngày | `openssl@3.5.5-1ubuntu3.7` | `-0.4962`
- **`#17 v17_node_slim` (`node:20-slim`, 20 CVEs):**
  1. `CVE-2026-111497` | CVSS `9.8` | EPSS `0.99998` | `45.24` ngày | `node@20.20.2` | `-13.433`
  2. `CVE-2025-64756` | CVSS `7.5` | EPSS `0.03493` | `384.07` ngày | `glob@10.4.2` | `-0.8512`
  3. `CVE-2026-24842` | CVSS `8.2` | EPSS `0.00608` | `312.78` ngày | `tar@6.2.1` | `-0.5149`
  4. `CVE-2026-24001` | CVSS `7.5` | EPSS `0.00616` | `318.70` ngày | `diff@5.2.0` | `-0.4767`
  5. `CVE-2026-27903` | CVSS `7.5` | EPSS `0.00638` | `283.74` ngày | `minimatch@9.0.5` | `-0.4492`
- **`#18 v09_mongo` (`mongo:latest`, 55 CVEs):**
  1. `CVE-2017-3204` | CVSS `8.1` | EPSS `0.03156` | `3533.21` ngày | `golang.org/x/crypto@v0.58.0` | `-1.1862`
  2. `CVE-2018-17075` | CVSS `7.5` | EPSS `0.02774` | `3003.73` ngày | `golang.org/x/net@v0.61.0` | `-1.0446`
  3. `CVE-2018-17143` | CVSS `7.5` | EPSS `0.02772` | `3002.23` ngày | `golang.org/x/net@v0.61.0` | `-1.0443`
  4. `CVE-2018-17846` | CVSS `7.5` | EPSS `0.02515` | `2988.48` ngày | `golang.org/x/net@v0.61.0` | `-1.0083`
  5. `CVE-2018-17142` | CVSS `7.5` | EPSS `0.02377` | `3002.23` ngày | `golang.org/x/net@v0.61.0` | `-0.9889`
- **`#19 v18_golang_alpine` (`golang:1.22-alpine`, 47 CVEs):**
  1. `CVE-2025-61726` | CVSS `7.5` | EPSS `0.02292` | `311.99` ngày | `go@1.22.12` | `-0.9007`
  2. `CVE-2025-68121` | CVSS `10.0` | EPSS `0.00902` | `304.07` ngày | `go@1.22.12` | `-0.8398`
  3. `CVE-2025-4674` | CVSS `8.6` | EPSS `0.00475` | `494.91` ngày | `go@1.22.12` | `-0.7969`
  4. `CVE-2026-33814` | CVSS `7.5` | EPSS `0.02227` | `212.99` ngày | `go@1.22.12` | `-0.7735`
  5. `CVE-2025-26519` | CVSS `7.0` | EPSS `0.00350` | `660.66` ngày | `musl@1.2.5-r8` | `-0.6982`
- **`#20 v07_mysql` (`mysql:latest`, 39 CVEs):**
  1. `CVE-2024-26256` | CVSS `7.8` | EPSS `0.87896` | `971.12` ngày | `libarchive@3.5.3-11.el9_8` | `-10.5032`
  2. `CVE-2023-48795` | CVSS `5.9` | EPSS `0.94375` | `1084.16` ngày | `libssh@0.10.4-19.el9_8` | `-8.5317`
  3. `CVE-2018-25032` | CVSS `7.5` | EPSS `0.51733` | `1717.45` ngày | `zlib@1.2.11-40.el9` | `-6.2569`
  4. `CVE-2022-37434` | CVSS `9.8` | EPSS `0.19243` | `1584.53` ngày | `zlib@1.2.11-40.el9` | `-3.509`
  5. `CVE-2023-45853` | CVSS `9.8` | EPSS `0.03448` | `1149.74` ngày | `zlib@1.2.11-40.el9` | `-1.2191`

---

## Phần 4 — So sánh giải thích 3 cặp dễ bị giảng viên hỏi vặn

1. **`v04_traefik` vs. `v03_caddy` (cùng `14 CVE`, cùng `B0 = 37.72`, H-VRS là `87.62` vs. `85.07`):**
   - Cả hai khớp đúng cùng `14` CVE Go (`raw_cvss_sum = 97.5`, `mean_patch_age_days = 2,065.53` ngày, cùng `5` gói bị ảnh hưởng, thậm chí `A3_No_Density` đều bằng `44.92`).
   - Điểm khác biệt hoàn toàn nằm ở **quy mô SBOM ($N_{\text{pkg}}$)**: `v04_traefik` có **`387` gói** ($S = \ln(388) = 5.961$) còn `v03_caddy` chỉ có **`181` gói** ($S = \ln(182) = 5.204$). Vì cùng `5` gói lỗi nên tỷ lệ mật độ $\rho_{\text{pkg}}$ của `v04_traefik` (`5/387 = 1.292%` $\rightarrow$ `Trừ Density = 1.01`) chỉ bằng chưa tới một nửa `v03_caddy` (`5/181 = 2.762%` $\rightarrow$ `Trừ Density = 2.09`); đồng thời $S(v)$ lớn hơn làm `Trừ Exploit` giảm từ `3.75` xuống `3.29` và `Trừ Patch-Age` giảm từ `9.09` xuống `8.08`, giúp `v04_traefik` cao hơn `2.55` điểm.

2. **`v19_temurin_jre` vs. `v11_rabbitmq` (cùng `45 CVE`, cùng `B0 = 4.79`, H-VRS là `85.20` vs. `84.04`):**
   - Cả hai đều chỉ bị ảnh hưởng ở **`1` gói** (`openssl@3.5.5-1ubuntu3.7`, cùng `45` CVE, `raw_cvss_sum = 303.9`, `mean_patch_age_days = 141.29` ngày, cùng `A3_No_Density = 41.60`).
   - Do `v19_temurin_jre` có **`153` gói** ($S = 5.037$, $\rho_{\text{pkg}} = 0.654\%$) lớn hơn `v11_rabbitmq` (**`107` gói**, $S = 4.682$, $\rho_{\text{pkg}} = 0.935\%$), mức trừ của `v19_temurin_jre` nhẹ hơn ở cả 3 trụ (`Exploit`: `4.45` vs. `4.76`; `Patch-Age`: `9.84` vs. `10.46`; `Density`: `0.52` vs. `0.73`), dẫn đến chênh lệch `85.20` vs. `84.04` (`+1.16` điểm).

3. **`v08_mariadb` (`50 CVE`) & `v09_mongo` (`55 CVE`) vs. `v07_mysql` (`39 CVE`) — vì sao ít CVE hơn lại bị điểm thấp nhất (`52.16` vs. `82.83` & `77.26`)?**
   - Theo `B0`, `v07_mysql` (`raw_cvss_sum = 258.9`, `B0 = 7.51`) còn cao hơn `v08_mariadb` (`349.4`, `B0 = 3.04`) và `v09_mongo` (`375.1`, `B0 = 2.35`). H-VRS đảo chiều mạnh do `v07_mysql` hội tụ cả 3 tín hiệu rủi ro thực lớn hơn:
     - **EPSS rất cao:** `v07_mysql` chứa `CVE-2024-26256` (`EPSS 0.87896`), `CVE-2023-48795` (`0.94375`) và `CVE-2018-25032` (`0.51733`), kéo **`Trừ Exploit = 24.88`**; trong khi EPSS cao nhất ở Top 5 của `v08_mariadb` và `v09_mongo` chỉ ở mức `0.04002` và `0.03156` (`Trừ Exploit` chỉ `4.78` và `6.57`).
     - **Tồn đọng lâu năm:** Tuổi trung bình CVE của `v07_mysql` là **`834.55` ngày** (`Trừ Patch-Age = 20.44`), gấp hơn `5.4×` so với `v08_mariadb` (`153.98` ngày, trừ `11.45`) và cao hơn `v09_mongo` (`519.48` ngày, trừ `14.43`).
     - **Mật độ gói ảnh hưởng:** `v07_mysql` có `5/149` gói (`3.356%`, `Trừ Density = 2.51`) cao hơn `v08_mariadb` (`2/166 = 1.205%`, `0.94`) và `v09_mongo` (`4/176 = 2.273%`, `1.74`).

---

## Phần 5 — Nguồn gốc số liệu khối thực nghiệm E3 & Ablation cuối trang

*(Nguồn: `results/metrics/phase5_evaluation_summary.json` và `data/derived/ablation_and_wilcoxon_summary.csv`.)*

### 5.1. Ý nghĩa con số `n = 300 lượt/kịch bản` và cách tính `DR_a = 8.27x`, `DR_b = 14.26x`
- **`n = 300` lượt/kịch bản:** Mỗi kịch bản tiêm (`E3a`, `E3b`, `E3c`) được chạy trên **`20` vendors × `5` random seeds (`[42, 101, 202, 303, 404]`) × `3` mức tiêm $k \in \{1, 3, 5\}$ = `300` lượt đánh giá gộp (`pooled_1_3_5`)**. Tổng 3 kịch bản là `900` lượt tiêm (lấy từ `2,272` CVE thật duy nhất trong `vuln_store.sqlite`).
- **Mức tụt điểm trung bình (`score_drop_mean`, $n=300$):**
  - `E3a` (`CVSS ≥ 8.0, EPSS < 0.01`): H-VRS tụt **`3.8450`** (`B0` tụt `10.6956`; Wilcoxon `p_holm = 3.71e-27`).
  - `E3b` (`Fresh ≤ 7d, CVSS ≥ 7.0, EPSS < 0.05`): H-VRS tụt **`2.2302`** (`B0` tụt `9.6069`; Wilcoxon `p_holm = 4.90e-32`).
  - `E3c` (`True Risk: Age ≥ 365d, CVSS ≥ 8.0, EPSS ≥ 0.50`): H-VRS tụt **`31.8019`** (`B0` tụt `11.1145`; Wilcoxon `p_holm = 7.30e-50`).
- **Công thức tỷ lệ phân tách Tín hiệu/Nhiễu (*Discrimination Ratio*):**
  $$\text{DR}_a = \frac{\Delta \text{score}_{\text{mean}}(E3c)}{\Delta \text{score}_{\text{mean}}(E3a)} = \frac{31.8019}{3.8450} \approx \mathbf{8.2710\times} \quad (\text{vs. } B_0 = \frac{11.1145}{10.6956} \approx 1.0392\times)$$
  $$\text{DR}_b = \frac{\Delta \text{score}_{\text{mean}}(E3c)}{\Delta \text{score}_{\text{mean}}(E3b)} = \frac{31.8019}{2.2302} \approx \mathbf{14.2598\times} \quad (\text{vs. } B_0 = \frac{11.1145}{9.6069} \approx 1.1569\times)$$

### 5.2. Giải thích `Lệch hạng tối đa` (`7, 7, 5, 6, 14`) trong bảng Ablation
Trong `M4_ablation_study.comparison_vs_hvrs_full`, mỗi biến thể bị lược bỏ thành phần tạo ra dịch chuyển thứ hạng tối đa (`max_abs_rank_diff`) gắn với vendor cụ thể sau:

| Biến thể | Spearman $\rho$ | Kendall $\tau$ | Lệch hạng tối đa | Vendor lệch nhiều nhất & nguyên nhân trực tiếp |
|---|---:|---:|---:|---|
| **`A1_No_EPSS`** | `0.9459` | `0.8737` | **`7`** | **`v17_node_slim`** (H-VRS `#17` `77.41` vs. A1 `#10` `34.63`): bỏ EPSS làm mất tín hiệu `CVE-2026-111497` (`EPSS = 0.99998`) nên `v17_node_slim` được đẩy lên `7` bậc. |
| **`A2_No_PatchAge`** | `0.9399` | `0.8526` | **`7`** | **`v12_nats`** (H-VRS `#9` `90.97` vs. A2 `#16` `89.21`): bỏ Patch-Age ép tái chuẩn hóa `w3_density` từ `0.20` lên `0.3077`, khuếch đại điểm trừ mật độ `1/11` của `v12_nats` làm tụt `7` bậc. |
| **`A3_No_Density`** | `0.9459` | `0.8316` | **`5`** | **`v18_golang_alpine`** (H-VRS `#19` `69.13` vs. A3 `#14` `41.01`, lệch `5` bậc do bỏ phạt mật độ `4/38`); theo sau là **`v14_grafana`** (lệch `4` bậc `#13 -> #17`, điểm sụp từ `84.62` xuống `37.06` vì mất mẫu số $\ln(786)$). |
| **`B0_CVSS_Sum`** | `0.9083` | `0.7789` | **`6`** | **`v19_temurin_jre`** (H-VRS `#11` `85.20` vs. B0 `#17` `4.79`): `B0` cộng dồn `45` CVE OpenSSL có EPSS thấp gây phạt oan nặng hơn `6` bậc. |
| **`B1_CVSS_Mean`** | `0.3835` | `0.2316` | **`14`** | **`v20_php_fpm`** (H-VRS `#6` `95.71` vs. B1 `#20` `15.00`): chỉ có `6` CVE (nhưng chứa các CVE Perl CVSS cao `8.4–9.8`, `mean CVSS = 8.50`) khiến trung bình cộng dìm xuống bét bảng `#20` dù EPSS rất thấp (`0.005–0.008`). |
