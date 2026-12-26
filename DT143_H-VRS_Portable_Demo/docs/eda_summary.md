# Báo cáo Phân tích Khám phá Dữ liệu (EDA) Phase 2 — Đồ án DT143 (H-VRS)

- **Mốc chống rò rỉ dữ liệu (`T_assessment`):** `2026-12-06T20:01:32.427176+00:00`
- **Nguồn truy vấn trực tiếp:** `data/processed/vuln_store.sqlite` & `data/processed/sbom_packages.parquet`

## 1. Mất cân bằng lớp CVSS, độ lệch EPSS & Vùng rủi ro Phạt sai (*False Penalization*)

- Trên tổng số **349,188** CVE hợp lệ, phân bố mức độ nghiêm trọng gồm: **Critical (9.0-10.0)**: 45,297 (12.972%), **High (7.0-8.9)**: 134,368 (38.48%), **Medium (4.0-6.9)**: 144,748 (41.453%), **Low (0.0-3.9)**: 9,003 (2.578%), **Missing**: 15,772 (4.517%).
- Phân bố **EPSS lệch đuôi phải rất mạnh** (*heavy-tailed*): p50 = `0.00484`, p75 = `0.01079`, p90 = `0.025103`, p95 = `0.05159`, p99 = `0.448908`, max = `0.99999`. Có tới **72.966%** CVE có `EPSS < 0.01` và **94.871%** có `EPSS < 0.05`; chỉ **3.091%** có `EPSS ≥ 0.10`.
- **Vùng rủi ro Phạt sai (`CVSS ≥ 7.0` & `EPSS < 0.05`):** Có **165,063** CVE trên tổng số **179,665** CVE High/Critical (**91.873%** nhóm High/Critical, tức **49.507%** toàn bộ CVE có điểm CVSS) rơi vào vùng xác suất khai thác thấp nhưng bị phạt nặng nếu chỉ dùng Baseline CVSS. Tỷ lệ với ngưỡng chặt hơn (`CVSS ≥ 7.0 & EPSS < 0.01`) lên tới **62.258%** (111,855 CVE).

## 2. Dữ liệu khuyết thiếu CVSS & Khoảng trống phủ CPE

| Năm | Tổng CVE hợp lệ | Thiếu CVSS | Tỷ lệ thiếu (%) |
|---:|---:|---:|---:|
| 2015 | 5,565 | 0 | 0.0% |
| 2016 | 6,319 | 0 | 0.0% |
| 2017 | 14,200 | 0 | 0.0% |
| 2018 | 16,190 | 0 | 0.0% |
| 2019 | 16,614 | 0 | 0.0% |
| 2020 | 17,631 | 0 | 0.0% |
| 2021 | 20,105 | 0 | 0.0% |
| 2022 | 25,006 | 2 | 0.008% |
| 2023 | 28,667 | 1 | 0.003% |
| 2024 | 39,944 | 324 | 0.811% |
| 2025 | 47,966 | 2,632 | 5.487% |
| 2026 | 110,981 | 12,813 | 11.545% |

- **Khoảng trống CPE trên 20 SBOMs:** Có **130 / 3,614** gói (**3.6%**) không có CPE, phân bố chủ yếu ở `go-module` (130 gói) và `binary` (0 gói). Điển hình là `v18_golang_alpine` (19/38 gói không có CPE = 50.0% phủ CPE) do Syft liệt kê các module công cụ chuẩn nội bộ của Go (`cmd/asm`, `cmd/compile`, `cmd/go`,...) vốn không có mã CPE riêng trên NVD.

## 3. Kiểm định Rò rỉ Thời gian (`Temporal Leakage`) & Cửa sổ Phơi nhiễm

- Số lượng CVE có `published > T_assessment`: **0** (xác nhận **0 temporal leakage**).
- Độ tuổi phơi nhiễm (`T_assessment - published`): min = `0.57` ngày, p25 = `208.07`, **median = `846.27`**, mean = `1209.92`, p75 = `1959.95`, max = `4351.0` ngày. Tỷ lệ CVE trong vòng `≤ 180 ngày` chiếm **23.082%** và `≤ 365 ngày` chiếm **33.134%** — là cơ sở thực nghiệm độc lập để khóa hằng số suy giảm thời gian $\tau = 365$ ngày trong Phase 2.

## 4. Độ lệch Kích thước Vendor & Hệ sinh thái (20 Docker Images)

- Quy mô gói sau loại trùng biến thiên rất mạnh: nhỏ nhất là `v12_nats` (**11** gói), lớn nhất là `v14_grafana` (**785** gói) $\rightarrow$ **tỷ lệ chênh lệch 71.36×** (mean = `180.7`, median = `152.5`, std = `165.79`). Đây là bằng chứng trực tiếp cho thấy cần chuẩn hóa mật độ $\ln(1 + N_{\text{pkg}})$ thay vì cộng dồn thô như `B0_CVSS_Sum`.

## 5. Khảo sát Khớp khóa CPE (Dry-run Match Coverage Probe)

- Tổng cặp `(cpe_vendor, cpe_product)` duy nhất từ SBOM: **5,134**; tỷ lệ khớp ít nhất một dòng trong `cve_cpe_matches` là **88** cặp (**1.71%**), tương ứng **193/3,484** gói có CPE (**5.54%**) có ứng viên CVE ở cấp khóa `(vendor, product)`.
- **Cảnh báo kỹ thuật cho Phase 3:** Tỷ lệ khớp khóa ở mức `(vendor, product)` cho biết vùng tìm kiếm ứng viên hợp lệ, nhưng việc quy kết lỗ hổng thực tế bắt buộc phải lọc theo điều kiện phiên bản (`versionStart/End`) và ghi nhận giới hạn *OS distro backporting* (các gói `deb`/`rpm`/`apk` có thể mang bản vá của nhà phân phối mà không nâng số phiên bản upstream trong CPE).
