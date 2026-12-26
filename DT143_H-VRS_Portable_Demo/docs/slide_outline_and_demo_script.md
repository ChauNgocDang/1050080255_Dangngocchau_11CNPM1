# Khung Slide Bảo vệ (14 Slides) & Kịch bản Quay Video Demo — DT143 (H-VRS)

---

## Phần A: Khung Nội dung 14 Slides Thuyết trình

### Slide 1 — Tiêu đề & Tổng quan Đề tài
- **Tiêu đề:** DT143 — Mô hình Chấm điểm Bảo mật Nhà cung cấp Đa chỉ số Phân cấp (**H-VRS**)
- **Nội dung:** Bài toán đánh giá rủi ro chuỗi cung ứng phần mềm; Kế thừa có chọn lọc từ *Liu et al. (2025)* (`DOI: 10.1093/cybsec/tyaf020`); Thành viên / Giảng viên hướng dẫn.

### Slide 2 — Bối cảnh & Hạn chế của Bài báo Nền tảng (`tyaf020`)
- Mô hình CSMS 36 quy trình (6 Strategic – 11 Tactical – 19 Operational) & CSMPA v1.0.
- 6 hạn chế rút ra từ PDF: tự khai báo qua bảng hỏi, thiếu công thức/thực nghiệm định lượng trong bài chính, thiếu EPSS/Patch-Age, không chuẩn hóa quy mô, trọng số gán tay, chu kỳ kiểm toán 6–12 tháng.
- **Ảnh gắn:** `evidence/screenshots/P0_02_replication_summary.png`

### Slide 3 — Vấn đề Thực tiễn: Phạt sai (*False Penalization*) & Thiên lệch Kích thước
- Nếu chỉ dùng CVSS (Baseline): `91.87%` (`165,063 / 179,665`) CVE High/Critical có `EPSS < 0.05` (và `62.26%` có `EPSS < 0.01`).
- Chênh lệch kích thước SBOM tới `71.36×` (`v12_nats`: 11 gói vs `v14_grafana`: 785 gói).
- **Biểu đồ gắn:** `evidence/charts/P2_C01_cvss_epss_imbalance.png`

### Slide 4 — Câu hỏi Nghiên cứu (RQ1–RQ3) & Giả thuyết (H1–H3)
- **RQ1 / H1:** Giảm phạt sai khi kết hợp `CVSS × EPSS`, `Patch-Age` và chuẩn hóa kích thước $\ln(1+N_{\text{pkg}})$.
- **RQ2 / H2:** Độ ổn định xếp hạng ($\rho \ge 0.85, \tau \ge 0.75$) & giải thích cộng tính (`err < 1e-6`).
- **RQ3 / H3:** Đóng góp từng trụ cột qua nghiên cứu cắt bỏ (*Ablation*).

### Slide 5 — Tập Dữ liệu Thực chứng & Chống Rò rỉ (`Phase 1`)
- `349,188` active CVEs (NVD JSON 2.0 2015–2026, khớp `.meta` SHA-256), `419,895` EPSS (`v2026.06.15`).
- `20` Docker images chia `4` nhóm, khóa SHA-256, `3,614` gói SBOM (`anchore/syft:v1.57.2`, phủ CPE `96.4%`).
- Khóa chống leakage: `T_assessment = 2026-12-06T20:01:32Z` (`0` CVE tương lai).
- **Biểu đồ/Ảnh gắn:** `evidence/charts/P2_C03_temporal_leakage_audit.png`, `evidence/screenshots/P1_02_sbom_20_vendors.png`

### Slide 6 — Mô hình Đe dọa & Ranh giới Tin cậy (*Threat Model*)
- Kiến trúc 4 Trust Zones (Untrusted Input $\rightarrow$ Semi-Trusted Feeds $\rightarrow$ Trusted Core $\rightarrow$ Audit Outputs).
- 10 mối đe dọa STRIDE (`T-01`..`T-10`) ánh xạ 1-1 tới 10 ca negative test tự động.
- **Ảnh gắn:** `evidence/screenshots/P2_02_threat_model_trust_boundary.png`

### Slide 7 — Đặc tả Toán học H-VRS (Khóa trước tại Phase 2)
- $\text{H-VRS}(v) = 100 \times (1 - [0.45 D_{\text{exploit}} + 0.35 D_{\text{patch}} + 0.20 D_{\text{density}}])$.
- Chuẩn hóa logarit $S(v) = \ln(1 + \max(N_{\text{pkg}}, 1))$, $\tau = 365\text{d}$, chính sách phòng thủ không gán `0` im lặng.
- **Ảnh gắn:** `evidence/screenshots/P2_03_hvrs_design_and_criteria.png`

### Slide 8 — Kiến trúc Pipeline & Kiểm thử Tự động (`Phase 3`)
- 7+ module `src/` tách lớp, CLI `run-pipeline` / `serve-demo` / `reproduce-all`.
- `29/29` ca `pytest` pass (`12` unit, `2` integration, `10` negative tests, `5` API tests).
- **Ảnh gắn:** `evidence/screenshots/P3_01_pipeline_architecture_modules.png`, `evidence/screenshots/P3_02_pytest_suite_pass.png`

### Slide 9 — Kết quả Xếp hạng 20 Vendors & Giải thích Cộng tính (`M3`)
- So sánh dịch chuyển thứ hạng `B0_CVSS_Sum` vs `H-VRS` (ví dụ `v19_temurin_jre` `+6`, `v07_mysql` `-5`, `v12_nats` `-3`).
- Sai số phân rã cộng tính lớn nhất = `7.11e-15`; tỷ trọng trung bình: `Patch-Age 55.8%`, `Exploit 31.7%`, `Density 12.5%`.
- **Biểu đồ gắn:** `evidence/charts/P5_C01_ranking_comparison_and_explainability.png`

### Slide 10 — Kiểm định Phạt sai & Tỷ lệ Tín hiệu/Nhiễu (`M2`)
- `900` lượt tiêm CVE thật (`50,844` E3a, `1,444` E3b, `1,801` E3c).
- Wilcoxon `p_holm`: `3.71e-27` (E3a), `4.90e-32` (E3b), `7.30e-50` (E3c).
- Discrimination Ratio: **`8.27×`** (`DR_a`) & **`14.26×`** (`DR_b`) so với `1.04×` / `1.16×` của `B0`.
- **Biểu đồ gắn:** `evidence/charts/P5_C02_false_penalization_vs_true_risk.png`

### Slide 11 — Độ ổn định Xếp hạng (`M1`) & Ablation Study (`M4`)
- `450` lượt nhiễu qua 5 seeds: $\rho = 0.9982$ (E2a), `0.9838` (E2b), `0.9992` (E2c).
- Ablation chứng minh tính không thể thay thế của từng trụ (`A1` dịch `v17_node_slim` 7 bậc; `A2` dịch `v12_nats` 7 bậc; `A3` đánh sập `v14_grafana` xuống `37.06`).
- **Biểu đồ gắn:** `evidence/charts/P5_C03_stability_and_ablation.png`

### Slide 12 — Chi phí Tính toán & Tái lập (`M5` & `Phase 4`)
- `20` vendors chạy end-to-end trong `5.98 ± 0.31s`, `167.6 MB` RSS; hồi quy `313.9 ms/vendor` ($R^2 = 0.9416$).
- Kiểm chứng tất định bit-for-bit `seed=42`: `max_abs_diff = 0.0`; Clean-Room Test pass 100%.
- **Biểu đồ gắn:** `evidence/charts/P5_C04_scalability_cost_curve.png`

### Slide 13 — Phân tích Lỗi, Giới hạn & Ánh xạ Trung thực `tyaf020`
- Case studies (`v19_temurin_jre`, `v07_mysql`, `v12_nats` micro-image edge case, `v18_golang_alpine` 50% CPE).
- 5 giới hạn khách quan (OS distro backporting, CPE coverage, `CVE.published` proxy) & **Non-Overclaim Statement**.
- **Ảnh gắn:** `evidence/screenshots/P5_02_ablation_and_error_cases.png`, `evidence/screenshots/P5_03_paper_mapping_table.png`

### Slide 14 — Web Demo & Hướng Phát triển
- Demo FastAPI (`serve-demo`) + What-If Simulator read-only.
- Hướng mở rộng: Tích hợp PURL + OSV.dev & OVAL distro advisories (Debian/RedHat/Alpine), làm mượt Laplace cho micro-image.
- **Ảnh gắn:** `evidence/screenshots/P6_01_demo_dashboard_overview.png`

---

## Phần B: Kịch bản Quay Video Demo (3–4 Phút)

| Mốc thời gian | Thao tác trên màn hình | Lời thuyết minh gợi ý (ngắn gọn) |
|---|---|---|
| **0:00 – 0:30** | Mở terminal tại thư mục gốc, chạy `.\.venv\Scripts\pytest.exe -q` và `.\.venv\Scripts\python.exe -m src.cli run-pipeline` | *"Đây là hệ thống DT143 H-VRS. Toàn bộ pipeline gồm 29 ca kiểm thử (unit, integration, 10 negative tests theo Threat Model và API tests) pass 100%, và chấm điểm trọn 20 Docker vendors thật từ SQLite + SBOM chỉ mất khoảng 5–6 giây với sai số giải thích ~7e-15."* |
| **0:30 – 1:05** | Chạy `.\.venv\Scripts\python.exe -m src.cli serve-demo` và mở trình duyệt `http://127.0.0.1:8000` | *"Khởi chạy Web Dashboard FastAPI. Hàng KPI trên cùng tổng hợp số liệu thực chứng từ Phase 5: tỷ lệ phân tách tín hiệu/nhiễu DR_a = 8.27×, DR_b = 14.26×, độ ổn định Spearman 0.998 và config lock SHA-256 cố định từ Phase 2."* |
| **1:05 – 2:00** | Lọc theo nhóm (`databases`, `language_runtimes`), click chọn **`v19_temurin_jre`** rồi click **`v07_mysql`** | *"Khi lọc và sắp xếp, có thể thấy v19_temurin_jre tăng +6 bậc từ #17 ở Baseline B0 (4.79 điểm) lên #11 ở H-VRS (85.20 điểm) do 45 CVE OpenSSL có EPSS rất thấp. Ngược lại, v07_mysql bị kéo xuống #20 (52.16 điểm) vì bảng Top-5 CVE chỉ rõ CVE-2024-26256 (EPSS 0.879) và CVE-2023-48795 (EPSS 0.944) tồn đọng hơn 970–1,084 ngày."* |
| **2:00 – 2:40** | Click **`v18_golang_alpine`** và **`v12_nats`** để chỉ các huy hiệu cảnh báo minh bạch | *"Hệ thống cũng minh bạch hiển thị cảnh báo Low CPE Coverage 50% ở v18_golang_alpine và nhãn Micro-Image (11 gói) ở v12_nats để người ra quyết định không bị đánh lừa bởi điểm mù dữ liệu."* |
| **2:40 – 3:30** | Kéo thanh trượt **Interactive What-If Weight Simulator** (ví dụ tăng `w1` lên `0.70`, giảm `w3` xuống `0.10`), xem cột `What-If` cập nhật tức thời, rồi bấm **Reset to Locked Phase 2**; chỉ bảng Stress Test & Ablation ở dưới | *"Thanh trượt What-If cho phép kiểm tra độ nhạy trọng số trực tiếp trên bộ nhớ (read-only) mà không thay đổi file cấu hình đã khóa. Cuối trang hiển thị đối chứng Stress Test (Wilcoxon p_holm < 5e-27) và bảng Ablation A1–A3."* |
