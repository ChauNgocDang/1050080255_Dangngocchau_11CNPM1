# DT143 — Multi-Metric Vendor Security Score (H-VRS)

Mô hình chấm điểm bảo mật nhà cung cấp phần mềm đa chỉ số phân cấp (**Hierarchical Vendor Risk Scoring — H-VRS**) kết hợp bằng chứng từ **SBOM (`anchore/syft`)**, **NIST NVD JSON 2.0**, **FIRST EPSS** và **Time-Decayed Patch-Age**, kế thừa có chọn lọc tư duy phân cấp từ bài báo *Liu et al. (2025)* (*Journal of Cybersecurity*, DOI: `10.1093/cybsec/tyaf020`).

---

## 1. Tóm tắt Kết quả Nổi bật & Tuyên bố Phạm vi

- **Quy mô dữ liệu thực chứng:** `349,188` CVE hợp lệ từ NIST NVD JSON 2.0 (2015–2026; loại `16,467` CVE `REJECTED`), `419,895` điểm FIRST EPSS (`v2026.06.15`), `3,614` gói phần mềm sau loại trùng từ `20` public Docker images (`anchore/syft:v1.57.2`, phủ CPE `96.4%`), khóa chống rò rỉ thời gian tại `T_assessment = 2026-12-06T20:01:32.427176+00:00`.
- **Giảm Phạt sai & Phân tách Tín hiệu/Nhiễu (900 lượt tiêm CVE thật E3):**
  - `E3a` (`CVSS ≥ 8.0, EPSS < 0.01`): H-VRS giảm điểm tụt trung bình xuống `3.85` điểm so với `10.70` ở `B0_CVSS_Sum` (Wilcoxon `p_holm = 3.71e-27`, `r_rb = -0.732`).
  - `E3b` (`Fresh ≤ 7d, EPSS < 0.05`): H-VRS giảm điểm tụt trung bình xuống `2.23` điểm so với `9.61` ở `B0_CVSS_Sum` (`p_holm = 4.90e-32`, `r_rb = -0.798`).
  - `E3c` (`True High Risk: Age ≥ 365d, EPSS ≥ 0.50`): H-VRS phạt dứt khoát `31.80` điểm (`p_holm = 7.30e-50`, `r_rb = +1.000`).
  - **Tỷ lệ phân tách Tín hiệu/Nhiễu:** $\text{DR}_a = 8.27\times$ (`95% CI: [7.40, 9.24]`) và $\text{DR}_b = 14.26\times$ (`95% CI: [12.51, 16.25]`), vượt xa `B0_CVSS_Sum` (`1.04×` và `1.16×`).
- **Độ ổn định & Giải thích:**
  - Qua 450 lượt nhiễu (5 seeds `[42, 101, 202, 303, 404]`): Spearman $\rho = 0.9982$ (`E2a`), `0.9838` (`E2b`), `0.9992` (`E2c`), vượt ngưỡng `0.85`.
  - Sai số phân rã cộng tính lớn nhất across 20 vendors: `7.11e-15` (`< 1e-6`), chạy trọn 20 vendors trong `5.98s` (`RSS max = 167.61 MB`).
- **Tuyên bố trung thực (Non-Overclaim Statement):** DT143 **không** tuyên bố vượt trội trực tiếp mô hình quản trị tổ chức CSMPA của `tyaf020` vì hai nghiên cứu khác đơn vị đánh giá (chương trình quản trị doanh nghiệp qua khảo sát Delphi vs. rủi ro kỹ thuật sản phẩm phần mềm qua SBOM/NVD/EPSS). Các kiểm định thống kê đánh giá trực tiếp H-VRS so với các Baseline đơn chỉ số (`B0_CVSS_Sum`, `B1_CVSS_Mean`) và Ablation (`A1`–`A3`) trên cùng dữ liệu thật.

---

## 2. Yêu cầu Hệ thống & Khóa Môi trường

- **Hệ điều hành & Phần cứng tham chiếu:** Windows 11 AMD64 (hoặc Linux/macOS tương thích Python 3.12+), 14 physical / 20 logical cores, 31.71 GB RAM (xem [`artifacts/env_snapshot.json`](artifacts/env_snapshot.json)).
- **Python:** `3.12.3` trong virtual environment `.venv`, khóa toàn bộ gói trong [`requirements.txt`](requirements.txt).
- **Docker & Syft:** Docker Engine `29.0.1`, quét SBOM qua container khóa SHA-256 `anchore/syft:v1.57.2` (`anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a`) ghi tại [`configs/tools_lock.json`](configs/tools_lock.json).

---

## 3. Hướng dẫn Cài đặt & Chạy Tái lập Từ đầu

### Bước 1: Tạo môi trường ảo & cài thư viện
```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
```

### Bước 2: Chạy tái lập toàn bộ (2 Chế độ)
- **Chế độ nhanh (Từ kho SQLite/Parquet đã chuẩn hóa & kiểm chứng SHA-256):**
  ```powershell
  .\.venv\Scripts\python.exe -m src.cli reproduce-all
  ```
  *(Thực thi tuần tự: `run-pipeline` $\rightarrow$ `run_experiments.py` $\rightarrow$ `evaluate_metrics.py` $\rightarrow$ `pytest -v`)*

- **Chế độ đầy đủ (Tải mới NVD 2.0, FIRST EPSS, quét lại 20 Docker images bằng Syft & xây lại SQLite):**
  *(Yêu cầu Docker Desktop đang chạy và kết nối Internet)*
  ```powershell
  .\.venv\Scripts\python.exe -m src.cli reproduce-all --full-fetch
  ```

### Bước 3: Chạy riêng Pipeline, Kiểm thử & Khởi động Web Demo
```powershell
# Chạy chấm điểm 20 vendors đơn lẻ
.\.venv\Scripts\python.exe -m src.cli run-pipeline

# Chạy toàn bộ test suite (Unit + Integration + 10 Negative Security Tests + Demo API Tests)
.\.venv\Scripts\pytest.exe -v --tb=short

# Khởi chạy Web Demo Dashboard tương tác tại http://127.0.0.1:8000
.\.venv\Scripts\python.exe -m src.cli serve-demo --host 127.0.0.1 --port 8000
```

---

## 4. Cấu trúc Thư mục & Tài liệu Trọng tâm

| Đường dẫn | Vai trò |
|---|---|
| `configs/` | Khóa tham số `scoring_config.json`, `vendors_lock.json`, `tools_lock.json`, `experiment_matrix.yaml` và JSON Schemas |
| `src/` | Mã nguồn lõi sạch tách lớp (`config_loader`, `sbom_loader`, `version_matcher`, `cve_enrichment`, `patch_age`, `scoring`, `pipeline`, `cli`, `demo_app`) |
| `tests/` | Bộ kiểm thử `pytest`: Unit, Integration, 10 Negative Security Tests (`T-01`..`T-10`) và FastAPI Demo Tests |
| `scripts/` | Các script thu thập dữ liệu, EDA, thực nghiệm E1–E4, đánh giá M1–M5, kiểm toán vệ sinh, clean-room, đóng gói & QA từng phase |
| `data/` | `manifest.json` (SHA-256), `sboms/` (20 `syft-json`), `processed/` (SQLite + Parquet), `derived/` (CSV tóm tắt mở bằng Excel) |
| `results/` | `raw/` (100% lượt chạy E1–E4 + kiểm định tất định `seed=42`) & `metrics/phase5_evaluation_summary.json` |
| `docs/` | Tài liệu học thuật: [`replication_sheet.md`](docs/replication_sheet.md), [`research_scope.md`](docs/research_scope.md), [`threat_model.md`](docs/threat_model.md), [`design_spec.md`](docs/design_spec.md), [`error_analysis_and_limitations.md`](docs/error_analysis_and_limitations.md), [`paper_mapping.md`](docs/paper_mapping.md), [`report_data_pack.md`](docs/report_data_pack.md), [`slide_outline_and_demo_script.md`](docs/slide_outline_and_demo_script.md) |
| `evidence/` | Toàn bộ biểu đồ `300 DPI` (`charts/`), ảnh chụp kiểm chứng (`screenshots/`), nhật ký QA (`qa_logs/`) và chỉ mục [`EVIDENCE_INDEX.md`](evidence/EVIDENCE_INDEX.md) |
| `dist/` | Gói bàn giao nén sạch `DT143_H-VRS_Submission_Package.zip` kèm `PACKAGE_MANIFEST.json` |

---

## 5. An toàn, Đạo đức & Minh bạch Công cụ

- **Ranh giới đạo đức:** 100% thực nghiệm thực hiện cục bộ trên dữ liệu công khai (NIST NVD Public Domain, FIRST EPSS, public Docker images). Tuyệt đối không quét hay thăm dò hạ tầng mạng thực tế của bất kỳ tổ chức nào.
- **Vệ sinh mã nguồn:** Không lưu `.env`, khóa bí mật, dữ liệu cá nhân (PII) hay đường dẫn tuyệt đối cục bộ trong bất kỳ tệp tracked/bàn giao nào (xác thực tự động qua `scripts/audit_hygiene.py`).
- **Minh bạch hỗ trợ:** Pipeline kỹ thuật, bộ kiểm thử, thống kê và kiểm toán tự động được xây dựng với sự hỗ trợ của trợ lý lập trình AI theo cơ chế khóa tham số trước (*pre-registration*) và đối soát bằng chứng thực trên dữ liệu gốc.
