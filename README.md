# DT143 — Mô hình Chấm điểm An ninh Nhà cung cấp Đa chỉ số Phân cấp (H-VRS)

Đồ án nghiên cứu và xây dựng mô hình chấm điểm bảo mật nhà cung cấp phần mềm đa chỉ số phân cấp (**Hierarchical Vendor Risk Scoring — H-VRS**) dựa trên bằng chứng thực tế từ **SBOM (`anchore/syft:v1.57.2`)**, **NIST NVD JSON 2.0**, **FIRST EPSS** và **Time-Decayed Patch-Age**, kế thừa có chọn lọc tư duy tổng hợp phân cấp từ bài báo nền tảng *Liu et al. (2025)* (*Journal of Cybersecurity*, DOI: `10.1093/cybsec/tyaf020`).

---

## Thông tin Đồ án & Repository

- **Repository (Public):** https://github.com/ChauNgocDang/1050080255_Dangngocchau_11CNPM1
- **Sinh viên thực hiện:** Đặng Ngọc Châu (`1050080255`) — Lớp `11CNPM1`
- **Báo cáo Word:** [`Bao_cao_DT143_H-VRS.docx`](Bao_cao_DT143_H-VRS.docx) (45 trang, chuẩn mẫu báo cáo)

---

## 1. Mục tiêu & Kết quả Nổi bật

- **Bài toán giải quyết:** Khắc phục hiện tượng phạt sai (*false penalization*), thiên lệch kích thước SBOM (`71,36×`) và bỏ qua độ trễ vá lỗi của phương pháp chấm điểm đơn chỉ số CVSS.
- **Quy mô dữ liệu thực chứng:** `349.188` CVE hợp lệ (NVD JSON 2.0 2015–2026; đã loại `16.467` CVE `REJECTED`), `419.895` bản ghi FIRST EPSS (`v2026.06.15`), `3.614` gói phần mềm sau loại trùng từ `20` Docker images gốc (và mở rộng `57` mẫu / `13.830` gói trên `DS01–DS10`).
- **Kết quả chính (khóa cấu hình trước tại Pha 2 — SHA-256 `57b818a9...`):**
  - **Giảm phạt sai (`E3`, 900 lượt tiêm CVE thật):** `E3a` tụt trung bình `3,85` vs `10,70` ở `B0_CVSS_Sum` (`p_holm = 3,71e-27`); `E3b` tụt `2,23` vs `9,61` (`p_holm = 4,90e-32`); `E3c` (rủi ro thật) phạt `31,80` (`p_holm = 7,30e-50`).
  - **Tỷ lệ phân tách tín hiệu/nhiễu:** `DR_a = 8,27×`, `DR_b = 14,26×` (vượt xa `B0`: `1,04×` / `1,16×`).
  - **Độ ổn định & giải thích:** Spearman `ρ = 0,9982` (`E2a`), `0,9838` (`E2b`), `0,9992` (`E2c`); sai số cộng tính tối đa `7,11e-15`; chạy 20 vendors trong `5,98s` (`RSS max = 167,61 MB`).
  - **Mở rộng Pha 7 (`DS01–DS10`, zero-tuning):** Giảm thiên lệch kích thước trên 52 container (`|r|` từ `0,5676` xuống `0,3477`); là mô hình duy nhất phân tách có ý nghĩa thống kê nhóm chứa lỗ hổng **CISA KEV** trên 44 mẫu có CVE (`p = 0,0414`).
- **Tuyên bố trung thực (*Non-Overclaim*):** DT143 không tuyên bố vượt trội trực tiếp mô hình quản trị doanh nghiệp CSMPA của `tyaf020` (khác đơn vị đánh giá); mọi kiểm định thống kê so sánh H-VRS trực tiếp với Baseline (`B0`, `B1`) và Ablation (`A1–A3`) trên cùng dữ liệu thật.

---

## 2. Cấu trúc Thư mục

| Đường dẫn | Nội dung |
|---|---|
| `Bao_cao_DT143_H-VRS.docx` | Báo cáo đồ án hoàn chỉnh (45 trang, mục lục, bảng biểu & biểu đồ đồng bộ) |
| `DT143_H-VRS_Portable_Demo/src/` | Mã nguồn lõi (`config_loader`, `sbom_loader`, `version_matcher`, `cve_enrichment`, `patch_age`, `scoring`, `pipeline`, `cli`, `demo_app`, `static/index.html`) |
| `DT143_H-VRS_Portable_Demo/configs/` | Khóa tham số `scoring_config.json`, `vendors_lock.json`, `tools_lock.json`, `experiment_matrix.yaml`, `cross_datasets.yaml` & JSON Schemas |
| `DT143_H-VRS_Portable_Demo/scripts/` | Script thu thập dữ liệu, EDA, thực nghiệm `E1–E4`, đánh giá `M1–M5`, Pha 7, vẽ biểu đồ, kiểm toán vệ sinh & QA từng pha |
| `DT143_H-VRS_Portable_Demo/tests/` | Bộ `33` ca kiểm thử `pytest` (Unit, Integration, 10 Negative Security Tests `T-01..T-10`, Demo API & Cross-dataset) |
| `DT143_H-VRS_Portable_Demo/data/` | `manifest.json`, `sboms/` (20 SBOMs gốc), `cross_dataset/` (SBOMs `DS01–DS07`, lockfiles, KEV, OSV cache), `processed/sbom_packages.parquet` & `derived/` (CSV) |
| `DT143_H-VRS_Portable_Demo/results/` | Toàn bộ kết quả thực nghiệm tiền tính toán (`raw/`, `metrics/`, `cross_dataset/`) |
| `DT143_H-VRS_Portable_Demo/docs/` | Tài liệu học thuật, đặc tả toán học, threat model, phân tích lỗi, paper mapping & PDF tham chiếu `tyaf020.pdf` |
| `DT143_H-VRS_Portable_Demo/evidence/` | Toàn bộ **12 biểu đồ 300 DPI** (`charts/`), **ảnh chụp kiểm chứng & Web Demo** (`screenshots/`), `qa_logs/` và `EVIDENCE_INDEX.md` |
| `DT143_H-VRS_Portable_Demo/artifacts/` | Snapshot môi trường, báo cáo chất lượng dữ liệu, EDA & smoke run |
| `DT143_H-VRS_Portable_Demo/CHAY_DEMO_MAY_TRUONG.bat` | Menu khởi chạy nhanh 1 chạm trên Windows |

---

## 3. Hướng dẫn Cài đặt & Chạy Chương trình

### Yêu cầu
- **Python 3.10+** (khuyến nghị **Python 3.12**).
- Docker Desktop *(chỉ cần khi muốn tự quét lại SBOM từ đầu bằng `--full-fetch`)*.

### Cách 1: Chạy nhanh bằng Menu tự động trên Windows
1. Mở thư mục `DT143_H-VRS_Portable_Demo/`.
2. Bấm đúp tệp `CHAY_DEMO_MAY_TRUONG.bat`.
3. Lần đầu chạy, script tự tạo môi trường ảo `.venv` và cài gói từ `requirements.txt`.
4. Chọn chức năng trên Menu:
   - `[1]` Mở **Web Demo tiếng Việt** (`http://127.0.0.1:8000` — tự chuyển `8001` nếu cổng bận).
   - `[2]` Chạy bộ kiểm thử tự động `pytest`.
   - `[3]` Chạy lại pipeline chấm điểm 20 Docker images.
   - `[4]` Mở cửa sổ CMD đã kích hoạt sẵn `.venv`.

### Cách 2: Chạy thủ công qua PowerShell / Terminal
```powershell
cd DT143_H-VRS_Portable_Demo

# Bước 1: Tạo môi trường ảo và cài thư viện (chỉ làm 1 lần đầu)
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# Bước 2: Khởi chạy Web Demo Dashboard tương tác (chạy offline từ kết quả đã chuẩn hóa)
.\.venv\Scripts\python.exe -m src.cli serve-demo --host 127.0.0.1 --port 8000
# Mở trình duyệt tại: http://127.0.0.1:8000

# Bước 3: Chạy kiểm thử tự động
.\.venv\Scripts\python.exe -m pytest -v --tb=short
```

> **Lưu ý về tệp cơ sở dữ liệu lớn (`vuln_store.sqlite`):**
> Tệp `DT143_H-VRS_Portable_Demo/data/processed/vuln_store.sqlite` (~432 MB) cùng thư mục `data/raw/`, `.venv/` và tệp nén `*.gz`/`*.zip` được loại trừ qua `.gitignore` để tuân thủ giới hạn dung lượng `100 MB/tệp` của GitHub.
> - **Web Demo (`serve-demo`)**, toàn bộ biểu đồ/bảng biểu/tài liệu, và các bộ kiểm thử API/Unit/Security/Cross-dataset hoạt động **ngay lập tức** sau khi clone.
> - Để tái tạo lại `vuln_store.sqlite` khi muốn chạy lại `run-pipeline`, `run_experiments.py` hoặc `test_real_3_vendor_smoke_integration`, hãy chạy:
>   ```powershell
>   .\.venv\Scripts\python.exe scripts\fetch_nvd_epss.py
>   .\.venv\Scripts\python.exe scripts\build_processed_store.py
>   ```

---

## 4. An toàn, Bảo mật & Đạo đức Nghiên cứu

- **Không chứa thông tin bí mật:** Repository không lưu `.env`, mật khẩu, API key, token, khóa riêng tư hay dữ liệu cá nhân (PII); cấu hình khóa Pha 2 (`configs/scoring_config.json`) được kiểm toàn bằng SHA-256 (`scripts/audit_hygiene.py`).
- **Ranh giới đạo đức:** 100% thực nghiệm sử dụng dữ liệu công khai (NIST NVD, FIRST EPSS, CISA KEV, OSV.dev, public Docker images) và chạy cục bộ; tuyệt đối không quét hay thăm dò hạ tầng mạng thực tế.
