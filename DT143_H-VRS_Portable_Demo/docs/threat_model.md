# Mô hình Đe dọa, Quyền riêng tư & Ranh giới Tin cậy — Đồ án DT143 (H-VRS)

## 1. Kiến trúc Luồng dữ liệu & Ranh giới Tin cậy (Trust Boundaries)

Hệ thống H-VRS phân tách rõ **4 vùng tin cậy (*Trust Zones*)** nhằm cô lập dữ liệu đầu vào không tin cậy khỏi lõi chấm điểm và các đầu ra kiểm toán:

```mermaid
flowchart LR
    subgraph Z1["Zone 1: Untrusted Input (Vendor Artifacts)"]
        IMG["Public Docker Images (20 Vendors)"]
        SBOM["Syft-JSON SBOMs (data/sboms/*.syft.json)"]
        IMG -->|"Syft v1.57.2 (Pinned SHA-256)"| SBOM
    end

    subgraph Z2["Zone 2: Semi-Trusted Public Threat Feeds"]
        NVD["NIST NVD JSON 2.0 (2015-2026 + .meta SHA-256)"]
        EPSS["FIRST EPSS CSV.GZ (model_version + score_date)"]
    end

    subgraph Z3["Zone 3: Trusted Local Scoring Core (Locked Config)"]
        STORE["Normalized SQLite + Parquet Store"]
        ENRICH["CVE-CPE Version Matcher & Boundary Guard"]
        ENGINE["H-VRS Engine (configs/scoring_config.json)"]
        STORE --> ENRICH --> ENGINE
    end

    subgraph Z4["Zone 4: Audit & Reporting Outputs"]
        QA["QA Logs & Pytest Reports"]
        DASH["Metrics, Charts & Academic Report"]
    end

    SBOM -->|"TB-1: Schema & Path Sanitization"| STORE
    NVD -->|"TB-2: .meta SHA-256 + T_assessment Cutoff"| STORE
    EPSS -->|"TB-2: Header Check + Conservative Prior"| STORE
    ENGINE -->|"TB-3: Zero-Abs-Path & Additive Explainability"| QA
    ENGINE -->|"TB-3: Full Experiment Matrix (No Cherry-Pick)"| DASH
```

### Mô tả 4 Vùng tin cậy & Điểm kiểm soát (*Trust Boundaries*)
- **Zone 1 — Untrusted Input (*Vendor Container Images & SBOMs*):** Đầu vào từ image công khai và công cụ phân tích SBOM có nguy cơ chứa JSON dị dạng (*malformed JSON*), tên/phiên bản gói giả mạo hoặc thiếu siêu dữ liệu CPE (ví dụ *hidden dependencies* hoặc binary biên dịch tĩnh không khai báo gói). Ranh giới `TB-1` áp dụng kiểm định JSON, ép kiểu an toàn, loại trùng và phát hiện thiếu CPE tường minh.
- **Zone 2 — Semi-Trusted Public Threat Feeds (*NIST NVD 2.0 & FIRST EPSS*):** Nguồn công khai đáng tin cậy ở mức tổ chức nhưng vẫn chịu rủi ro giả mạo đường truyền, độ trễ gán CVSS (khoảng 4.5% CVE mới chưa có CVSS), hoặc sai lệch ngữ nghĩa phiên bản (*OS distro backporting* trên `deb`/`rpm`/`apk`). Ranh giới `TB-2` xác thực SHA-256 theo `.meta` của NIST, kiểm tra header `model_version`/`score_date` của EPSS và khóa ngưỡng thời gian `T_assessment`.
- **Zone 3 — Trusted Local Scoring Core (*SQLite Store, Matcher & H-VRS Engine*):** Lõi tính toán chạy offline hoàn toàn với tham số khóa cứng trước trong `configs/scoring_config.json`, bảo vệ chia cho 0, xử lý giá trị khuyết tường minh và tách biệt hoàn toàn giữa `Baseline` với `H-VRS` để tránh rò rỉ tham số hậu kiểm.
- **Zone 4 — Audit & Reporting Outputs (*QA Logs, Charts & Reports*):** Mọi kết quả, sai số và cấu hình ablation được ghi nhận đầy đủ vào log bất biến; kiểm tra vệ sinh đường dẫn (*no absolute user paths / secrets*) tại `TB-3` trước khi xuất bản.

---

## 2. Bảng Ma trận Đe dọa (STRIDE & Data-Security Threat Matrix)

| ID | Nhóm STRIDE | Vùng tin cậy | Kịch bản Đe dọa & Rủi ro | Tác động đến Vendor Score | Biện pháp Giảm thiểu trong Thiết kế | Ca kiểm thử Negative Test (Phase 3) |
|---|---|---|---|---|---|---|
| **T-01** | **Tampering** | Zone 1 (`TB-1`) | SBOM JSON bị chỉnh sửa, lỗi cấu trúc hoặc chèn trường `artifacts` rỗng / thiếu trường `version`, `type`. | Gây crash pipeline hoặc khiến vendor có 0 gói nhận điểm an toàn tuyệt đối `100.0` (false safe). | Schema guard tại đầu vào; từ chối/cảnh báo khi `dedup_packages == 0`; bảo vệ mẫu số $\ln(1 + N_{\text{pkg}})$ và chuẩn hóa $\max(N_{\text{pkg}}, 1)$. | `test_malformed_or_empty_sbom_rejected` |
| **T-02** | **Spoofing / Evasion** | Zone 1 (`TB-1`) | *Version Spoofing / Dependency Hiding:* Vendor đổi tên/xóa metadata CPE hoặc dùng binary tĩnh không khai báo khiến SBOM thiếu CPE. | Điểm rủi ro bị hạ giả tạo do không khớp được CVE trên NVD (*false negative*). | Ghi nhận bắt buộc `cpe_coverage_pct` và `packages_without_cpe` bên cạnh H-VRS; không coi thiếu CPE là an toàn tuyệt đối. | `test_zero_cpe_package_flagged_explicitly` |
| **T-03** | **Tampering** | Zone 2 (`TB-2`) | Tấn công MITM hoặc tệp tải về từ NVD/EPSS bị hỏng dữ liệu làm sai lệch CVSS/EPSS. | Làm sai toàn bộ bảng xếp hạng 20 vendors. | Xác thực SHA-256 giải nén + byte size khớp `.meta` của NIST và kiểm tra comment header EPSS trong Phase 1/QA. | `test_corrupted_feed_checksum_fails` |
| **T-04** | **Repudiation / Accuracy Drift** | Zone 2 (`TB-2`) | CVE hợp lệ nhưng thiếu CVSS (`missing`) hoặc thiếu EPSS bị hệ thống âm thầm gán bằng `0.0`. | Hạ thấp giả tạo rủi ro của vendor chứa nhiều CVE mới chưa kịp chấm điểm. | Không bao giờ gán `0` im lặng: CVE thiếu CVSS được đếm riêng vào `unscored_cve_count`/`ratio`; CVE thiếu EPSS gắn cờ `epss_missing` và dùng prior theo băng CVSS. | `test_missing_cvss_and_epss_not_silent_zero` |
| **T-05** | **Information / Mapping Distortion** | Zone 2–3 (`TB-2`) | *OS Distro Backporting & CPE Over-matching:* Gói `deb`/`rpm`/`apk` giữ số phiên bản gốc dù đã vá bảo mật, hoặc CPE match quá rộng. | Tạo dương tính giả (false positive), thổi phồng số CVE ở các distro như Debian/RHEL. | Giới hạn khớp chính xác theo cặp `(cpe_vendor, cpe_product)` + dải phiên bản `versionStart/End`; gom theo `unique CVE per vendor` và ghi nhận giới hạn backporting minh bạch trong báo cáo. | `test_cpe_version_range_boundary_enforcement` |
| **T-06** | **Elevation of Privilege / Gaming** | Zone 3 (`TB-3`) | *Goodhart's Law (Score Gaming):* Chia nhỏ hoặc nhân bản gói không có lỗ hổng để thổi phồng $N_{\text{pkg}}$ nhằm làm loãng mật độ rủi ro. | Làm tăng giả tạo điểm H-VRS thông qua thành phần chuẩn hóa kích thước. | Dùng hàm nén logarit $\ln(1 + N_{\text{pkg}})$ (giảm lợi ích biên khi phình gói) và loại trùng gói SBOM trước khi tính toán; đồng thời dùng *unique CVE* thay vì đếm lặp theo gói. | `test_duplicate_packages_and_cves_deduplicated` |
| **T-07** | **Tampering / Numerical Fault** | Zone 3 (`TB-3`) | Lỗi biên toán học: chia cho 0 khi $N_{\text{pkg}} = 0$, $\Delta t < 0$ do lệch đồng hồ, hoặc trọng số không cộng bằng `1.0`. | Tạo `NaN`/`Inf`, điểm ngoài biên `[0, 100]`, hoặc phá vỡ tính cộng tính giải thích. | Guard $\max(N_{\text{pkg}}, 1)$, $\Delta t = \max(0, \Delta t)$, validate `scoring_config.json` bằng JSON Schema với $\sum w_i = 1.0 \pm 10^{-9}$, và clamp đầu ra `[0, 100]`. | `test_boundary_zero_vuln_and_negative_age_guard` |
| **T-08** | **Repudiation / Cherry-Picking** | Zone 3–4 (`TB-3`) | Điều chỉnh tham số $\tau, w_1, w_2, w_3$ sau khi nhìn thấy bảng xếp hạng hoặc ẩn các lần chạy bất lợi. | Mất tính khách quan khoa học (*post-hoc bias*). | Khóa cứng `configs/scoring_config.json` tại Phase 2 trước khi chạy thực nghiệm Phase 3–4; lưu toàn bộ ma trận chạy và ablation. | `test_additive_explainability_and_config_lock` |
| **T-09** | **Information Disclosure** | Zone 4 (`TB-3`) | Lộ đường dẫn tuyệt đối cục bộ (`<LOCAL_DRIVE>/<USER_PROFILE>/...`), khóa API `.env` hoặc thông tin máy cá nhân trong tệp JSON/chart/report. | Vi phạm vệ sinh bảo mật & lộ thông tin môi trường nội bộ. | Bắt buộc dùng đường dẫn tương đối trong mọi artifact; kiểm tra tự động bằng regex trong mọi script QA (`qa_phase1.py`, `qa_phase2.py`,...). | `test_no_absolute_path_or_secret_in_outputs` |
| **T-10** | **Temporal Leakage** | Zone 2–3 (`TB-2`) | Lọt CVE công bố sau mốc snapshot `T_assessment` khi tái chạy thực nghiệm hoặc trộn dữ liệu tương lai. | Phá vỡ tính tái lập theo thời điểm snapshot và làm sai lệch `patch_age_days`. | Lọc cứng điều kiện `published <= T_assessment` trong pipeline và kiểm định `future_published_leakage_count == 0` tại EDA & Engine. | `test_future_cve_rejected_by_t_assessment_guard` |

---

## 3. Phân tích Data Leakage, Class Imbalance & Đạo đức / Quyền riêng tư

### 3.1. Chống Rò rỉ Dữ liệu (*Anti-Data Leakage*)
1. **Temporal Leakage:** Toàn bộ hệ thống dùng chung một mốc `T_assessment` (`2026-12-06T20:01:32.427176+00:00`) được chốt ngay khi hoàn tất tải NVD + EPSS + SBOM tại Phase 1. Kiểm định Phase 2 xác nhận `0` CVE có `published > T_assessment`. Bộ lọc thời gian vẫn được thực thi cứng tại Phase 3 để bảo vệ tính tái lập khi kiểm thử với dữ liệu bổ sung.
2. **Label / Circularity Leakage:** H-VRS là mô hình **chấm điểm rủi ro giải thích được dựa trên tri thức miền (*normative multi-criteria risk scoring*)**, không huấn luyện mô hình học máy có giám sát bằng nhãn tự tạo từ chính điểm CVSS. Việc đánh giá hiệu năng ở Phase 4 dựa trên kiểm định phân rã nhân tố (*ablation*), độ ổn định thứ bậc (*perturbation stability*), và ca kiểm thử phản chứng (*false penalization injection*), tuyệt đối không dùng vòng lặp tự khớp tham số theo thứ hạng kỳ vọng.

### 3.2. Xử lý Mất cân bằng Dữ liệu (*Class & Tail Imbalance*)
- Dữ liệu thực NVD + EPSS tại Phase 2 cho thấy phân bố cực lệch: EPSS có trung vị gần `0` và chỉ một tỷ lệ nhỏ CVE thực sự có xác suất khai thác cao (`EPSS ≥ 0.10`), trong khi phần lớn CVE High/Critical (`CVSS ≥ 7.0`) nằm ở vùng EPSS thấp (`EPSS < 0.05`).
- Nếu chỉ cộng tuyến tính `CVSS`, các lỗ hổng hiếm khi bị khai thác sẽ áp đảo điểm số (*false penalization*). Do đó, H-VRS kết hợp tích có trọng số $\text{CVSS} \times \text{EPSS}$ cùng chuẩn hóa logarit/bão hòa để phân tách rõ lỗ hổng nguy hiểm thực tế mà không để một vài giá trị ngoại biên thổi bay toàn bộ thang điểm.

### 3.3. Quyền riêng tư & Giới hạn Đạo đức (*Privacy & Ethical Boundary*)
- **100% Dữ liệu công khai:** Chỉ sử dụng NIST NVD JSON 2.0 (Public Domain), FIRST EPSS (Public Feed) và 20 Docker Official/Open-Source Images kéo về phân tích cục bộ offline.
- **Không PII & Không quét mục tiêu thật:** Không thu thập dữ liệu người dùng, không lưu thông tin định danh cá nhân, và tuyệt đối không thực hiện quét cổng hay thăm dò bất kỳ máy chủ hay hạ tầng sản xuất thực tế nào của nhà cung cấp.
