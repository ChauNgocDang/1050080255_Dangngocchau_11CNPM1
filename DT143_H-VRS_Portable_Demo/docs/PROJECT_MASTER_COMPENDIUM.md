# Tổng tập Toàn diện Đồ án DT143 — Nguyên mẫu Chấm điểm An ninh Nhà cung cấp Đa chỉ số (H-VRS)

> **Mục đích tài liệu:** Hệ thống hóa đầy đủ 11 chủ đề cốt lõi của đồ án **DT143 (Hierarchical Vendor Risk Scoring — H-VRS)** bằng tiếng Việt chuẩn học thuật, kết hợp giữa **giải thích bản chất trực quan** và **bằng chứng kỹ thuật/số liệu thực chứng** được đối soát trực tiếp từ mã nguồn, cấu hình khóa và nhật ký thực nghiệm trong repository.  
> **Mốc khóa dữ liệu (`T_assessment`):** `2026-12-06T20:01:32.427176+00:00`  
> **Mã kiểm toàn cấu hình chấm điểm (`configs/scoring_config.json` SHA-256):** `57b818a9d88418796057571abbd418bb5e69b8cdefca0768fbdf227dc8a383f7`

---

## Chủ đề 1 — Bài toán thực tế, Câu hỏi nghiên cứu & Giả thuyết (DT143)

### 1.1. Bản chất bài toán: Vì sao chấm điểm bằng một chỉ số CVSS đơn lẻ gây phạt oan?
Trong thực tế vận hành bảo mật chuỗi cung ứng phần mềm (*software supply chain*), các tổ chức thường phải đánh giá nhanh mức độ rủi ro của những thành phần bên thứ ba hoặc container image trước khi đưa vào môi trường triển khai. Cách làm truyền thống phổ biến là quét danh sách lỗ hổng CVE rồi **cộng dồn hoặc lấy trung bình điểm CVSS v3.x** (chỉ số đo mức độ nghiêm trọng kỹ thuật lý thuyết khi bị khai thác thành công).

Tuy nhiên, cách chấm điểm dựa trên CVSS đơn lẻ tạo ra hai sai lệch nghiêm trọng:
1. **Phạt oan do bỏ qua xác suất khai thác thực tế (*False Penalization*):** Phần lớn các CVE có điểm CVSS cao (`≥ 7.0`) trên thực tế hiếm khi hoặc chưa từng xuất hiện mã khai thác ngoài thực địa. Nếu cộng dồn mọi CVE ngang nhau theo CVSS, một nhà cung cấp có nhiều lỗ hổng lý thuyết nhưng hầu như không bị khai thác sẽ nhận điểm thấp hơn đáng kể so với thực chất rủi ro.
2. **Thiên lệch quy mô gói phần mềm (*Size Bias*):** Một môi trường thực thi hay bảng điều khiển giàu tính năng (hàng trăm gói phụ thuộc) tự nhiên có bề mặt mã nguồn lớn hơn một image tối giản chỉ có hơn chục gói. Cộng dồn tuyến tính CVSS vô tình phạt nặng những hệ thống lớn dù tỷ lệ gói bị ảnh hưởng hoặc xác suất khai thác rất thấp; ngược lại, lấy trung bình CVSS lại nhạy cảm quá mức khi chỉ xuất hiện thêm 1 CVE mới trên tập ít lỗ hổng.
3. **Bỏ qua yếu tố thời gian tồn đọng bản vá (*Patch-Age*):** Một lỗ hổng mới công bố vài ngày (nhà cung cấp chưa kịp phát hành bản vá) bị đánh đồng với một lỗ hổng nghiêm trọng đã tồn đọng 3–5 năm nhưng không được khắc phục.

### 1.2. Câu hỏi nghiên cứu (RQ), Giả thuyết kiểm chứng (H) & Phạm vi mẫu
Từ khoảng trống trên (`docs/research_scope.md`), đồ án DT143 đặt ra **3 câu hỏi nghiên cứu** và **3 giả thuyết tương ứng**:

- **RQ1 (Giảm phạt sai — *False Penalization Reduction*):** Kết hợp xác suất khai thác thực tế (**EPSS**), hàm suy giảm theo tuổi tồn đọng bản vá (**Time-Decayed Patch-Age**) và chuẩn hóa mật độ theo quy mô SBOM (**Density Normalization**) trong mô hình **H-VRS** có làm giảm hiện tượng phạt sai đối với vendor chứa nhiều CVE CVSS cao nhưng EPSS thấp hoặc mới công bố so với Baseline CVSS thuần túy hay không?
  - **Giả thuyết H1:** Trọng số EPSS kết hợp chuẩn hóa kích thước gói ($N_{\text{pkg}}$) giúp giảm phạt sai và dịch chuyển thứ hạng hợp lý hơn ở nhóm image có nhiều gói nhưng ít rủi ro khai thác thực tế.
- **RQ2 (Độ ổn định thứ bậc & Khả năng giải thích — *Ranking Stability & Explainability*):** Bảng xếp hạng H-VRS có duy trì được tương quan thứ bậc ổn định dưới biến động tham số/dữ liệu ($\text{Spearman } \rho \ge 0.85$, $\text{Kendall } \tau \ge 0.75$) và cung cấp phân rã cộng tính minh bạch (sai số $< 10^{-6}$) theo từng trụ cột hay không?
  - **Giả thuyết H2:** Thành phần *Time-Decayed Patch-Age* tạo ra sự phân biệt rõ ràng giữa image tồn đọng lỗ hổng lâu ngày với image chỉ mới phát sinh CVE hoặc cập nhật nhanh.
- **RQ3 (Đóng góp thành phần — *Ablation Study*):** Khi loại bỏ riêng lẻ EPSS, Patch-Age hoặc Density Normalization, phân phối điểm và thứ hạng thay đổi ra sao?
  - **Giả thuyết H3:** Loại bỏ bất kỳ trụ cột nào trong ba thành phần đều làm suy giảm khả năng cân bằng rủi ro hoặc làm tái xuất hiện hiện tượng phạt sai/thiên lệch kích thước.

**Phạm vi đánh giá thực chứng (`configs/vendors_lock.json`):** Toàn bộ thực nghiệm được thực hiện offline/local trên **20 public official/open-source Docker images** chia đều thành **4 nhóm chức năng** (`5` images/nhóm):
1. **Web Servers & Reverse Proxies (`web_proxy`):** `v01_nginx`, `v02_httpd`, `v03_caddy`, `v04_traefik`, `v05_haproxy`.
2. **Databases & Key-Value Stores (`databases`):** `v06_postgres`, `v07_mysql`, `v08_mariadb`, `v09_mongo`, `v10_redis`.
3. **Messaging, Caching & Observability (`infra_observability`):** `v11_rabbitmq`, `v12_nats`, `v13_memcached`, `v14_grafana`, `v15_prometheus`.
4. **Language Runtimes (`language_runtimes`):** `v16_python_slim`, `v17_node_slim`, `v18_golang_alpine`, `v19_temurin_jre`, `v20_php_fpm`.

---

## Chủ đề 2 — Tái lập có chọn lọc bài báo nền tảng (`tyaf020` — Liu et al., 2025)

### 2.1. Tóm tắt mô hình 6–11–19 và công cụ CSMPA trong `tyaf020`
Bài báo nền tảng là công trình của **Marina Liu, Malcolm Shore, William Yeoh, Frank Jiang và Sherali Zeadally (2025)**, *"Toward effective cybersecurity management: a hierarchical process model with performance assessment"*, *Journal of Cybersecurity*, Vol. 11, Issue 1, `tyaf020` (DOI: `10.1093/cybsec/tyaf020`, `docs/references/tyaf020.pdf`).

Theo phiếu tái lập (`docs/replication_sheet.md`):
- **Phương pháp xây dựng:** Modified Delphi **3 vòng** với hội đồng **12 chuyên gia** cấp cao ở Vòng 1–2 (gồm `6` CISO, `3` Cybersecurity Director, `2` Cybersecurity Manager, `1` CTO; thâm niên `14+` đến `37+` năm; `10` chuyên gia hoàn tất Vòng 3) với tiêu chí đồng thuận $\text{IQR} \le 1$ và $\text{Median} \ge 4$ trên thang Likert 5 điểm.
- **Mô hình phân cấp 36 quy trình (cấu trúc 6–11–19):** Tổng hợp từ COBIT 2019, NIST CSF, ISM3 và ISO 27022, chia làm **3 tầng**:
  - **6 quy trình Chiến lược (*Strategic*):** 5 *Baseline* + 1 *Enhanced*.
  - **11 quy trình Chiến thuật (*Tactical*):** 9 *Baseline* + 2 *Enhanced* (trong đó có *Supply Chain Management*).
  - **19 quy trình Vận hành (*Operational*):** 11 *Baseline* + 6 *Risk-Informed* + 2 *Enhanced* (trong đó có *Vulnerability Management* và *System Hardening*).
- **Công cụ CSMPA v1.0:** Kết hợp đo lường kép giữa **Process Maturity** (6 cấp: *Non-existent* đến *Optimized*, tính trung bình có trọng số) và **Control Effectiveness** (5 cấp theo các *SABSA security attributes*, tổng hợp phân cấp từ dưới lên: `Attributes → Control → Security Process → Overall Effectiveness`).

### 2.2. Sáu (06) hạn chế trích từ bài báo và hướng khắc phục của DT143
1. **Phụ thuộc tự khai báo & bảng hỏi chủ quan (Tr. 6, 8):** Đánh giá chuỗi cung ứng dựa trên chứng chỉ (SOC 2, ISO 27001) và nhập tay mức độ trưởng thành/hiệu quả trên CSMPA GUI. $\rightarrow$ **DT143 khắc phục** bằng trích xuất **SBOM tự động** qua `anchore/syft` từ Docker image thật và đối chiếu NVD/EPSS.
2. **Công thức chi tiết tách khỏi bài chính & thiếu thực nghiệm định lượng (Tr. 8–9):** Bài báo dẫn chiếu phần mềm/hướng dẫn ngoài (`shorturl.at/bjFdr`, *Supplementary material* tr. 14) và chưa công bố nghiên cứu thực chứng trên tập vendor thật. $\rightarrow$ **DT143 khắc phục** bằng công bố công thức tường minh, mã nguồn mở, bộ unit/negative tests và `1,490` lượt thí nghiệm định lượng.
3. **Gộp *Vulnerability Scanning* & *Patch Management* thành quy trình tĩnh (Tr. 4):** Không đề cập CVSS, EPSS hay tuổi tồn đọng bản vá trong toàn văn 10 trang. $\rightarrow$ **DT143 khắc phục** bằng định lượng hóa `CVSS × EPSS` kết hợp `Time-Decayed Patch-Age` ($\tau = 365$ ngày).
4. **Không chuẩn hóa theo quy mô & độ phức tạp hạ tầng (Tr. 9):** Tác giả thừa nhận mô hình còn tổng quát (*generic*), chưa phù hợp đặc thù kích thước hạ tầng nhỏ hay lớn. $\rightarrow$ **DT143 khắc phục** bằng chuẩn hóa logarit $\ln(1 + N_{\text{pkg}})$ và trụ mật độ `Density`.
5. **Trọng số gán tĩnh thủ công, thiếu kiểm định độ nhạy (Tr. 8):** Trường *Importance* nhập tay không kèm kiểm định nhiễu hay Ablation. $\rightarrow$ **DT143 khắc phục** bằng khóa trọng số trước khi thí nghiệm, kiểm định `450` lượt nhiễu (`E2`) và bộ `Ablation` (`A1`–`A3`).
6. **Chu kỳ kiểm toán 6–12 tháng quá chậm (Tr. 6–7):** Khó phản ứng với lỗ hổng mới phát sinh liên tục. $\rightarrow$ **DT143 khắc phục** bằng pipeline tái lập liên tục chạy 20 vendors trong ~`6` giây.

### 2.3. Tuyên bố trung thực phạm vi so sánh (*Non-Overclaim Statement*)
> Theo `docs/paper_mapping.md`, **DT143 (H-VRS) tuyệt đối KHÔNG tuyên bố "vượt trội" trực tiếp mô hình quản trị doanh nghiệp CSMPA của `tyaf020`**. Hai công trình khác nhau về **đơn vị đánh giá** (chương trình quản trị an ninh mạng cấp tổ chức qua Delphi vs. rủi ro lỗ hổng kỹ thuật cấp sản phẩm/container image qua SBOM + NVD + EPSS) và **nguồn dữ liệu**. DT143 kế thừa trực tiếp nguyên lý **tổng hợp phân cấp từ dưới lên (*bottom-up aggregation*)** của `tyaf020` cho nhánh kỹ thuật *Supply Chain / Vulnerability Management*; mọi kiểm định thống kê (Wilcoxon `p_holm`, Bootstrap CI, Discrimination Ratio) đều so sánh **H-VRS** với các **Baseline đơn chỉ số (`B0_CVSS_Sum`, `B1_CVSS_Mean`)** và **Ablation (`A1`–`A3`)** trên cùng bộ dữ liệu thật.

---

## Chủ đề 3 — Môi trường tái lập, Khóa công cụ & Chống rò rỉ thời gian (`T_assessment`)

### 3.1. Thông số môi trường và khóa cứng công cụ (`artifacts/env_snapshot.json`, `configs/tools_lock.json`)
Để bất kỳ ai chạy lại đều cho kết quả nhất quán, đồ án khóa cả phần mềm lẫn container công cụ:
- **Môi trường phần cứng & OS tham chiếu:** Windows 11 (`10.0.26300`, AMD64), Intel CPU `14` physical cores / `20` logical cores (`2700.0 MHz`), RAM `31.71 GB`.
- **Môi trường Python:** `CPython 3.12.3` trong virtual environment `.venv`, khóa toàn bộ thư viện trong `requirements.txt`.
- **Docker Engine:** phiên bản `29.0.1` (`build eedd969`, API `1.52`, Linux `amd64`).
- **Công cụ trích xuất SBOM (`anchore/syft`):** không phụ thuộc bản cài đặt hệ điều hành mà chạy thống nhất qua Docker image khóa cứng digest:
  - Image & Tag: `anchore/syft:v1.57.2` (`platform: linux/amd64`, `schema_version: 16.1.13`, `build_date: 2026-11-16T19:59:16Z`).
  - RepoDigest khóa cứng: `anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a`.
- **20 Docker images mục tiêu:** Toàn bộ 20 image được pull cục bộ và khóa `repo_digest` SHA-256 trong `configs/vendors_lock.json` (kèm kích thước ảnh từ `7.42 MB` của `v12_nats` tới `508.42 MB` của `v14_grafana`).

### 3.2. Mốc khóa dữ liệu `T_assessment` và cơ chế chống rò rỉ (*Anti-Leakage*)
1. **Chống *Temporal Leakage* (Rò rỉ thời gian tương lai):** Ngay khi hoàn tất snapshot tải dữ liệu ở Phase 1, hệ thống chốt cứng mốc thời gian đánh giá `T_assessment = 2026-12-06T20:01:32.427176+00:00`. Mọi bản ghi lỗ hổng chỉ hợp lệ khi `published <= T_assessment`, đảm bảo tuổi phơi nhiễm $\Delta t(c)$ bất biến theo snapshot. Kiểm định trên toàn kho dữ liệu ghi nhận `future_published_leakage_count = 0`, đồng thời bộ lọc thời gian tiếp tục được thực thi trong `src/cve_enrichment.py` và kiểm chứng bởi negative test `T-10`.
2. **Chống *Label / Circularity Leakage* & *Post-hoc Tuning*:** H-VRS không dùng học máy tự khớp nhãn từ CVSS để đánh giá chính mình, mà dùng mô hình chấm điểm chuẩn mực (*normative scoring*) với toàn bộ tham số, trọng số và tiêu chí thành công khóa cứng **trước thực nghiệm** tại `configs/scoring_config.json` (SHA-256 `57b818a9d88418796057571abbd418bb5e69b8cdefca0768fbdf227dc8a383f7`) ở Phase 2.

---

## Chủ đề 4 — Thu thập, Làm sạch & Kiểm toàn dữ liệu (NIST NVD 2.0, FIRST EPSS, 20 SBOMs)

### 4.1. Nguồn dữ liệu thật và xác thực toàn vẹn (`data/manifest.json`, `artifacts/data_quality_report.json`)
Toàn bộ thực nghiệm sử dụng 100% dữ liệu thật công khai, lập chỉ mục `35` mục nguồn có SHA-256 và điều khoản sử dụng rõ ràng trong `data/manifest.json`:

| Nguồn dữ liệu | Quy mô thô | Sau làm sạch & chuẩn hóa | Cơ chế kiểm toàn dữ liệu |
|---|---:|---:|---|
| **NIST NVD JSON 2.0 (2015–2026, 12 feeds)** | `365,655` CVE | **`349,188`** active CVE (loại **`16,467`** CVE trạng thái `REJECTED`; `1,773,784` bản ghi `cpe_match`) | 12/12 file khớp byte size và SHA-256 giải nén với tệp `.meta` chính thức của NIST |
| **FIRST EPSS (`epss_scores-current.csv.gz`)** | `419,895` dòng | `419,895` CVE duy nhất (`100%` phủ trên `349,188` NVD active CVEs) | Xác thực header `#model_version:v2026.06.15`, `score_date:2026-12-06T12:03:03Z` |
| **20 Docker SBOMs (`anchore/syft:v1.57.2`)** | `5,153` gói thô | **`3,614`** gói sau loại trùng (loại `1,539` bản ghi trùng); **`3,484`** gói có CPE (**`96.4%`**) | Quét từ digest cố định qua Docker socket cục bộ; lưu chuẩn hóa tại `data/processed/sbom_packages.parquet` |

Kho lưu trữ trung tâm được xây dựng tại `data/processed/vuln_store.sqlite` và `data/processed/sbom_packages.parquet`.

### 4.2. Quy tắc làm sạch và xử lý giá trị khuyết thiếu (*Defensive Policy*)
- **Phân bổ phiên bản CVSS trên `349,188` CVE hợp lệ:** `285,229` từ CVSS `v3.1`, `42,622` từ `v3.0`, `5,565` dự phòng từ `v2.0`, và **`15,772`** CVE thiếu CVSS (**`4.517%`**).
- **Chính sách xử lý thiếu CVSS:** Không âm thầm gán `0.0`. Các CVE thiếu CVSS được tách khỏi tập tính điểm CVSS $\mathcal{U}(v)$ nhưng **bắt buộc báo cáo** vào `unscored_cve_count` và `unscored_cve_ratio` cho từng vendor để bảo đảm minh bạch điểm mù.
- **Chính sách xử lý thiếu EPSS:** Mặc dù kho thực tế đạt `0.0%` thiếu EPSS (`cves_missing_epss_count = 0`), pipeline vẫn giữ cơ chế gắn cờ `epss_missing` và gán *prior* trung vị theo dải CVSS từ EDA (`Critical: 0.01079`, `High: 0.00564`, `Medium: 0.00385`, `Low: 0.00272`, `Overall: 0.00484`) để bảo vệ tính ổn định khi gặp CVE cực mới hoặc dữ liệu mở rộng.
- **Phân bổ hệ sinh thái trên `3,614` gói SBOM:** `go-module` (`1,635`), `deb` (`1,516`), `npm` (`205`), `rpm` (`117`), `apk` (`95`), `python` (`22`), `binary` (`17`), `php-pear` (`5`), `java-archive` (`2`).
- **Khoảng trống độ phủ CPE (`130` gói không có CPE = `3.6%`):** Đáng chú ý nhất, **100% các gói thiếu CPE đều thuộc `go-module`** (như `v14_grafana` thiếu `51` gói, `v04_traefik` thiếu `24` gói, `v18_golang_alpine` thiếu `19/38` gói tức chỉ đạt `50.0%` độ phủ CPE).

---

## Chủ đề 5 — Khám phá dữ liệu (EDA) & Mô hình hóa mối đe dọa (Threat Model)

### 5.1. Những phát hiện cốt lõi từ EDA (`artifacts/eda_report.json`)
Phân tích trực tiếp từ SQLite và Parquet cho thấy 4 bằng chứng định lượng biện minh cho cấu trúc H-VRS:
1. **Mất cân bằng lớp CVSS & phân bố lệch đuôi cực mạnh của EPSS:**
   - Trong `349,188` CVE hợp lệ: `Critical (9.0–10.0)` có `45,297` (`12.972%`), `High (7.0–8.9)` có `134,368` (`38.48%`), `Medium (4.0–6.9)` có `144,748` (`41.453%`), `Low (< 4.0)` có `9,003` (`2.578%`), `Missing` có `15,772` (`4.517%`). Tổng nhóm High/Critical lên tới `179,665` CVE (`51.45%`).
   - Trái lại, EPSS tập trung sát `0`: `p25 = 0.00275`, `p50 = 0.00484`, `p75 = 0.01079`, `p90 = 0.025103`, `p95 = 0.05159`, `p99 = 0.448908`, `max = 0.99999` (`mean = 0.020396`, `std = 0.080945`). Có tới **`72.966%`** (`254,788` CVE) có `EPSS < 0.01` và **`94.871%`** (`331,279` CVE) có `EPSS < 0.05`; chỉ `0.907%` (`3,167` CVE) có `EPSS ≥ 0.50`.
2. **Vùng rủi ro Phạt sai (*False Penalization Risk Zone*):**
   - Trong `179,665` CVE mức High/Critical (`CVSS ≥ 7.0`), có tới **`165,063` CVE chiếm `91.873%`** lại có **`EPSS < 0.05`** (và `111,855` CVE chiếm **`62.258%`** có `EPSS < 0.01`). Chỉ riêng nhóm `Critical` có `EPSS < 0.05` đã lên tới `38,938` CVE. Đây chính là nguyên nhân gốc rễ khiến mô hình chỉ cộng CVSS phạt oan hàng loạt vendor.
3. **Độ lệch kích thước giữa 20 vendor (`71.36×`):**
   - Image nhỏ nhất là `v12_nats` (`11` gói sau lọc trùng) so với image lớn nhất `v14_grafana` (`785` gói), tỷ lệ chênh lệch **`71.36×`** (`mean = 180.7`, `median = 152.5`, `std = 165.79`).
4. **Phân bố tuổi lỗ hổng & thiếu CVSS theo thời gian:**
   - Trong `15,772` CVE thiếu CVSS, phần lớn tập trung ở 2025 (`2,632` CVE = `5.487%`) và 2026 (`12,813` CVE = `11.545%`), trong khi các năm 2015–2021 đạt `0%` thiếu CVSS. Tuổi phơi nhiễm từ `0.57` đến `4,351.0` ngày (`median = 846.27` ngày, `33.134%` nằm trong vòng `≤ 365` ngày).

### 5.2. Mô hình Đe dọa: 4 Trust Zones & 10 Mối đe dọa STRIDE (`docs/threat_model.md`)
Hệ thống tách luồng xử lý thành **4 vùng tin cậy (*Trust Zones*)** qua 3 ranh giới kiểm soát (`TB-1`, `TB-2`, `TB-3`):
- **Zone 1 (Untrusted Input):** 20 Docker images & tệp `.syft.json` $\xrightarrow{\text{TB-1: Schema & Path Sanitization}}$ **Zone 3**.
- **Zone 2 (Semi-Trusted Public Feeds):** NIST NVD 2.0 & FIRST EPSS $\xrightarrow{\text{TB-2: .meta SHA-256, Header Check & T\_assessment Cutoff}}$ **Zone 3**.
- **Zone 3 (Trusted Local Scoring Core):** SQLite/Parquet Store, `version_matcher`, H-VRS Engine dùng `configs/scoring_config.json`.
- **Zone 4 (Audit & Reporting Outputs):** QA Logs, Charts, Web Demo $\xleftarrow{\text{TB-3: Zero-Abs-Path & Full Experiment Logging}}$ **Zone 3**.

Từ 4 vùng này, đồ án xác định **10 mối đe dọa kỹ thuật (`T-01`..`T-10`)** và ánh xạ 1-1 sang 10 negative security tests tự động:
- `T-01` (*Tampering*): SBOM lỗi cấu trúc hoặc rỗng (`dedup_packages == 0`).
- `T-02` (*Spoofing/Evasion*): Ẩn dependency / thiếu CPE tạo *false negative*.
- `T-03` (*Tampering*): Feed NVD/EPSS hỏng checksum hoặc sai định dạng.
- `T-04` (*Repudiation / Accuracy Drift*): CVE thiếu CVSS/EPSS bị gán `0.0` im lặng.
- `T-05` (*Mapping Distortion*): Lỗi đối sánh dải phiên bản CPE hoặc *distro backporting*.
- `T-06` (*Score Gaming / Goodhart's Law*): Nhân bản gói/CVE để làm loãng mật độ rủi ro.
- `T-07` (*Numerical Fault*): Lỗi biên chia `0`, $\Delta t < 0$, tổng trọng số $\ne 1.0$, điểm ngoài `[0, 100]`.
- `T-08` (*Cherry-Picking*): Chỉnh tham số hậu kiểm sau khi thấy kết quả.
- `T-09` (*Information Disclosure*): Lộ đường dẫn tuyệt đối cục bộ hay secret trong artifact.
- `T-10` (*Temporal Leakage*): Lọt CVE có `published > T_assessment`.

---

## Chủ đề 6 — Thiết kế toán học mô hình H-VRS, Baseline & Biến thể Ablation

Tất cả mô hình đều xuất điểm trên **thang `[0, 100]`** theo quy ước **điểm càng cao mức độ an toàn càng tốt** (`100.0` = không phát hiện CVE khớp hợp lệ). Toàn bộ tham số dưới đây được khóa cứng tại `configs/scoring_config.json` (`docs/design_spec.md`).

### 6.1. Hai mô hình Baseline đơn chỉ số
Cho tập các CVE có điểm CVSS hợp lệ của vendor $v$ là $\mathcal{U}(v)$:
- **`B0_CVSS_Sum` (Cộng dồn CVSS nén mũ):**
  $$B_0(v) = 100 \times \exp\left(-\frac{\sum_{c \in \mathcal{U}(v)} \frac{\text{CVSS}(c)}{10}}{K_{\text{base}}}\right), \qquad K_{\text{base}} = 10.0$$
  Mô hình này cộng dồn mọi CVSS bất kể EPSS thấp, CVE vừa mới công bố hay số gói của image lớn/nhỏ.
- **`B1_CVSS_Mean` (Trung bình cộng CVSS):**
  $$B_1(v) = \begin{cases} 100.0 & \text{nếu } |\mathcal{U}(v)| = 0 \\ 100 \times \left(1 - \frac{1}{|\mathcal{U}(v)|} \sum_{c \in \mathcal{U}(v)} \frac{\text{CVSS}(c)}{10}\right) & \text{nếu } |\mathcal{U}(v)| > 0 \end{cases}$$

### 6.2. Mô hình đề xuất `H_VRS_Full` (3 trụ cột phân cấp)
Mô hình tổng hợp 3 trụ cột thành phần $D_{\text{exploit}}, D_{\text{patch}}, D_{\text{density}} \in [0, 1]$ với bộ trọng số khóa trước **$w_1 = 0.45$, $w_2 = 0.35$, $w_3 = 0.20$** ($\sum w_k = 1.0$):
$$\text{H-VRS}(v) = 100 \times \left(1 - \left[ w_1 D_{\text{exploit}}(v) + w_2 D_{\text{patch}}(v) + w_3 D_{\text{density}}(v) \right]\right)$$

Trong đó:
- **Hệ số chuẩn hóa kích thước logarit:** $S(v) = \ln\left(1 + \max(N_{\text{dedup\_pkgs}}(v), 1)\right)$. Hàm $\ln(1+N)$ nén độ chênh lệch kích thước `71.36×` giữa `v12_nats` (`11` gói, $S = 2.485$) và `v14_grafana` (`785` gói, $S = 6.667$) về tỷ lệ $\approx 2.68\times$, đồng thời chống hành vi nhân bản gói ảo để thổi phồng mẫu số (*Goodhart's Law*).
- **Trụ cột 1 — Rủi ro khai thác (*Exploitability Exposure*, $w_1 = 0.45$, $k_{\text{exp}} = 0.50$):**
  $$E_{\text{raw}}(v) = \frac{\sum_{c \in \mathcal{U}(v)} \left(\frac{\text{CVSS}(c)}{10}\right) \cdot \text{EPSS}_{\text{eff}}(c)}{S(v)}, \qquad D_{\text{exploit}}(v) = 1 - \exp\left(-\frac{E_{\text{raw}}(v)}{k_{\text{exp}}}\right)$$
  *Ý nghĩa trực quan:* Chỉ những CVE vừa có mức nghiêm trọng CVSS cao vừa có xác suất bị khai thác thực tế EPSS đáng kể mới tạo điểm phạt lớn.
- **Trụ cột 2 — Độ trễ bản vá (*Time-Decayed Patch-Age*, $w_2 = 0.35$, $\tau = 365.0$ ngày, $k_{\text{patch}} = 1.50$):**
  $$P_{\text{raw}}(v) = \frac{\sum_{c \in \mathcal{U}(v)} \left(\frac{\text{CVSS}(c)}{10}\right) \cdot \left(0.25 + 0.75 \cdot \text{EPSS}_{\text{eff}}(c)\right) \cdot \left(1 - e^{-\Delta t(c)/\tau}\right)}{S(v)}, \qquad D_{\text{patch}}(v) = 1 - \exp\left(-\frac{P_{\text{raw}}(v)}{k_{\text{patch}}}\right)$$
  với $\Delta t(c) = \max(0.0, (T_{\text{assessment}} - \text{published}(c))/86400)$. Lỗ hổng mới công bố ($\Delta t \le 7$ ngày) có $1 - e^{-\Delta t/365} \approx 0.019$, hạn chế phạt oan ngay lập tức; lỗ hổng tồn đọng nhiều năm bị phạt tăng dần tiệm cận `1.0`.
- **Trụ cột 3 — Mật độ bề mặt gói bị ảnh hưởng (*Vulnerability Density*, $w_3 = 0.20$, $k_{\text{den}} = 0.25$):**
  $$\rho_{\text{pkg}}(v) = \frac{N_{\text{vuln\_pkgs}}(v)}{\max(N_{\text{dedup\_pkgs}}(v), 1)}, \qquad D_{\text{density}}(v) = 1 - \exp\left(-\frac{\rho_{\text{pkg}}(v)}{k_{\text{den}}}\right)$$
- **Giải thích cộng tính chính xác (*Exact Additive Attribution*):**
  $$\text{penalty}_k(v) = 100 \times w_k D_k(v), \qquad \text{H-VRS}(v) = 100 - \sum_{k=1}^{3} \text{penalty}_k(v)$$

### 6.3. Ba biến thể Ablation (Cắt bỏ từng trụ cột)
- **`A1_No_EPSS`:** Gán $\text{EPSS}_{\text{eff}} \equiv 1.0$, giữ nguyên $w_1 = 0.45, w_2 = 0.35, w_3 = 0.20$.
- **`A2_No_PatchAge`:** Loại bỏ trụ Patch-Age ($w_2 = 0.0$), tái chuẩn hóa $(w_1, w_3) = (0.6923, 0.3077)$.
- **`A3_No_Density`:** Gỡ bỏ chuẩn hóa kích thước ($S \equiv 1.0$) và trụ Density ($w_3 = 0.0$), tái chuẩn hóa $(w_1, w_2) = (0.5625, 0.4375)$.

---

## Chủ đề 7 — Kiến trúc mã nguồn & Bộ kiểm thử phòng thủ (`src/` & `tests/`)

### 7.1. Kiến trúc tách lớp trong `src/`
Hệ thống được chia thành 9 module chức năng độc lập có type hints và kiểm soát biên chặt chẽ:
1. `src/config_loader.py` (`load_scoring_config`, `load_vendors_lock`, `_validate_weight_sum`, `sha256_file`): Đọc và kiểm định schema cấu hình, kiểm tra cứng tổng trọng số $= 1.0 \pm 10^{-9}$ và trả về SHA-256 khóa cấu hình.
2. `src/sbom_loader.py` (`load_syft_json`, `load_vendor_sboms_from_parquet`, `_extract_cpes`, `VendorSBOM`, `PackageRecord`): Đọc SBOM JSON hoặc bảng Parquet chuẩn hóa, phát hiện từ chối SBOM lỗi/rỗng (`dedup_packages == 0`), loại trùng và tính `cpe_coverage_pct` cùng `packages_without_cpe`.
3. `src/version_matcher.py` (`parse_cpe23`, `normalize_version`, `compare_versions`, `matches_cpe_rule`, `CPEMatchRule`): Phân tích chuỗi CPE 2.3 (kể cả escape dấu `:`), chuẩn hóa tiền tố/hậu tố đa hệ sinh thái (`v1.22.5`, Debian epoch `1:3.0.11-1~deb12u2`, Alpine `-r2`, RHEL `.el9`, `+dfsg1`, hậu tố chữ `1.1.1w`) và kiểm tra 4 biên dải phiên bản `versionStart/End (Including/Excluding)`.
4. `src/cve_enrichment.py` (`enrich_vendors_from_sqlite`, `parse_iso_utc`, `_select_epss_prior`, `EnrichedCVE`, `VendorCVEProfile`): Truy vấn ghép CPE–CVE từ `vuln_store.sqlite`, chặn cứng `published > T_assessment`, tách `unscored_cve_count`, gắn cờ `epss_missing` + prior, và gom theo `unique CVE per vendor`.
5. `src/patch_age.py` (`compute_patch_age_days`, `compute_vendor_patch_age`): Tính tuổi phơi nhiễm $\Delta t(c) \ge 0$ và xử lý cờ thiếu ngày công bố.
6. `src/scoring.py` (`score_vendor_all_models`, `rank_vendors`, `_compute_hvrs_variant`, `_clamp`): Tính toàn bộ 6 mô hình (`B0`, `B1`, `H_VRS_Full`, `A1`–`A3`), trích xuất phân rã cộng tính 3 trụ, ước tính đóng góp Top-5 CVE và xếp hạng đồng nhất.
7. `src/pipeline.py` (`run_pipeline`): Điều phối toàn luồng end-to-end từ load cấu hình, SBOM, enrichment tới chấm điểm và đo hiệu năng (`tracemalloc`, `psutil` RSS).
8. `src/cli.py` (`cmd_run_pipeline`, `cmd_serve_demo`, `cmd_reproduce_all`): Giao diện dòng lệnh hợp nhất cho vận hành, demo và tái lập.
9. `src/demo_app.py` (`create_app`, `WhatIfRequest`): Ứng dụng FastAPI phục vụ dashboard tĩnh và 5 API chỉ đọc.

### 7.2. Bộ kiểm thử tự động (`tests/` — 29/29 PASSED)
Toàn bộ bộ test `pytest` gồm **29 ca kiểm thử** across 4 tệp (tất cả đạt `PASSED`):
- **`tests/test_unit_scoring_and_matching.py` (12 ca):** Kiểm thử parse CPE có ký tự escape, chuẩn hóa phiên bản 8 mẫu đa hệ sinh thái, so sánh thứ tự phiên bản, dải CPE `Start/End` và công thức toán học đóng của Patch-Age/H-VRS.
- **`tests/test_integration_pipeline.py` (2 ca):** Kiểm thử golden fixture từ đầu đến cuối (`test_golden_end_to_end_fixture`) và chạy khói trực tiếp trên 3 Docker vendors thật (`test_real_3_vendor_smoke_integration`).
- **`tests/test_negative_security.py` (10 ca ánh xạ 1-1 tới `T-01`..`T-10`):**
  1. `test_malformed_or_empty_sbom_rejected` (`T-01`)
  2. `test_zero_cpe_package_flagged_explicitly` (`T-02`)
  3. `test_corrupted_feed_checksum_fails` (`T-03`)
  4. `test_missing_cvss_and_epss_not_silent_zero` (`T-04`)
  5. `test_cpe_version_range_boundary_enforcement` (`T-05`)
  6. `test_duplicate_packages_and_cves_deduplicated` (`T-06`)
  7. `test_boundary_zero_vuln_and_negative_age_guard` (`T-07`)
  8. `test_additive_explainability_and_config_lock` (`T-08`)
  9. `test_no_absolute_path_or_secret_in_outputs` (`T-09`)
  10. `test_future_cve_rejected_by_t_assessment_guard` (`T-10`)
- **`tests/test_demo_api.py` (5 ca):** Kiểm tra endpoint `/api/overview`, `/api/vendors` (kèm lọc sai `422`), `/api/vendors/{id}` (kèm `404`), `/api/evaluation`, và `/api/what-if` (kèm negative `422` và xác nhận SHA-256 `configs/scoring_config.json` không đổi).

---

## Chủ đề 8 — Ma trận thực nghiệm có kiểm soát, Tính tất định & Chi phí tài nguyên (`E1`–`E4`)

Theo `configs/experiment_matrix.yaml` và `results/raw/experiment_run_manifest.json`, toàn bộ ma trận thực nghiệm dùng **5 random seeds cố định `[42, 101, 202, 303, 404]`** và ghi nhận **100% lượt chạy (không cherry-picking)** trong `79.911` giây tổng cộng (`process_rss_end_mb = 170.2 MB`):

1. **E1 — Đánh giá Lõi & Ablation (`results/raw/e1_core_models.json`):** `6` mô hình × `20` vendors = **`120` lượt chấm điểm**.
2. **E2 — Bộ Kiểm định Độ ổn định Xếp hạng (`results/raw/e2_stability_runs.parquet`):** `30` lần lặp × `5` seeds × `3` kịch bản/biến thể = **`450` lượt nhiễu** (`15,000` dòng kết quả vendor):
   - `E2a_weight_perturbation`: Nhiễu đồng thời $(w_1, w_2, w_3)$ trong $\Delta w \in [-0.05, +0.05]$ và tái chuẩn hóa tổng về `1.0` trên `H_VRS_Full` (`150` lượt).
   - `E2b_cve_bootstrap_subsample`: Lấy mẫu Bernoulli loại ngẫu nhiên `10%` tập CVE mỗi vendor (`drop_prob = 0.10`) trên `B0_CVSS_Sum`, `B1_CVSS_Mean`, `H_VRS_Full` (`150` lượt/mô hình).
   - `E2c_epss_daily_jitter`: Nhiễu tương đối $\pm 10\%$ điểm EPSS (chặn biên `[0.0, 1.0]`) trên `H_VRS_Full` (`150` lượt).
3. **E3 — Thực nghiệm Tiêm Lỗ hổng Thật Có kiểm soát (`results/raw/e3_stress_tests.parquet`):** Tiêm $k \in \{1, 3, 5\}$ CVE **thật lấy từ `vuln_store.sqlite`** × `5` seeds × `20` vendors × `3` kịch bản = **`900` lượt tiêm vendor** (sử dụng **`2,272` CVE thật duy nhất** trích từ 3 bể lọc hợp lệ trên SQLite):
   - `E3a_FP_HighCVSS_LowEPSS` (Bể `50,844` CVE): `CVSS ≥ 8.0` nhưng `EPSS < 0.01`.
   - `E3b_FP_FreshCVE_LowAge` (Bể `1,444` CVE): `CVSS ≥ 7.0`, `EPSS < 0.05` và mới công bố `≤ 7.0` ngày.
   - `E3c_TP_HighRisk_Control` (Bể `1,801` CVE đối chứng rủi ro thật): `CVSS ≥ 8.0`, `EPSS ≥ 0.50` và tồn đọng `≥ 365.0` ngày.
4. **E4 — Đo hiệu năng & Tài nguyên (`results/raw/e4_resource_profile.json`):** `batch_size` $\in \{5, 10, 15, 20\}$ × `5` lần lặp = **`20` lượt đo** đầu-cuối (bao gồm đọc Parquet + truy vấn SQLite + matching + chấm điểm):
   - `batch_size = 5` (`918` gói): `1.0793 ± 0.0745s`, `RSS max = 149.31 MB`.
   - `batch_size = 10` (`1,640` gói): `2.3602 ± 0.2173s`, `RSS max = 151.87 MB`.
   - `batch_size = 15` (`2,870` gói): `3.3538 ± 0.0960s`, `RSS max = 155.48 MB`.
   - `batch_size = 20` (`3,614` gói): **`5.9802 ± 0.3098s`** (tối đa **`6.3768s`**), `tracemalloc peak = 13.30 MB`, **`RSS max = 167.61 MB`**.
5. **Kiểm chứng Tất định Bit-for-bit (`results/raw/determinism_check.json`):** Chạy lại với `seed = 42` đạt `status = PASS` với **`determinism_max_abs_diff = 0.0`** trên toàn bộ kết quả.

---

## Chủ đề 9 — Kết quả đánh giá thống kê, Ablation & 5 Case Study phân tích lỗi

### 9.1. Bốn tiêu chí thành công đăng ký trước (`results/metrics/phase5_evaluation_summary.json`)

| Tiêu chí | Ngưỡng khóa trước (Phase 2) | Kết quả thực chứng (Phase 5) | Kết luận |
|---|---|---|---|
| **1. Độ ổn định xếp hạng (`M1`)** | $\text{Spearman } \rho \ge 0.85$, $\text{Kendall } \tau \ge 0.75$ | `E2a`: $\rho = 0.9982$ `[0.9980, 0.9983]`, $\tau = 0.9872$; `E2b`: $\rho = 0.9838$ `[0.9809, 0.9865]`, $\tau = 0.9434$; `E2c`: $\rho = 0.9992$ `[0.9990, 0.9993]`, $\tau = 0.9942$ | **ĐẠT** |
| **2. Giảm phạt sai (`M2`)** | Wilcoxon $p_{\text{holm}} < 0.05$ ở các kịch bản phạt sai | `E3a`: H-VRS tụt **`3.85`** `[3.48, 4.22]` vs B0 `10.70` (`p_holm = 3.71e-27`); `E3b`: H-VRS tụt **`2.23`** `[1.98, 2.49]` vs B0 `9.61` (`p_holm = 4.90e-32`); `E3c`: H-VRS phạt **`31.80`** `[29.97, 33.64]` vs B0 `11.11` (`p_holm = 7.30e-50`). Tỷ lệ phân tách: **$\text{DR}_a = 8.27\times$**, **$\text{DR}_b = 14.26\times$** (vs B0: `1.04×` / `1.16×`) | **ĐẠT** |
| **3. Độ trung thực giải thích (`M3`)** | Sai số cộng tính $< 10^{-6}$ trên 100% vendors | Sai số tối đa toàn tập: **`7.11e-15`** (`7.1054e-15`); truy xuất đủ Top-5 CVE | **ĐẠT** |
| **4. Hiệu năng & RAM (`M5`)** | Thời gian $< 60\text{s}$, RSS $< 1,024\text{ MB}$ | Chạy 20 vendors tối đa **`6.38s`** (`mean = 5.98s`), `RSS max = 167.61 MB`, tuyến tính `313.93 ms/vendor` ($R^2 = 0.9416$) | **ĐẠT** |

### 9.2. Kết quả Nghiên cứu cắt bỏ thành phần (*Ablation Study — M4*)
So sánh thứ hạng với `H_VRS_Full` trên 20 vendors:
- **`A1_No_EPSS`:** $\rho = 0.9459$, $\tau = 0.8737$, lệch hạng tối đa **`7` bậc** (điển hình `v17_node_slim` nhảy từ `#17` lên `#10` khi bỏ EPSS).
- **`A2_No_PatchAge`:** $\rho = 0.9399$, $\tau = 0.8526$, lệch hạng tối đa **`7` bậc** (điển hình `v12_nats` tụt từ `#9` xuống `#16` do trọng số `Density` tăng lên `0.3077`).
- **`A3_No_Density`:** $\rho = 0.9459$, $\tau = 0.8316$, lệch hạng tối đa `5` bậc, đặc biệt điểm của image lớn nhất `v14_grafana` (`785` gói) sụp từ `84.62` xuống **`37.06`**.
- Đối chiếu Baseline: `B0_CVSS_Sum` ($\rho = 0.9083$, $\tau = 0.7789$, lệch tối đa `6` bậc); `B1_CVSS_Mean` ($\rho = 0.3835$, $\tau = 0.2316$, lệch tối đa **`14` bậc**).

Trên 15 vendor có lỗ hổng khớp (`5` image Debian mới nhất `nginx`, `httpd`, `haproxy`, `redis`, `memcached` đạt `100.00` điểm), đóng góp phạt trung bình chia thành **`Patch-Age: 55.78%`**, **`Exploit: 31.70%`** và **`Density: 12.52%`**.

### 9.3. Tóm tắt 5 Case Study thực tế & Giới hạn khách quan (`docs/error_analysis_and_limitations.md`)
1. **`v19_temurin_jre` (`+6` bậc: `#17` ở B0 `4.79` $\rightarrow$ `#11` ở H-VRS `85.20`):** Có `45` CVE (chủ yếu trên `openssl@3.5.5-1ubuntu3.7`, ví dụ `CVE-2026-45447` CVSS `8.8` nhưng EPSS `0.04002`, `CVE-2026-31789` CVSS `9.8` nhưng EPSS `0.00272`). H-VRS tránh phạt oan nặng như B0.
2. **`v07_mysql` (`-5` bậc: `#15` ở B0 `7.51` $\rightarrow$ `#20` ở H-VRS `52.16`):** Chứa `39` CVE nhưng có những lỗ hổng EPSS rất cao tồn đọng 3–5 năm trên `.el9`: `CVE-2024-26256` (`libarchive`, CVSS `7.8`, EPSS **`0.87896`**, tuổi `971.12` ngày, trừ `10.50` điểm), `CVE-2023-48795` (*Terrapin SSH*, `libssh`, CVSS `5.9`, EPSS **`0.94375`**, tuổi `1,084.16` ngày, trừ `8.53` điểm), `CVE-2018-25032` (`zlib`, EPSS `0.51733`, tuổi `1,717.45` ngày).
3. **`v12_nats` (Edge case micro-image: `#6` ở B0 `92.22` $\rightarrow$ `#9` ở H-VRS `90.97`):** Chỉ có `11` gói và `1` CVE (`CVE-2017-3204`, `golang.org/x/crypto`, tuổi `3,533.21` ngày), tỷ lệ $\rho_{\text{pkg}} = 1/11 = 9.09\%$ khiến trụ `Density` phạt tới `6.10` điểm (`67.5%` tổng điểm trừ). Điều này cho thấy công thức mật độ thiếu làm mượt Laplace có thể nhạy khi $N_{\text{pkg}} < 20$.
4. **`v18_golang_alpine` (Điểm mù CPE: `50.0%` độ phủ, H-VRS `69.13`, `#19`):** `19/38` gói nội bộ Go không có CPE nên rủi ro thực tế có thể cao hơn điểm ghi nhận nếu phụ thuộc nhiều binary tĩnh; do đó giao diện luôn gắn cờ cảnh báo `Phủ CPE 50%`.
5. **`v14_grafana` (`785` gói, `#13` `84.62`) vs. `v17_node_slim` (`282` gói, `#17` `77.41`):** Minh họa đồng thời vai trò nén kích thước $\ln(1+785)$ cho `v14_grafana` (không bị tụt xuống `37.06` như `A3_No_Density`) và sức nặng tín hiệu EPSS ở `v17_node_slim` (chỉ riêng `CVE-2026-111497` trên `node@20.20.2` với CVSS `9.8`, EPSS **`0.99998`** chiếm `91.72%` trụ Exploit).

**Các điểm hạn chế báo cáo trung thực:** (i) Độ phân giải thứ bậc `rank_drop` ở `E3a/E3b` giữa `H-VRS` và `B0` chịu ảnh hưởng vì `B0` nén điểm quá dốc về vùng `0–25`; (ii) **OS Distro Backporting** trên `.el9`/`deb`/`apk` (chưa tích hợp OVAL/CSAF của từng distro); (iii) Độ phủ CPE chưa đồng đều (cần PURL + OSV.dev); (iv) Dùng `CVE.published` làm proxy thống nhất cho tuổi bản vá; (v) Chưa có nhãn sự cố thực tế tại doanh nghiệp theo vendor để đo AUC-ROC.

---

## Chủ đề 10 — Web Demo FastAPI tiếng Việt, Clean-Room Test, Kiểm toán & Đóng gói

1. **Web Demo FastAPI tiếng Việt (`src/demo_app.py`, `src/static/index.html`):**
   - Khởi chạy qua `python -m src.cli serve-demo --host 127.0.0.1 --port 8000` (giao diện offline 100%, không dùng CDN ngoài).
   - Cung cấp 5 API: `/api/overview`, `/api/vendors` (lọc nhóm & sắp xếp theo 6 mô hình), `/api/vendors/{vendor_id}`, `/api/evaluation`, và `/api/what-if` (thử nghiệm trọng số chỉ tính trong bộ nhớ — tuyệt đối không ghi đè `configs/scoring_config.json`).
   - Đã Việt hóa chuẩn thuật ngữ học thuật và kiểm chứng Playwright không tràn khung ở `1440px` lẫn `1280px`, `0` lỗi console và `0` lỗi mạng.
2. **Kiểm chứng Clean-Room (`scripts/clean_room_verify.py`, `evidence/qa_logs/phase6_clean_room.json`):**
   - Sao chép mã nguồn sạch, cấu hình và dữ liệu đã xử lý sang thư mục tạm cô lập hoàn toàn (không có `results/`), chạy `python -m src.cli run-pipeline` và `pytest -v`.
   - Kết quả: `max_abs_diff = 0.0`, `rank_mismatches = 0`, **`29 passed`** (`1.78s`).
3. **Kiểm toán vệ sinh mã nguồn (`scripts/audit_hygiene.py`, `evidence/qa_logs/phase6_hygiene_audit.json`):**
   - Quét `112` tệp tracked: **`violations_count = 0`**, không lộ `.env`, bí mật/token, PII hay đường dẫn tuyệt đối cục bộ; khóa `configs/scoring_config.json` nguyên vẹn.
4. **Dữ liệu phái sinh & Gói nộp sạch (`scripts/package_submission.py`, `dist/PACKAGE_MANIFEST.json`):**
   - Bộ CSV trong `data/derived/`: `vendor_scores_20.csv` (`20` dòng), `vendor_top5_cves.csv` (`71` dòng), `ablation_and_wilcoxon_summary.csv` (`16` dòng), kèm `DERIVED_DATA_README.md`.
   - Gói bàn giao `dist/DT143_H-VRS_Submission_Package.zip`: gồm **`152` tệp** (đã loại `.venv/`, `.env`, `data/raw/`, `vuln_store.sqlite`, `dist/`), dung lượng nén **`18,056,804` bytes (`17.22 MB`)**, SHA-256 **`9c1cc853ec4ba69c0ed1c39068aa4896454ed94353d14f5a9b5216aa16dccf56`**. Toàn bộ `scripts/qa_phase6.py --verify-screenshots` đạt **`PASS (9/9)`**.

---

## Chủ đề 11 — Cẩm nang thuyết trình, Kịch bản biểu diễn trực tiếp & Phản biện

### 11.1. Cách giải thích nhanh cho người chưa sâu môn học
- **SBOM (`Syft`):** Giống như "bảng kê thành phần dinh dưỡng" của một Docker container — liệt kê chính xác bên trong đang dùng thư viện gì, phiên bản nào.
- **CVSS vs. EPSS:** CVSS trả lời *"Nếu kẻ tấn công khai thác được lỗ hổng này thì hậu quả nặng cỡ nào?"*; còn EPSS trả lời *"Trong 30 ngày tới, xác suất lỗ hổng này thực sự bị mang ra khai thác ngoài Internet là bao nhiêu phần trăm?"*. Chỉ nhìn CVSS giống như sợ mọi bệnh hiếm ngang với dịch cúm đang lây lan.
- **Patch-Age & Density Normalization:** Patch-Age phân biệt lỗi mới phát sinh vài ngày với lỗi để mặc 3–5 năm; chuẩn hóa logarit giúp so sánh công bằng giữa image lớn nhiều tính năng (`Grafana`, 785 gói) với image nhỏ gọn (`NATS`, 11 gói).

### 11.2. Trình tự biểu diễn trực tiếp (Demo ~3–4 phút)
1. **Kiểm chứng mã nguồn (30 giây):** Chạy `pytest -q` (`29 passed`) và `python -m src.cli run-pipeline` để chứng minh hệ thống chạy thực trên 20 Docker image trong ~5–6 giây với sai số giải thích `~7.11e-15`.
2. **Tổng quan Dashboard (35 giây):** Mở `http://127.0.0.1:8000` sau `serve-demo`, chỉ 5 thẻ KPI ($\text{DR}_a = 8.27\times$, $\text{DR}_b = 14.26\times$, $\rho = 0.998$, `configs/scoring_config.json` đã khóa từ Pha 2).
3. **So sánh đối chứng `v19_temurin_jre` vs. `v07_mysql` (55 giây):** Chỉ rõ `v19_temurin_jre` tăng `+6` bậc (vì 45 CVE OpenSSL đều có EPSS rất thấp), trong khi `v07_mysql` tụt `-5` bậc xuống `#20` vì lộ rõ `CVE-2024-26256` (`EPSS 0.879`) và `CVE-2023-48795` (`EPSS 0.944`) tồn đọng > 970 ngày.
4. **Cảnh báo minh bạch & What-If (60 giây):** Chỉ huy hiệu `Image nhỏ (11 gói)` của `v12_nats` và `Phủ CPE 50%` của `v18_golang_alpine`; kéo thanh trượt `w1` lên `0.65` để xem cột `Thử nghiệm` cập nhật tức thời rồi bấm `Về trọng số khóa (Pha 2)`. Kết thúc bằng khối đối chứng `E3` và bảng `Ablation` cuối trang.

### 11.3. Câu hỏi phản biện thường gặp & Hướng trả lời chuẩn mực
- **Hỏi 1:** *Vì sao không so sánh điểm số trực tiếp để kết luận H-VRS tốt hơn công cụ CSMPA của bài báo `tyaf020`?*  
  **Trả lời:** Vì `tyaf020` chấm điểm chương trình quản trị an ninh mạng cấp tổ chức qua khảo sát Delphi và bảng hỏi (6–11–19 quy trình), còn H-VRS chấm điểm rủi ro kỹ thuật của sản phẩm/Docker image dựa trên SBOM, NVD và EPSS. Do khác đơn vị đánh giá và dữ liệu, đồ án giữ nguyên tắc trung thực (*Non-Overclaim*): chỉ kế thừa tư duy tổng hợp phân cấp từ `tyaf020` và so sánh định lượng trực tiếp với Baseline (`B0`, `B1`) và Ablation (`A1`–`A3`) trên cùng tập dữ liệu.
- **Hỏi 2:** *Trong `v07_mysql`, gói `zlib@1.2.11-40.el9` có thể đã được Red Hat/Oracle backport vá lỗi, vậy kết quả có bị dương tính giả không?*  
  **Trả lời:** Có khả năng xảy ra hiện tượng *OS distro backporting* vì phiên bản gốc `1.2.11` giữ nguyên trong chuỗi RPM `.el9`. Đồ án đã ghi nhận thẳng đây là Giới hạn số 1 tại `docs/error_analysis_and_limitations.md`, giải pháp chuẩn tiếp theo là đối chiếu thêm OVAL/CSAF của từng bản phân phối Linux và PURL + OSV.dev.
- **Hỏi 3:** *Vì sao trọng số `(0.45, 0.35, 0.20)` đáng tin mà không phải tinh chỉnh theo kết quả sau cùng?*  
  **Trả lời:** Bộ trọng số và toàn bộ siêu tham số được khóa SHA-256 từ Pha 2 trước khi chạy thực nghiệm Pha 4, đồng thời được kiểm chứng độ nhạy qua `150` lượt nhiễu `E2a` ($\Delta w \in [-0.05, +0.05]$) cho Spearman $\rho = 0.9982$ và qua Ablation `A1`–`A3` khẳng định vai trò không thể thay thế của từng trụ cột.
- **Hỏi 4:** *Hạn chế rõ nhất của công thức H-VRS hiện tại là gì?*  
  **Trả lời:** Ngoài giới hạn CPE/backporting, ca `v12_nats` (`11` gói) cho thấy trụ `Density` chưa có làm mượt Laplace nên phạt khá mạnh các micro-image có rất ít gói chỉ với 1 CVE, đồng thời `rank_drop` ở `E3a/E3b` chịu ảnh hưởng thang nén của `B0`.

### 11.4. Danh mục biểu đồ, ảnh chụp và tài liệu lắp ghép báo cáo (`evidence/EVIDENCE_INDEX.md`)
- **Biểu đồ 300 DPI (`evidence/charts/`):**
  - `P2_C01_cvss_epss_imbalance.png`, `P2_C02_vendor_pkg_cpe_landscape.png`, `P2_C03_temporal_leakage_audit.png` (EDA Chương 4).
  - `P5_C01_ranking_comparison_and_explainability.png`, `P5_C02_false_penalization_vs_true_risk.png`, `P5_C03_stability_and_ablation.png`, `P5_C04_scalability_cost_curve.png` (Kết quả Chương 6–7).
- **Ảnh chụp bằng chứng độ phân giải cao (`evidence/screenshots/`):**
  - Pha 0–1: `P0_01`..`P0_03`, `P1_01`..`P1_04`.
  - Pha 2–3: `P2_01`..`P2_04`, `P3_01`..`P3_04`.
  - Pha 4–5: `P4_01`..`P4_04`, `P5_01`..`P5_04`.
  - Pha 6 (Demo tiếng Việt & Chốt cuối): `P6_01_demo_dashboard_overview.png`, `P6_02_demo_vendor_explainability.png`, `P6_03_clean_room_and_hygiene_audit.png`, `P6_04_qa_phase6_final_pass.png`.
- **Tài liệu bổ trợ biên soạn nhanh:** `docs/report_data_pack.md` (bảng số liệu Markdown sẵn dùng) và `docs/slide_outline_and_demo_script.md` (khung 14 slide + kịch bản demo theo giây).
